use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, Semaphore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropPolicy {
    DropNewest,
    DropOldest,
    Block,
    Reject,
}

pub type QueuePolicy = DropPolicy;
pub type BackpressurePolicy = DropPolicy;
pub type OverflowPolicy = DropPolicy;

#[derive(Debug)]
pub struct BoundedQueue<T> {
    tx: mpsc::Sender<T>,
    rx: mpsc::Receiver<T>,
    capacity: usize,
    policy: DropPolicy,
    len: Arc<AtomicUsize>,
}

impl<T: Send + 'static> BoundedQueue<T> {
    pub fn new(capacity: usize, policy: DropPolicy) -> Self {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        Self {
            tx,
            rx,
            capacity: capacity.max(1),
            policy,
            len: Arc::new(AtomicUsize::new(0)),
        }
    }
    pub fn with_capacity(capacity: usize) -> Self {
        Self::new(capacity, DropPolicy::Reject)
    }
    pub fn capacity(&self) -> usize {
        self.capacity
    }
    pub fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn is_full(&self) -> bool {
        self.len() >= self.capacity
    }
    pub fn policy(&self) -> DropPolicy {
        self.policy
    }
    pub fn try_push(&mut self, item: T) -> Result<(), T> {
        match self.tx.try_send(item) {
            Ok(()) => {
                self.len.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => Err(v),
            Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => Err(v),
        }
    }
    pub async fn push(&mut self, item: T) -> Result<(), T> {
        match self.policy {
            DropPolicy::Reject | DropPolicy::DropNewest => match self.tx.try_send(item) {
                Ok(()) => {
                    self.len.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => Err(v),
                Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => Err(v),
            },
            DropPolicy::Block => match self.tx.send(item).await {
                Ok(()) => {
                    self.len.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Err(tokio::sync::mpsc::error::SendError(v)) => Err(v),
            },
            DropPolicy::DropOldest => {
                match self.tx.try_send(item) {
                    Ok(()) => {
                        self.len.fetch_add(1, Ordering::Relaxed);
                        Ok(())
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Full(item)) => {
                        // Drop the oldest item to make room, but only commit the
                        // accounting once the replacement send has succeeded.
                        // Decrementing before confirming the send can drift the
                        // counter downward if the replacement send fails (race or
                        // closed channel); roll the decrement back in that case.
                        let dropped = self.rx.try_recv().is_ok();
                        if dropped {
                            self.len
                                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                                    Some(n.saturating_sub(1))
                                })
                                .ok();
                        }
                        match self.tx.try_send(item) {
                            Ok(()) => {
                                self.len.fetch_add(1, Ordering::Relaxed);
                                Ok(())
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Full(v)) => {
                                if dropped {
                                    self.len.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(v)
                            }
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => {
                                if dropped {
                                    self.len.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(v)
                            }
                        }
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(v)) => Err(v),
                }
            }
        }
    }
    pub async fn pop(&mut self) -> Option<T> {
        let v = self.rx.recv().await;
        if v.is_some() {
            self.len
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_sub(1))
                })
                .ok();
        }
        v
    }
    pub fn try_pop(&mut self) -> Option<T> {
        let v = self.rx.try_recv().ok();
        if v.is_some() {
            self.len
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                    Some(n.saturating_sub(1))
                })
                .ok();
        }
        v
    }
    /// Split into the raw sender/receiver. This forfeits occupancy accounting:
    /// `len`/`is_full` are no longer maintained once split.
    pub fn split(self) -> (mpsc::Sender<T>, mpsc::Receiver<T>) {
        (self.tx, self.rx)
    }
    pub fn sender(&self) -> mpsc::Sender<T> {
        self.tx.clone()
    }
}

pub type BoundedChannel<T> = BoundedQueue<T>;
pub type BoundedSender<T> = mpsc::Sender<T>;
pub type BoundedReceiver<T> = mpsc::Receiver<T>;

pub fn bounded_channel<T>(capacity: usize) -> (BoundedSender<T>, BoundedReceiver<T>) {
    mpsc::channel(capacity.max(1))
}
pub fn bounded_channel_with_policy<T: Send + 'static>(
    capacity: usize,
    policy: DropPolicy,
) -> (BoundedSender<T>, BoundedReceiver<T>) {
    // Construct with the requested policy, then split. Note: after splitting,
    // the raw sender/receiver bypass policy enforcement and occupancy accounting.
    BoundedQueue::new(capacity, policy).split()
}

#[derive(Debug)]
pub struct FlowController {
    window: AtomicUsize,
    max_window: usize,
    sem: Arc<Semaphore>,
}
impl FlowController {
    pub fn new(max_window: usize) -> Self {
        Self {
            window: AtomicUsize::new(0),
            max_window: max_window.max(1),
            sem: Arc::new(Semaphore::new(max_window.max(1))),
        }
    }
    pub async fn acquire(&self, n: usize) -> Result<(), crate::error::CoreError> {
        if n == 0 {
            return Ok(());
        }
        if n > u32::MAX as usize || n > self.max_window {
            return Err(crate::error::CoreError::Backpressure(
                "request size exceeds limit".into(),
            ));
        }
        let _ = self
            .sem
            .acquire_many(n as u32)
            .await
            .map_err(|_| crate::error::CoreError::Closed)?;
        self.window.fetch_add(n, Ordering::Relaxed);
        Ok(())
    }
    pub fn release(&self, n: usize) {
        self.sem.add_permits(n);
        self.window
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
                Some(w.saturating_sub(n))
            })
            .ok();
    }
    pub fn in_flight(&self) -> usize {
        self.window.load(Ordering::Relaxed)
    }
    pub fn capacity(&self) -> usize {
        self.max_window
    }
}
pub type StreamFlowController = FlowController;
pub type FlowControl = FlowController;

#[derive(Debug)]
pub struct StreamLimiter {
    max: usize,
    current: AtomicUsize,
}
impl StreamLimiter {
    pub fn new(max: usize) -> Self {
        Self {
            max: max.max(1),
            current: AtomicUsize::new(0),
        }
    }
    pub fn try_acquire(&self) -> bool {
        let mut cur = self.current.load(Ordering::Relaxed);
        loop {
            if cur >= self.max {
                return false;
            }
            match self
                .current
                .compare_exchange(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(v) => cur = v,
            }
        }
    }
    pub fn release(&self) {
        self.current
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            })
            .ok();
    }
    pub fn current(&self) -> usize {
        self.current.load(Ordering::Relaxed)
    }
    pub fn max(&self) -> usize {
        self.max
    }
}
pub type ConcurrencyLimiter = StreamLimiter;
pub type BackpressureController = StreamLimiter;

#[derive(Debug)]
pub struct BackpressureGuard {
    limiter: Arc<StreamLimiter>,
    acquired: bool,
}
impl BackpressureGuard {
    pub fn new(limiter: Arc<StreamLimiter>) -> Self {
        let acquired = limiter.try_acquire();
        Self { limiter, acquired }
    }
    pub fn acquired(&self) -> bool {
        self.acquired
    }
}
impl Drop for BackpressureGuard {
    fn drop(&mut self) {
        if self.acquired {
            self.limiter.release();
        }
    }
}

pub type Backpressure = BackpressureGuard;
pub type FlowGuard = BackpressureGuard;
