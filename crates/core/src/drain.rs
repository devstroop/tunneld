use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;

#[derive(Debug, Clone)]
pub struct DrainController {
    in_flight: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl DrainController {
    pub fn new() -> Self {
        Self {
            in_flight: Arc::new(AtomicUsize::new(0)),
            notify: Arc::new(Notify::new()),
        }
    }
    pub fn track(&self) -> DrainGuard {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        DrainGuard {
            inner: self.clone(),
        }
    }
    pub fn increment(&self) {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }
    pub fn decrement(&self) {
        // fetch_update returns Ok(previous_value) on success. Only a real
        // 1 -> 0 transition should wake drain() waiters.
        if let Ok(prev) = self
            .in_flight
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                Some(n.saturating_sub(1))
            })
        {
            if prev == 1 {
                self.notify.notify_waiters();
            }
        }
    }
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }
    pub async fn drain(&self) {
        loop {
            // Create the notified future and register it as a waiter *before*
            // inspecting the counter. `Notify::notified()` only adds the waiter
            // to the list when polled, so we must call `enable()` (which
            // performs that registration without consuming the task's waker
            // context) before the counter check. Otherwise a concurrent
            // decrement that transitions the count to zero in the window between
            // creating the future and awaiting it would call `notify_waiters()`
            // with no registered waiter, losing the wakeup and hanging drain().
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.in_flight() == 0 {
                return;
            }
            notified.await;
        }
    }
    pub async fn drain_with_timeout(&self, timeout: Duration) -> bool {
        tokio::time::timeout(timeout, self.drain()).await.is_ok()
    }
    pub async fn wait(&self) {
        self.drain().await;
    }
    pub async fn wait_for_drain(&self, timeout: Duration) -> bool {
        self.drain_with_timeout(timeout).await
    }
}

impl Default for DrainController {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug)]
pub struct DrainGuard {
    inner: DrainController,
}
impl Drop for DrainGuard {
    fn drop(&mut self) {
        self.inner.decrement();
    }
}

pub type DrainTracker = DrainController;
pub type DrainHandle = DrainGuard;
pub type InFlightTracker = DrainController;
pub type InFlightGuard = DrainGuard;
