use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Backoff {
    pub base: Duration,
    pub max: Duration,
    pub current: Duration,
    pub factor: f64,
    pub jitter: f64,
    attempts: u32,
}

impl Backoff {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base,
            max,
            current: base,
            factor: 2.0,
            jitter: 0.2,
            attempts: 0,
        }
    }
    pub fn with_jitter(mut self, jitter: f64) -> Self {
        self.jitter = jitter.clamp(0.0, 1.0);
        self
    }
    pub fn with_factor(mut self, factor: f64) -> Self {
        self.factor = factor.max(1.0);
        self
    }
    pub fn next_backoff(&mut self) -> Duration {
        let delay = self.current;
        self.attempts += 1;
        let jittered = apply_jitter(delay, self.jitter);
        let next = Duration::from_secs_f64(
            (self.current.as_secs_f64() * self.factor).min(self.max.as_secs_f64()),
        );
        self.current = next.max(self.base);
        jittered.min(self.max)
    }
    pub fn next_delay(&mut self) -> Duration {
        self.next_backoff()
    }
    pub fn reset(&mut self) {
        self.current = self.base;
        self.attempts = 0;
    }
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

pub fn apply_jitter(delay: Duration, jitter: f64) -> Duration {
    let jitter = jitter.clamp(0.0, 1.0);
    // Center the jitter around 1.0 so backoff can both increase and decrease
    // within the configured range instead of always being skewed high.
    let factor = 1.0 + jitter * (rand::random::<f64>() - 0.5);
    Duration::from_secs_f64(delay.as_secs_f64() * factor)
}
pub fn jittered(delay: Duration, jitter: f64) -> Duration {
    apply_jitter(delay, jitter)
}
pub fn jitter(delay: Duration, jitter: f64) -> Duration {
    apply_jitter(delay, jitter)
}
pub fn full_jitter(delay: Duration, frac: f64) -> Duration {
    Duration::from_secs_f64(delay.as_secs_f64() * frac.clamp(0.0, 1.0))
}
pub fn equal_jitter(delay: Duration, frac: f64) -> Duration {
    let half = delay.as_secs_f64() / 2.0;
    Duration::from_secs_f64(half + half * frac.clamp(0.0, 1.0))
}

#[derive(Debug, Clone)]
pub struct ReconnectPolicy {
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub jitter: f64,
    pub max_attempts: u32,
}
impl ReconnectPolicy {
    pub fn new(base: Duration, max: Duration) -> Self {
        Self {
            base_delay: base,
            max_delay: max,
            jitter: 0.2,
            max_attempts: 0,
        }
    }
    pub fn backoff(&self) -> Backoff {
        Backoff::new(self.base_delay, self.max_delay).with_jitter(self.jitter)
    }
}

pub type BackoffPolicy = Backoff;
pub type ReconnectBackoff = Backoff;
pub type JitterPolicy = ReconnectPolicy;
pub type ReconnectStrategy = ReconnectPolicy;
