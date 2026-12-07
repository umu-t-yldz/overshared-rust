//! A token-bucket rate limiter for throttling outbound SMB connections.
//!
//! Engagements often need to cap how fast ShareMapper opens new sessions — to stay under
//! detection thresholds, or to avoid tripping account lockout when authenticating to many hosts.
//! [`RateLimiter::acquire`] blocks a worker until a token is available, smoothing the connection
//! rate across the rayon pool. The token accounting is a pure function of wall-clock time, so it
//! is unit-tested deterministically with synthetic `Instant`s (no real sleeping).

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A shared, thread-safe rate limiter. Construct with [`RateLimiter::per_second`] (or
/// [`RateLimiter::unlimited`]); share it by reference across worker threads.
pub struct RateLimiter {
    // `None` = unlimited (every `acquire` returns immediately).
    bucket: Option<Mutex<Bucket>>,
}

struct Bucket {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last: Instant,
}

impl Bucket {
    fn refill(&mut self, now: Instant) {
        let dt = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + dt * self.refill_per_sec).min(self.capacity);
        self.last = now;
    }

    /// Try to take one token as of `now`. `Ok(())` if a token was consumed; `Err(wait)` with how
    /// long until the next token frees up otherwise.
    fn try_take(&mut self, now: Instant) -> Result<(), Duration> {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - self.tokens;
            Err(Duration::from_secs_f64(needed / self.refill_per_sec))
        }
    }
}

impl RateLimiter {
    /// No throttling: every [`acquire`](Self::acquire) returns immediately.
    pub fn unlimited() -> Self {
        Self { bucket: None }
    }

    /// Allow at most `rate` acquisitions per second (with a burst up to `rate`). A non-positive or
    /// non-finite `rate` yields an [unlimited](Self::unlimited) limiter.
    pub fn per_second(rate: f64) -> Self {
        if rate <= 0.0 || !rate.is_finite() {
            return Self::unlimited();
        }
        let capacity = rate.max(1.0);
        Self {
            bucket: Some(Mutex::new(Bucket {
                tokens: capacity,
                capacity,
                refill_per_sec: rate,
                last: Instant::now(),
            })),
        }
    }

    /// Block the calling thread until a token is available, then consume it. Returns immediately
    /// when unlimited.
    pub fn acquire(&self) {
        let Some(m) = &self.bucket else {
            return;
        };
        loop {
            let wait = {
                let mut b = m.lock().unwrap_or_else(|e| e.into_inner());
                match b.try_take(Instant::now()) {
                    Ok(()) => return,
                    Err(w) => w,
                }
            };
            // Cap a single sleep so a huge computed wait can't hang a worker indefinitely.
            std::thread::sleep(wait.min(Duration::from_secs(1)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_throttle_and_refill() {
        let base = Instant::now();
        let mut b = Bucket {
            tokens: 5.0,
            capacity: 5.0,
            refill_per_sec: 10.0,
            last: base,
        };
        // Five immediate takes exhaust the burst.
        for _ in 0..5 {
            assert!(b.try_take(base).is_ok());
        }
        // The sixth is refused and asks for ~0.1s (one token at 10/s).
        let wait = b.try_take(base).unwrap_err();
        assert!((wait.as_secs_f64() - 0.1).abs() < 1e-9, "wait was {wait:?}");
        // After 0.3s, three tokens have refilled.
        let t = base + Duration::from_millis(300);
        assert!(b.try_take(t).is_ok());
        assert!(b.try_take(t).is_ok());
        assert!(b.try_take(t).is_ok());
        assert!(b.try_take(t).is_err());
    }

    #[test]
    fn refill_is_capped_at_capacity() {
        let base = Instant::now();
        let mut b = Bucket {
            tokens: 0.0,
            capacity: 2.0,
            refill_per_sec: 10.0,
            last: base,
        };
        // Five seconds would refill 50 tokens, but the bucket caps at its capacity.
        b.refill(base + Duration::from_secs(5));
        assert_eq!(b.tokens, 2.0);
    }

    #[test]
    fn nonpositive_or_nonfinite_rate_is_unlimited() {
        assert!(RateLimiter::per_second(0.0).bucket.is_none());
        assert!(RateLimiter::per_second(-5.0).bucket.is_none());
        assert!(RateLimiter::per_second(f64::NAN).bucket.is_none());
        assert!(RateLimiter::per_second(f64::INFINITY).bucket.is_none());
    }

    #[test]
    fn unlimited_acquire_never_blocks() {
        let r = RateLimiter::unlimited();
        for _ in 0..10_000 {
            r.acquire(); // must be effectively instant
        }
    }

    #[test]
    fn positive_rate_starts_full() {
        let r = RateLimiter::per_second(4.0);
        let b = r.bucket.as_ref().unwrap().lock().unwrap();
        assert_eq!(b.capacity, 4.0);
        assert_eq!(b.tokens, 4.0);
        assert_eq!(b.refill_per_sec, 4.0);
    }
}
