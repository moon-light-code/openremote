use std::collections::{HashMap, VecDeque};

use crate::SecurityError;

#[derive(Clone, Debug)]
pub struct RateLimitConfig {
    pub max_attempts_per_window: usize,
    pub window_ms: u64,
    pub lockout_threshold: u32,
    pub base_lockout_ms: u64,
    pub max_lockout_ms: u64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_attempts_per_window: 10,
            window_ms: 60_000,
            lockout_threshold: 5,
            base_lockout_ms: 5_000,
            max_lockout_ms: 900_000,
        }
    }
}

#[derive(Default)]
struct PeerAttemptState {
    timestamps_ms: VecDeque<u64>,
    failure_streak: u32,
    locked_until_ms: u64,
}

/// Rate limiter and exponential brute-force lockout tracker keyed by peer or IP.
pub struct AuthRateLimiter {
    config: RateLimitConfig,
    peers: HashMap<String, PeerAttemptState>,
}

impl AuthRateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        Self {
            config,
            peers: HashMap::new(),
        }
    }

    pub fn check_allowed(&mut self, key: &str, now_ms: u64) -> Result<(), SecurityError> {
        let state = self.peers.entry(key.to_string()).or_default();
        if now_ms < state.locked_until_ms {
            return Err(SecurityError::RateLimited {
                retry_after_ms: state.locked_until_ms - now_ms,
            });
        }
        let cutoff = now_ms.saturating_sub(self.config.window_ms);
        while let Some(&front) = state.timestamps_ms.front() {
            if front < cutoff {
                state.timestamps_ms.pop_front();
            } else {
                break;
            }
        }
        if state.timestamps_ms.len() >= self.config.max_attempts_per_window {
            let earliest = *state.timestamps_ms.front().unwrap_or(&now_ms);
            let retry_after_ms = earliest
                .saturating_add(self.config.window_ms)
                .saturating_sub(now_ms)
                .max(1);
            return Err(SecurityError::RateLimited { retry_after_ms });
        }
        state.timestamps_ms.push_back(now_ms);
        Ok(())
    }

    pub fn record_failure(&mut self, key: &str, now_ms: u64) {
        let state = self.peers.entry(key.to_string()).or_default();
        state.failure_streak = state.failure_streak.saturating_add(1);
        if state.failure_streak >= self.config.lockout_threshold {
            let exp = (state.failure_streak - self.config.lockout_threshold).min(16);
            let factor = 1u64 << exp;
            let lockout = self
                .config
                .base_lockout_ms
                .saturating_mul(factor)
                .min(self.config.max_lockout_ms);
            state.locked_until_ms = now_ms.saturating_add(lockout);
        }
    }

    pub fn record_success(&mut self, key: &str) {
        if let Some(state) = self.peers.get_mut(key) {
            state.failure_streak = 0;
            state.locked_until_ms = 0;
        }
    }
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(RateLimitConfig::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brute_force_failures_trigger_exponential_lockout() {
        let mut limiter = AuthRateLimiter::new(RateLimitConfig {
            max_attempts_per_window: 20,
            window_ms: 60_000,
            lockout_threshold: 3,
            base_lockout_ms: 2_000,
            max_lockout_ms: 32_000,
        });

        let key = "peer-attacker";
        for t in [1_000, 1_100, 1_200] {
            assert!(limiter.check_allowed(key, t).is_ok());
            limiter.record_failure(key, t);
        }
        assert!(matches!(
            limiter.check_allowed(key, 1_500),
            Err(SecurityError::RateLimited { .. })
        ));
        assert!(limiter.check_allowed(key, 3_300).is_ok());

        limiter.record_failure(key, 3_300);
        assert!(matches!(
            limiter.check_allowed(key, 5_000),
            Err(SecurityError::RateLimited { .. })
        ));
        assert!(limiter.check_allowed(key, 7_400).is_ok());
    }
}
