use crate::SecurityError;

/// Sliding 128-sequence replay protection window.
///
/// Supports `peek_check` before AEAD tag verification and `commit` after
/// authentication so unauthenticated spoofed sequence numbers cannot poison the window.
#[derive(Debug, Default)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u128,
}

impl ReplayWindow {
    pub const WINDOW_SIZE: u64 = 128;

    pub fn new() -> Self {
        Self::default()
    }

    pub fn peek_check(&self, seq: u64) -> Result<(), SecurityError> {
        if seq == 0 {
            return Err(SecurityError::ReplayRejected(seq));
        }
        if seq > self.highest_seq {
            return Ok(());
        }
        let diff = self.highest_seq - seq;
        if diff >= Self::WINDOW_SIZE {
            return Err(SecurityError::ReplayRejected(seq));
        }
        if (self.bitmap & (1u128 << diff)) != 0 {
            return Err(SecurityError::ReplayRejected(seq));
        }
        Ok(())
    }

    pub fn commit(&mut self, seq: u64) -> Result<(), SecurityError> {
        self.peek_check(seq)?;
        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= Self::WINDOW_SIZE {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
        } else {
            let diff = self.highest_seq - seq;
            self.bitmap |= 1u128 << diff;
        }
        Ok(())
    }

    pub fn check_and_accept(&mut self, seq: u64) -> Result<(), SecurityError> {
        self.commit(seq)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_allows_out_of_order_and_blocks_duplicates() {
        let mut rw = ReplayWindow::new();
        assert!(rw.check_and_accept(0).is_err());
        assert!(rw.check_and_accept(1).is_ok());
        assert!(rw.check_and_accept(5).is_ok());
        assert!(rw.check_and_accept(3).is_ok());
        assert!(rw.check_and_accept(3).is_err());
        assert!(rw.check_and_accept(5).is_err());

        assert!(rw.check_and_accept(200).is_ok());
        assert!(rw.check_and_accept(10).is_err());
    }

    #[test]
    fn peek_does_not_advance_window_until_commit() {
        let mut rw = ReplayWindow::new();
        assert!(rw.commit(10).is_ok());
        assert!(rw.peek_check(500).is_ok());
        assert!(rw.check_and_accept(9).is_ok());
    }
}
