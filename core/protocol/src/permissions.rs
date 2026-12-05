use serde::{Deserialize, Serialize};

/// Explicit, least-privilege session permissions controlled by the host device.
///
/// A viewer may request permissions, but effective permissions are always bounded
/// by `host_policy.intersect(requested)` and may be revoked mid-session.
#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionPermissions {
    pub view_screen: bool,
    pub remote_input: bool,
    pub file_transfer: bool,
    pub clipboard_sync: bool,
    pub audio_stream: bool,
}

impl SessionPermissions {
    pub fn view_only() -> Self {
        Self {
            view_screen: true,
            remote_input: false,
            file_transfer: false,
            clipboard_sync: false,
            audio_stream: false,
        }
    }

    pub fn full_control() -> Self {
        Self {
            view_screen: true,
            remote_input: true,
            file_transfer: true,
            clipboard_sync: true,
            audio_stream: true,
        }
    }

    pub fn revoke_all() -> Self {
        Self {
            view_screen: false,
            remote_input: false,
            file_transfer: false,
            clipboard_sync: false,
            audio_stream: false,
        }
    }

    /// Returns the intersection so a peer can never escalate beyond host-granted bounds.
    pub fn intersect(self, requested: Self) -> Self {
        Self {
            view_screen: self.view_screen && requested.view_screen,
            remote_input: self.remote_input && requested.remote_input,
            file_transfer: self.file_transfer && requested.file_transfer,
            clipboard_sync: self.clipboard_sync && requested.clipboard_sync,
            audio_stream: self.audio_stream && requested.audio_stream,
        }
    }

    pub fn has_any(&self) -> bool {
        self.view_screen
            || self.remote_input
            || self.file_transfer
            || self.clipboard_sync
            || self.audio_stream
    }
}

impl Default for SessionPermissions {
    fn default() -> Self {
        Self::view_only()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersection_prevents_privilege_escalation() {
        let host_allowed = SessionPermissions::view_only();
        let requested = SessionPermissions::full_control();
        let effective = host_allowed.intersect(requested);
        assert_eq!(effective, SessionPermissions::view_only());
        assert!(!effective.remote_input);
        assert!(!effective.file_transfer);
    }

    #[test]
    fn revoke_all_clears_every_capability() {
        let perms = SessionPermissions::revoke_all();
        assert!(!perms.has_any());
    }
}
