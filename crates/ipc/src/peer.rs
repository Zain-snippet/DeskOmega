//! Peer process identity and authorization policy for IPC endpoints.
//!
//! Identity is derived from the kernel's view of the named-pipe peer
//! (`GetNamedPipeClientProcessId` / `GetNamedPipeServerProcessId`) and the
//! peer process token/user SID + session id. Pipe names and ACLs are never
//! treated as proof of identity.

use crate::{IpcError, PeerIdentity};
use std::fmt;

/// Why a peer was rejected by [`PeerPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthError {
    SelfConnection,
    UserNotAllowed,
    SessionNotAllowed,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthError::SelfConnection => {
                write!(f, "peer is the same process (self-connection denied)")
            }
            AuthError::UserNotAllowed => write!(f, "peer user SID is not allowed"),
            AuthError::SessionNotAllowed => write!(f, "peer session id is not allowed"),
        }
    }
}

impl std::error::Error for AuthError {}

/// Explicit allow-list policy checked against kernel-derived peer identity.
///
/// * `allowed_user_sids` – canonical SID strings (`S-1-...`, compared
///   case-insensitively). An empty list denies everyone (fail closed).
/// * `allowed_sessions` – session ids permitted to connect. Empty denies all.
/// * `deny_self` – when true, peers whose pid equals this process are denied
///   (prevents a process from using its own service pipe as a confused deputy).
#[derive(Debug, Clone)]
pub struct PeerPolicy {
    allowed_user_sids: Vec<String>,
    allowed_sessions: Vec<u32>,
    deny_self: bool,
    self_pid: u32,
}

impl PeerPolicy {
    pub fn new(
        allowed_user_sids: Vec<String>,
        allowed_sessions: Vec<u32>,
        deny_self: bool,
    ) -> Self {
        Self {
            allowed_user_sids: allowed_user_sids
                .into_iter()
                .map(|s| s.trim().to_ascii_uppercase())
                .filter(|s| !s.is_empty())
                .collect(),
            allowed_sessions,
            deny_self,
            self_pid: crate::current_process_id(),
        }
    }

    /// Policy for the current user in the current session. `deny_self` is off
    /// so in-process tests can exercise the pipe; production endpoints enable
    /// it (or add additional SIDs/sessions).
    pub fn owner_only() -> Result<Self, IpcError> {
        let sid = crate::current_user_sid_string()?;
        let session = crate::current_session_id();
        Ok(Self::new(vec![sid], vec![session], false))
    }

    pub fn with_deny_self(mut self, deny: bool) -> Self {
        self.deny_self = deny;
        self
    }

    pub fn allowed_user_sids(&self) -> &[String] {
        &self.allowed_user_sids
    }

    pub fn allowed_sessions(&self) -> &[u32] {
        &self.allowed_sessions
    }

    pub fn authorize(&self, peer: &PeerIdentity) -> Result<(), AuthError> {
        if self.deny_self && peer.pid == self.self_pid {
            return Err(AuthError::SelfConnection);
        }
        if !self.allowed_sessions.contains(&peer.session_id) {
            return Err(AuthError::SessionNotAllowed);
        }
        let peer_sid = peer.user_sid.trim().to_ascii_uppercase();
        if self.allowed_user_sids.is_empty() || !self.allowed_user_sids.contains(&peer_sid) {
            return Err(AuthError::UserNotAllowed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(pid: u32, session: u32, sid: &str) -> PeerIdentity {
        PeerIdentity {
            pid,
            session_id: session,
            user_sid: sid.to_string(),
        }
    }

    #[test]
    fn explicit_sid_and_session_allowlist_is_enforced() {
        let policy = PeerPolicy::new(vec!["S-1-5-21-100-200-300-1001".into()], vec![1, 2], false);
        assert!(policy
            .authorize(&peer(100, 1, "s-1-5-21-100-200-300-1001"))
            .is_ok());
        assert_eq!(
            policy
                .authorize(&peer(100, 3, "S-1-5-21-100-200-300-1001"))
                .unwrap_err(),
            AuthError::SessionNotAllowed
        );
        assert_eq!(
            policy
                .authorize(&peer(100, 1, "S-1-5-21-999-999-999-1002"))
                .unwrap_err(),
            AuthError::UserNotAllowed
        );
        // Empty allow-list fails closed.
        let deny_all = PeerPolicy::new(vec![], vec![1], false);
        assert_eq!(
            deny_all
                .authorize(&peer(100, 1, "S-1-5-21-100-200-300-1001"))
                .unwrap_err(),
            AuthError::UserNotAllowed
        );
        let deny_sessions = PeerPolicy::new(vec!["S-1-5-18".into()], vec![], false);
        assert_eq!(
            deny_sessions
                .authorize(&peer(100, 0, "S-1-5-18"))
                .unwrap_err(),
            AuthError::SessionNotAllowed
        );
    }

    #[test]
    fn self_connection_denied_when_enabled() {
        let policy = PeerPolicy::owner_only().unwrap().with_deny_self(true);
        let sid = crate::current_user_sid_string().unwrap();
        let session = crate::current_session_id();
        let own = peer(crate::current_process_id(), session, &sid);
        assert_eq!(
            policy.authorize(&own).unwrap_err(),
            AuthError::SelfConnection
        );
        let other = peer(crate::current_process_id().wrapping_add(4), session, &sid);
        assert!(policy.authorize(&other).is_ok());
    }
}
