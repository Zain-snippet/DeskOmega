//! Capability-based `SessionGrant`.
//!
//! The receiving endpoint calls [`SessionGrant::require`] (or [`authorize`])
//! **on every single action**. UI state is never a security boundary: hiding
//! a control does not grant or deny anything.

use crate::error::{Capability, SecurityError};
use protocol::{Message, Permissions, SessionGrantPayload};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrant {
    payload: SessionGrantPayload,
}

impl SessionGrant {
    /// Validate and wrap a wire grant payload.
    pub fn new(payload: SessionGrantPayload) -> Result<Self, SecurityError> {
        if payload.expires_at_ms <= payload.issued_at_ms {
            return Err(SecurityError::InvalidGrant(
                "expires_at_ms must be greater than issued_at_ms",
            ));
        }
        if payload.permissions.is_empty() {
            return Err(SecurityError::InvalidGrant(
                "grant must include at least one permission",
            ));
        }
        if payload.session_id == [0u8; 16] {
            return Err(SecurityError::InvalidGrant("session_id must be non-zero"));
        }
        Ok(Self { payload })
    }

    /// Build a grant from parts (convenience for issuers/tests).
    pub fn issue(
        session_id: [u8; 16],
        session_epoch: u64,
        permissions: Permissions,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<Self, SecurityError> {
        Self::new(SessionGrantPayload {
            session_id,
            session_epoch,
            permissions,
            issued_at_ms,
            expires_at_ms,
        })
    }

    pub fn payload(&self) -> &SessionGrantPayload {
        &self.payload
    }

    pub fn session_id(&self) -> &[u8; 16] {
        &self.payload.session_id
    }

    pub fn session_epoch(&self) -> u64 {
        self.payload.session_epoch
    }

    pub fn permissions(&self) -> Permissions {
        self.payload.permissions
    }

    pub fn issued_at_ms(&self) -> u64 {
        self.payload.issued_at_ms
    }

    pub fn expires_at_ms(&self) -> u64 {
        self.payload.expires_at_ms
    }

    /// Time-window validity only (`issued_at_ms <= now < expires_at_ms`).
    pub fn is_valid(&self, now_ms: u64) -> bool {
        now_ms >= self.payload.issued_at_ms && now_ms < self.payload.expires_at_ms
    }

    pub fn has_permission(&self, capability: Capability) -> bool {
        self.payload.permissions.contains(capability.bit())
    }

    /// Enforce time validity, epoch binding and one capability.
    ///
    /// Checks, in order: not-yet-valid, expired, session epoch mismatch,
    /// missing capability. Returns `Ok(())` only if all pass.
    pub fn require(
        &self,
        now_ms: u64,
        session_epoch: u64,
        capability: Capability,
    ) -> Result<(), SecurityError> {
        if now_ms < self.payload.issued_at_ms {
            return Err(SecurityError::GrantNotYetValid {
                now_ms,
                issued_at_ms: self.payload.issued_at_ms,
            });
        }
        if now_ms >= self.payload.expires_at_ms {
            return Err(SecurityError::GrantExpired {
                now_ms,
                expires_at_ms: self.payload.expires_at_ms,
            });
        }
        if session_epoch != self.payload.session_epoch {
            return Err(SecurityError::EpochMismatch {
                expected: self.payload.session_epoch,
                actual: session_epoch,
            });
        }
        if !self.has_permission(capability) {
            return Err(SecurityError::PermissionDenied(capability));
        }
        Ok(())
    }

    /// Enforce that *all* listed capabilities are held for the given epoch.
    pub fn authorize(
        &self,
        now_ms: u64,
        session_epoch: u64,
        capabilities: &[Capability],
    ) -> Result<(), SecurityError> {
        for cap in capabilities {
            self.require(now_ms, session_epoch, *cap)?;
        }
        Ok(())
    }

    /// Encode as a protocol `SessionGrant` message payload.
    pub fn to_message(&self) -> Message {
        Message::SessionGrant(self.payload.clone())
    }

    /// Decode + validate a `SessionGrant` protocol message.
    pub fn from_message(message: &Message) -> Result<Self, SecurityError> {
        match message {
            Message::SessionGrant(p) => Self::new(p.clone()),
            _ => Err(SecurityError::InvalidGrant(
                "expected SessionGrant message",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{encode_frame, decode_frame};

    const SID: [u8; 16] = [0xAB; 16];

    fn grant(perms: u8, issued: u64, expires: u64, epoch: u64) -> SessionGrant {
        SessionGrant::issue(SID, epoch, Permissions::from_bits(perms), issued, expires).unwrap()
    }

    #[test]
    fn valid_grant_allows_granted_capability() {
        let g = grant(
            Permissions::SCREEN_VIEW | Permissions::KEYBOARD_INPUT,
            100,
            200,
            9,
        );
        assert!(g.is_valid(150));
        assert!(g
            .require(150, 9, Capability::ScreenView)
            .is_ok());
        assert!(g
            .require(150, 9, Capability::KeyboardInput)
            .is_ok());
    }

    #[test]
    fn expired_and_not_yet_valid_rejected() {
        let g = grant(Permissions::SCREEN_VIEW, 100, 200, 1);
        assert!(matches!(
            g.require(200, 1, Capability::ScreenView),
            Err(SecurityError::GrantExpired { .. })
        ));
        assert!(matches!(
            g.require(99, 1, Capability::ScreenView),
            Err(SecurityError::GrantNotYetValid { .. })
        ));
        assert!(!g.is_valid(200));
        assert!(!g.is_valid(99));
    }

    #[test]
    fn epoch_mismatch_rejected() {
        let g = grant(Permissions::SCREEN_VIEW, 100, 200, 5);
        assert_eq!(
            g.require(150, 6, Capability::ScreenView),
            Err(SecurityError::EpochMismatch {
                expected: 5,
                actual: 6
            })
        );
    }

    #[test]
    fn missing_capability_rejected() {
        let g = grant(Permissions::SCREEN_VIEW, 100, 200, 1);
        assert_eq!(
            g.require(150, 1, Capability::KeyboardInput),
            Err(SecurityError::PermissionDenied(Capability::KeyboardInput))
        );
        assert_eq!(
            g.require(150, 1, Capability::MouseInput),
            Err(SecurityError::PermissionDenied(Capability::MouseInput))
        );
    }

    #[test]
    fn admin_and_tunnel_are_independent() {
        let g = grant(Permissions::SCREEN_VIEW, 100, 200, 1);
        assert!(g
            .authorize(
                150,
                1,
                &[Capability::ScreenView, Capability::TcpTunnel]
            )
            .is_err());
        let g2 = grant(
            Permissions::SCREEN_VIEW | Permissions::TCP_TUNNEL,
            100,
            200,
            1,
        );
        assert!(g2
            .authorize(
                150,
                1,
                &[Capability::ScreenView, Capability::TcpTunnel]
            )
            .is_ok());
    }

    #[test]
    fn invalid_grant_construction_rejected() {
        assert!(SessionGrant::new(SessionGrantPayload {
            session_id: SID,
            session_epoch: 1,
            permissions: Permissions::all(),
            issued_at_ms: 100,
            expires_at_ms: 100,
        })
        .is_err());
        assert!(SessionGrant::new(SessionGrantPayload {
            session_id: SID,
            session_epoch: 1,
            permissions: Permissions::from_bits(0),
            issued_at_ms: 100,
            expires_at_ms: 200,
        })
        .is_err());
        assert!(SessionGrant::new(SessionGrantPayload {
            session_id: [0u8; 16],
            session_epoch: 1,
            permissions: Permissions::all(),
            issued_at_ms: 100,
            expires_at_ms: 200,
        })
        .is_err());
    }

    #[test]
    fn grant_roundtrips_over_protocol_frame() {
        let g = grant(
            Permissions::SCREEN_VIEW | Permissions::MOUSE_INPUT,
            1000,
            5000,
            77,
        );
        let bytes = encode_frame(77, &g.to_message()).unwrap();
        let frame = decode_frame(&bytes).unwrap();
        let decoded = SessionGrant::from_message(&frame.message).unwrap();
        assert_eq!(decoded, g);
        assert_eq!(decoded.session_epoch(), 77);
    }
}
