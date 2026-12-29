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
            _ => Err(SecurityError::InvalidGrant("expected SessionGrant message")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::{decode_frame, encode_frame};

    const SID: [u8; 16] = [0xAB; 16];

    fn grant(perms: u16, issued: u64, expires: u64, epoch: u64) -> SessionGrant {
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
        assert!(g.require(150, 9, Capability::ScreenView).is_ok());
        assert!(g.require(150, 9, Capability::KeyboardInput).is_ok());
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
            .authorize(150, 1, &[Capability::ScreenView, Capability::TcpTunnel])
            .is_err());
        let g2 = grant(
            Permissions::SCREEN_VIEW | Permissions::TCP_TUNNEL,
            100,
            200,
            1,
        );
        assert!(g2
            .authorize(150, 1, &[Capability::ScreenView, Capability::TcpTunnel])
            .is_ok());
    }

    #[test]
    fn chat_is_independent_from_every_other_capability() {
        use crate::Capability;
        let all = [
            (Permissions::SCREEN_VIEW, Capability::ScreenView),
            (Permissions::KEYBOARD_INPUT, Capability::KeyboardInput),
            (Permissions::MOUSE_INPUT, Capability::MouseInput),
            (Permissions::AUDIO, Capability::Audio),
            (Permissions::MIC, Capability::Mic),
            (Permissions::CLIPBOARD, Capability::Clipboard),
            (Permissions::FILE_TRANSFER, Capability::FileTransfer),
            (Permissions::TCP_TUNNEL, Capability::TcpTunnel),
            (Permissions::ADMIN, Capability::Admin),
            (Permissions::CHAT, Capability::Chat),
        ];
        // Every defined bit is distinct and appears once.
        let mut bits = 0u16;
        for (bit, cap) in all {
            assert_eq!(bit & bits, 0, "duplicate permission bit for {cap}");
            bits |= bit;
        }
        assert_eq!(bits, Permissions::KNOWN_BITS);
        assert_eq!(Permissions::all().bits(), Permissions::KNOWN_BITS);

        // Holding any subset that excludes CHAT never authorizes chat, and
        // holding CHAT alone never authorizes any other capability.
        for (bit, cap) in all {
            if cap == Capability::Chat {
                continue;
            }
            let g = grant(Permissions::SCREEN_VIEW | bit, 100, 200, 1);
            assert_eq!(
                g.require(150, 1, Capability::Chat),
                Err(SecurityError::PermissionDenied(Capability::Chat)),
                "{cap} must not imply chat"
            );
        }
        let chat_only = grant(Permissions::CHAT, 100, 200, 1);
        assert!(chat_only.require(150, 1, Capability::Chat).is_ok());
        for (_, cap) in all {
            if cap == Capability::Chat {
                continue;
            }
            assert_eq!(
                chat_only.require(150, 1, cap),
                Err(SecurityError::PermissionDenied(cap)),
                "chat must not imply {cap}"
            );
        }
    }

    #[test]
    fn chat_grant_roundtrips_u16_permission_field() {
        let g = grant(
            Permissions::SCREEN_VIEW | Permissions::CHAT | Permissions::FILE_TRANSFER,
            1000,
            5000,
            7,
        );
        assert_eq!(
            g.permissions().bits(),
            Permissions::SCREEN_VIEW | Permissions::CHAT | Permissions::FILE_TRANSFER
        );
        assert!(g.permissions().contains(Permissions::CHAT));
        assert!(g.has_permission(Capability::Chat));
        let bytes = encode_frame(7, &g.to_message()).unwrap();
        let frame = decode_frame(&bytes).unwrap();
        let decoded = SessionGrant::from_message(&frame.message).unwrap();
        assert_eq!(decoded, g);
        assert!(decoded.permissions().contains(Permissions::CHAT));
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
    fn every_feature_capability_denies_all_others_and_enforces_ttl_and_revocation() {
        use crate::Capability;
        let all = [
            (Permissions::SCREEN_VIEW, Capability::ScreenView),
            (Permissions::KEYBOARD_INPUT, Capability::KeyboardInput),
            (Permissions::MOUSE_INPUT, Capability::MouseInput),
            (Permissions::AUDIO, Capability::Audio),
            (Permissions::MIC, Capability::Mic),
            (Permissions::CLIPBOARD, Capability::Clipboard),
            (Permissions::FILE_TRANSFER, Capability::FileTransfer),
            (Permissions::TCP_TUNNEL, Capability::TcpTunnel),
            (Permissions::ADMIN, Capability::Admin),
            (Permissions::CHAT, Capability::Chat),
        ];
        for (bit, granted) in all {
            let g = grant(bit, 100, 200, 3);
            assert!(
                g.require(150, 3, granted).is_ok(),
                "{granted} should be allowed"
            );
            for (_, other) in all {
                if other == granted {
                    continue;
                }
                assert_eq!(
                    g.require(150, 3, other),
                    Err(SecurityError::PermissionDenied(other)),
                    "{granted}-only grant must deny {other}"
                );
                // Denial must hold at every time/epoch, never just at the probe point.
                assert_eq!(
                    g.require(199, 3, other),
                    Err(SecurityError::PermissionDenied(other))
                );
                assert_eq!(
                    g.require(150, 4, other),
                    Err(SecurityError::EpochMismatch {
                        expected: 3,
                        actual: 4
                    })
                );
            }
            // Expiry boundary applies to the granted capability too.
            assert_eq!(
                g.require(200, 3, granted),
                Err(SecurityError::GrantExpired {
                    now_ms: 200,
                    expires_at_ms: 200
                })
            );
            assert_eq!(
                g.require(99, 3, granted),
                Err(SecurityError::GrantNotYetValid {
                    now_ms: 99,
                    issued_at_ms: 100
                })
            );
            // A zero-permission grant cannot even be constructed (so a
            // PermissionUpdate revoking to 0 can never be mistaken for a
            // usable grant), and an empty permission set never grants any bit.
            assert!(SessionGrant::issue(SID, 3, Permissions::from_bits(0), 100, 200).is_err());
            let revoked = Permissions::from_bits(0);
            assert!(revoked.is_empty());
            assert!(!revoked.contains(bit));
        }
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
