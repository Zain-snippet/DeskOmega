//! Mutual Ed25519 authentication for the connection handshake.
//!
//! Wire flow (all on reliable QUIC streams):
//!
//! 1. Client -> Agent: `Hello { device_id, versions }`
//! 2. Agent -> Client: `HelloAck { accepted }`
//! 3. Agent -> Client: `AuthChallenge { nonce: server_nonce }`
//! 4. Client -> Agent: `AuthResponse { response: client_pk || client_nonce,
//!    signature: Sign(client_sk, CLIENT_TRANSCRIPT) }`
//! 5. Agent verifies the client proof, checks that `Hello.device_id` is the
//!    hex prefix of `client_pk`, then issues a short-lived `SessionGrant`.
//! 6. Agent -> Client: `AuthResponse { response: server_pk,
//!    signature: Sign(server_sk, SERVER_TRANSCRIPT) }` proves the agent holds
//!    the key for its advertised `device_id` and binds the client's fresh
//!    nonce into the transcript.
//!
//! Transcripts are fixed-length, domain-separated and include both nonces so
//! a captured response cannot be replayed against a different connection.

use crate::error::SecurityError;
use crate::identity::{verify_with_public_key, DeviceIdentity};
use rand_core::{OsRng, RngCore};

const AUTH_DOMAIN: &[u8] = b"deskomega-auth-v1";
const CLIENT_LABEL: &[u8] = b"client";
const SERVER_LABEL: &[u8] = b"server";

/// Fresh 32-byte CSPRNG nonce.
pub fn random_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

fn transcript(
    label: &[u8],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_pk: &[u8; 32],
    server_pk: Option<&[u8; 32]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(AUTH_DOMAIN.len() + 1 + label.len() + 1 + 32 + 32 + 32 + 32);
    out.extend_from_slice(AUTH_DOMAIN);
    out.push(0);
    out.extend_from_slice(label);
    out.push(0);
    out.extend_from_slice(server_nonce);
    out.extend_from_slice(client_nonce);
    out.extend_from_slice(client_pk);
    if let Some(pk) = server_pk {
        out.extend_from_slice(pk);
    }
    out
}

/// Client proof bytes: `public_key (32) || client_nonce (32)`.
pub fn create_client_proof(
    identity: &DeviceIdentity,
    server_nonce: &[u8; 32],
) -> ([u8; 32], [u8; 32], Vec<u8>, Vec<u8>) {
    let public_key = identity.public_key();
    let client_nonce = random_nonce();
    let msg = transcript(CLIENT_LABEL, server_nonce, &client_nonce, &public_key, None);
    let signature = identity.sign(&msg).to_vec();
    let mut response = Vec::with_capacity(64);
    response.extend_from_slice(&public_key);
    response.extend_from_slice(&client_nonce);
    (public_key, client_nonce, response, signature)
}

/// Verify a client `AuthResponse` against the server nonce.
pub fn verify_client_proof(
    server_nonce: &[u8; 32],
    response: &[u8],
    signature: &[u8],
) -> Result<([u8; 32], [u8; 32]), SecurityError> {
    if response.len() != 64 {
        return Err(SecurityError::Crypto(
            "client auth response must be 64 bytes (pk || nonce)",
        ));
    }
    if signature.len() != 64 {
        return Err(SecurityError::Crypto(
            "client auth signature must be 64 bytes",
        ));
    }
    let mut client_pk = [0u8; 32];
    client_pk.copy_from_slice(&response[..32]);
    let mut client_nonce = [0u8; 32];
    client_nonce.copy_from_slice(&response[32..]);
    let mut sig = [0u8; 64];
    sig.copy_from_slice(signature);
    let msg = transcript(CLIENT_LABEL, server_nonce, &client_nonce, &client_pk, None);
    verify_with_public_key(&client_pk, &msg, &sig)?;
    Ok((client_pk, client_nonce))
}

/// Server proof of possession: returns `(response = server_pk, signature)`.
pub fn create_server_proof(
    identity: &DeviceIdentity,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_pk: &[u8; 32],
) -> (Vec<u8>, Vec<u8>) {
    let server_pk = identity.public_key();
    let msg = transcript(
        SERVER_LABEL,
        server_nonce,
        client_nonce,
        client_pk,
        Some(&server_pk),
    );
    (server_pk.to_vec(), identity.sign(&msg).to_vec())
}

/// Verify the agent's `AuthResponse`. If `expected_server_pk` is `Some`, the
/// key from the message must match it (pinned pairing) in addition to the
/// signature being valid.
pub fn verify_server_proof(
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    client_pk: &[u8; 32],
    expected_server_pk: Option<&[u8; 32]>,
    response: &[u8],
    signature: &[u8],
) -> Result<[u8; 32], SecurityError> {
    if response.len() != 32 {
        return Err(SecurityError::Crypto(
            "server auth response must be 32 bytes",
        ));
    }
    if signature.len() != 64 {
        return Err(SecurityError::Crypto(
            "server auth signature must be 64 bytes",
        ));
    }
    let mut server_pk = [0u8; 32];
    server_pk.copy_from_slice(response);
    if let Some(expected) = expected_server_pk {
        if expected != &server_pk {
            return Err(SecurityError::Crypto(
                "server identity key does not match pinned key",
            ));
        }
    }
    let mut sig = [0u8; 64];
    sig.copy_from_slice(signature);
    let msg = transcript(
        SERVER_LABEL,
        server_nonce,
        client_nonce,
        client_pk,
        Some(&server_pk),
    );
    verify_with_public_key(&server_pk, &msg, &sig)?;
    Ok(server_pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutual_auth_roundtrip() {
        let client = DeviceIdentity::generate();
        let server = DeviceIdentity::generate();
        let server_nonce = random_nonce();

        let (client_pk, client_nonce, response, signature) =
            create_client_proof(&client, &server_nonce);
        let (got_pk, got_nonce) =
            verify_client_proof(&server_nonce, &response, &signature).expect("client proof");
        assert_eq!(got_pk, client_pk);
        assert_eq!(got_nonce, client_nonce);

        let (srv_resp, srv_sig) = create_server_proof(&server, &server_nonce, &got_nonce, &got_pk);
        let pinned = server.public_key();
        let got_server = verify_server_proof(
            &server_nonce,
            &client_nonce,
            &client_pk,
            Some(&pinned),
            &srv_resp,
            &srv_sig,
        )
        .expect("server proof");
        assert_eq!(got_server, pinned);
    }

    #[test]
    fn replay_wrong_nonce_and_tamper_rejected() {
        let client = DeviceIdentity::generate();
        let server_nonce = random_nonce();
        let (client_pk, client_nonce, response, signature) =
            create_client_proof(&client, &server_nonce);

        // Wrong server nonce (replay against a new connection).
        let other_nonce = random_nonce();
        assert!(verify_client_proof(&other_nonce, &response, &signature).is_err());

        // Flipped signature bit.
        let mut bad_sig = signature.clone();
        bad_sig[0] ^= 1;
        assert!(verify_client_proof(&server_nonce, &response, &bad_sig).is_err());

        // Truncated fields.
        assert!(verify_client_proof(&server_nonce, &response[..63], &signature).is_err());
        assert!(verify_client_proof(&server_nonce, &response, &signature[..63]).is_err());

        // Server proof bound to wrong client nonce / wrong pinned key.
        let server = DeviceIdentity::generate();
        let (srv_resp, srv_sig) =
            create_server_proof(&server, &server_nonce, &client_nonce, &client_pk);
        let wrong_nonce = random_nonce();
        assert!(verify_server_proof(
            &server_nonce,
            &wrong_nonce,
            &client_pk,
            None,
            &srv_resp,
            &srv_sig
        )
        .is_err());
        let wrong_pin = DeviceIdentity::generate().public_key();
        assert!(verify_server_proof(
            &server_nonce,
            &client_nonce,
            &client_pk,
            Some(&wrong_pin),
            &srv_resp,
            &srv_sig
        )
        .is_err());
    }
}
