//! Signed update manifests with publisher pinning, artifact SHA-256
//! verification, trusted channels and rollback/downgrade protection.
//!
//! ## Manifest format (strict canonical ASCII, LF terminated)
//!
//! ```text
//! deskomega-manifest-v1
//! publisher <64-hex Ed25519 publisher public key>
//! channel <trusted channel name, [a-z0-9_-]{1,32}>
//! sequence <u64 decimal, monotonic anti-rollback counter>
//! version <major>.<minor>.<patch>
//! created_ms <u64 decimal>
//! artifact <file-name> <size-bytes> <64-hex sha256>
//! ... (1..=32 artifact lines)
//! signature <128-hex Ed25519 signature>
//! ```
//!
//! The signature covers everything before the `signature` line, prefixed with
//! the domain separator `DeskOmega.update-manifest.v1\n` (so a manifest
//! signature can never be confused with handshake or auth signatures).
//!
//! Verification order ([`verify_update`]):
//! 1. strict structural parse (no duplicate/unknown fields, no CR, no
//!    trailing data, safe artifact names);
//! 2. publisher key must equal the caller's pinned trusted key;
//! 3. Ed25519 signature must verify over the manifest;
//! 4. channel must be in the caller's trusted channel allow-list;
//! 5. every artifact file must exist, have the declared size and match the
//!    declared SHA-256;
//! 6. rollback protection: the monotonic `sequence` (and `version`) must not
//!    regress relative to the DPAPI-protected [`UpdateState`].
//!
//! Only after all checks pass does [`verify_update`] (with `accept = true`)
//! persist the new state. No artifact is ever executed by this module.

use crate::identity::{hex_encode, parse_hex_key, DeviceIdentity};
use crate::store::{self, StoreError};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use subtle::ConstantTimeEq;

pub const MANIFEST_HEADER: &str = "deskomega-manifest-v1";
pub const SIGNING_DOMAIN: &[u8] = b"DeskOmega.update-manifest.v1\n";
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
pub const MAX_ARTIFACTS: usize = 32;
pub const MAX_ARTIFACT_NAME_LEN: usize = 128;
pub const MAX_ARTIFACT_BYTES: u64 = 8 * 1024 * 1024 * 1024;
pub const MAX_CHANNEL_LEN: usize = 32;
pub const UPDATE_STATE_MAGIC: &[u8; 8] = b"DOUPST1\0";
const UPDATE_STATE_VERSION: u8 = 1;

const ARTIFACT_HASH_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateError {
    Malformed(String),
    SignatureInvalid,
    PublisherMismatch,
    UntrustedChannel(String),
    Rollback(String),
    ChannelMismatch { state: String, manifest: String },
    Artifact(String),
    Io(String),
    Store(String),
}

impl core::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UpdateError::Malformed(m) => write!(f, "malformed update manifest: {m}"),
            UpdateError::SignatureInvalid => write!(f, "update manifest signature is invalid"),
            UpdateError::PublisherMismatch => {
                write!(
                    f,
                    "update manifest publisher does not match the pinned publisher key"
                )
            }
            UpdateError::UntrustedChannel(c) => write!(f, "update channel '{c}' is not trusted"),
            UpdateError::Rollback(m) => write!(f, "update rejected by rollback protection: {m}"),
            UpdateError::ChannelMismatch { state, manifest } => write!(
                f,
                "update channel '{manifest}' does not match the last accepted channel '{state}'"
            ),
            UpdateError::Artifact(m) => write!(f, "artifact verification failed: {m}"),
            UpdateError::Io(m) => write!(f, "update I/O error: {m}"),
            UpdateError::Store(m) => write!(f, "update state store error: {m}"),
        }
    }
}

impl std::error::Error for UpdateError {}

impl From<StoreError> for UpdateError {
    fn from(e: StoreError) -> Self {
        UpdateError::Store(e.to_string())
    }
}

/// One artifact entry of a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactRef {
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Parsed, self-consistent update manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    publisher: [u8; 32],
    channel: String,
    sequence: u64,
    version: (u32, u32, u32),
    created_ms: u64,
    artifacts: Vec<ArtifactRef>,
    raw_sha256: [u8; 32],
}

pub fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

fn is_valid_channel(channel: &str) -> bool {
    !channel.is_empty()
        && channel.len() <= MAX_CHANNEL_LEN
        && channel
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_artifact_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_ARTIFACT_NAME_LEN || name == "." || name == ".." {
        return false;
    }
    if name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    let mut has_alnum = false;
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() {
            has_alnum = true;
        } else if !(b == b'.' || b == b'_' || b == b'-') {
            // No path separators, colons, spaces or wildcard characters.
            return false;
        }
    }
    has_alnum
}

fn parse_u64_strict(value: &str) -> Result<u64, UpdateError> {
    if value.is_empty() || value.len() > 20 {
        return Err(UpdateError::Malformed(format!("invalid integer '{value}'")));
    }
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::Malformed(format!("invalid integer '{value}'")));
    }
    if value.len() > 1 && value.starts_with('0') {
        return Err(UpdateError::Malformed(format!(
            "integer '{value}' has a leading zero"
        )));
    }
    value
        .parse::<u64>()
        .map_err(|_| UpdateError::Malformed(format!("integer '{value}' out of range")))
}

fn parse_u32_strict(value: &str) -> Result<u32, UpdateError> {
    if value.is_empty() || value.len() > 10 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UpdateError::Malformed(format!(
            "invalid component '{value}'"
        )));
    }
    if value.len() > 1 && value.starts_with('0') {
        return Err(UpdateError::Malformed(format!(
            "component '{value}' has a leading zero"
        )));
    }
    value
        .parse::<u32>()
        .map_err(|_| UpdateError::Malformed(format!("component '{value}' out of range")))
}

fn parse_version(value: &str) -> Result<(u32, u32, u32), UpdateError> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 3 {
        return Err(UpdateError::Malformed(format!(
            "version '{value}' must be major.minor.patch"
        )));
    }
    Ok((
        parse_u32_strict(parts[0])?,
        parse_u32_strict(parts[1])?,
        parse_u32_strict(parts[2])?,
    ))
}

fn scalar_field<'a>(line: &'a str, name: &str) -> Result<&'a str, UpdateError> {
    let value = line
        .strip_prefix(name)
        .and_then(|rest| rest.strip_prefix(' '))
        .ok_or_else(|| UpdateError::Malformed(format!("expected '{name}' field")))?;
    if value.is_empty() || value.contains(' ') {
        return Err(UpdateError::Malformed(format!(
            "field '{name}' has an empty or malformed value"
        )));
    }
    Ok(value)
}

fn parse_hex_fixed<const N: usize>(value: &str, what: &str) -> Result<[u8; N], UpdateError> {
    parse_hex_key::<N>(value)
        .ok_or_else(|| UpdateError::Malformed(format!("{what} must be {} hex characters", N * 2)))
}

struct ParsedManifest {
    manifest: Manifest,
    signature: [u8; 64],
    signed_region: Vec<u8>,
}

fn parse_manifest_internal(bytes: &[u8]) -> Result<ParsedManifest, UpdateError> {
    if bytes.is_empty() {
        return Err(UpdateError::Malformed("manifest is empty".into()));
    }
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(UpdateError::Malformed(format!(
            "manifest exceeds {MAX_MANIFEST_BYTES} bytes"
        )));
    }
    if bytes.contains(&b'\r') {
        return Err(UpdateError::Malformed(
            "manifest must use LF line endings (found CR)".into(),
        ));
    }
    if !bytes.ends_with(b"\n") {
        return Err(UpdateError::Malformed(
            "manifest must end with a newline".into(),
        ));
    }
    if let Some(pos) = bytes
        .iter()
        .position(|b| *b != b'\n' && !(0x20..=0x7e).contains(b))
    {
        return Err(UpdateError::Malformed(format!(
            "manifest contains a non-printable byte at offset {pos}"
        )));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| UpdateError::Malformed("manifest is not valid UTF-8".into()))?;
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut offset = 0usize;
    for part in text.split_inclusive('\n') {
        let line = part
            .strip_suffix('\n')
            .ok_or_else(|| UpdateError::Malformed("internal line split error".into()))?;
        lines.push((offset, line));
        offset += part.len();
    }
    // header + 5 scalar fields + >=1 artifact + signature
    if lines.len() < 8 || lines.len() > 7 + MAX_ARTIFACTS {
        return Err(UpdateError::Malformed(format!(
            "unexpected number of lines ({})",
            lines.len()
        )));
    }
    if lines[0].1 != MANIFEST_HEADER {
        return Err(UpdateError::Malformed("unknown manifest header".into()));
    }
    let publisher = parse_hex_fixed::<32>(scalar_field(lines[1].1, "publisher")?, "publisher")?;
    let channel = scalar_field(lines[2].1, "channel")?;
    if !is_valid_channel(channel) {
        return Err(UpdateError::Malformed(format!(
            "invalid channel name '{channel}'"
        )));
    }
    let channel = channel.to_string();
    let sequence = parse_u64_strict(scalar_field(lines[3].1, "sequence")?)?;
    let version = parse_version(scalar_field(lines[4].1, "version")?)?;
    let created_ms = parse_u64_strict(scalar_field(lines[5].1, "created_ms")?)?;

    let sig_idx = lines.len() - 1;
    let mut artifacts: Vec<ArtifactRef> = Vec::new();
    for (_, line) in &lines[6..sig_idx] {
        let rest = line
            .strip_prefix("artifact ")
            .ok_or_else(|| UpdateError::Malformed("expected 'artifact' line".into()))?;
        let parts: Vec<&str> = rest.split(' ').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return Err(UpdateError::Malformed(
                "artifact line must be 'artifact <name> <size> <sha256>'".into(),
            ));
        }
        let name = parts[0];
        if !is_valid_artifact_name(name) {
            return Err(UpdateError::Malformed(format!(
                "unsafe or invalid artifact name '{name}'"
            )));
        }
        if artifacts.iter().any(|a| a.name == name) {
            return Err(UpdateError::Malformed(format!(
                "duplicate artifact name '{name}'"
            )));
        }
        let size = parse_u64_strict(parts[1])?;
        if size > MAX_ARTIFACT_BYTES {
            return Err(UpdateError::Malformed(format!(
                "artifact '{name}' size {size} exceeds maximum"
            )));
        }
        let sha256 = parse_hex_fixed::<32>(parts[2], "artifact sha256")?;
        artifacts.push(ArtifactRef {
            name: name.to_string(),
            size,
            sha256,
        });
    }
    if artifacts.is_empty() {
        return Err(UpdateError::Malformed(
            "manifest must list at least one artifact".into(),
        ));
    }

    let signature_hex = lines[sig_idx]
        .1
        .strip_prefix("signature ")
        .ok_or_else(|| UpdateError::Malformed("last line must be 'signature <hex>'".into()))?;
    let signature = parse_hex_fixed::<64>(signature_hex, "signature")?;
    let signed_region = bytes[..lines[sig_idx].0].to_vec();

    let manifest = Manifest {
        publisher,
        channel,
        sequence,
        version,
        created_ms,
        artifacts,
        raw_sha256: sha256_bytes(bytes),
    };
    Ok(ParsedManifest {
        manifest,
        signature,
        signed_region,
    })
}

fn verify_signature(
    publisher: &[u8; 32],
    signed_region: &[u8],
    signature: &[u8; 64],
) -> Result<(), UpdateError> {
    let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + signed_region.len());
    msg.extend_from_slice(SIGNING_DOMAIN);
    msg.extend_from_slice(signed_region);
    crate::identity::verify_with_public_key(publisher, &msg, signature)
        .map_err(|_| UpdateError::SignatureInvalid)
}

/// Structurally parse `bytes` and check that the embedded signature is valid
/// under the embedded publisher key. Publisher trust is checked separately by
/// [`verify_manifest`].
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, UpdateError> {
    let parsed = parse_manifest_internal(bytes)?;
    verify_signature(
        &parsed.manifest.publisher,
        &parsed.signed_region,
        &parsed.signature,
    )?;
    Ok(parsed.manifest)
}

impl Manifest {
    /// Build an unsigned manifest description (empty artifacts initially).
    pub fn new(
        publisher: [u8; 32],
        channel: &str,
        sequence: u64,
        version: (u32, u32, u32),
        created_ms: u64,
    ) -> Result<Self, UpdateError> {
        if !is_valid_channel(channel) {
            return Err(UpdateError::Malformed(format!(
                "invalid channel name '{channel}'"
            )));
        }
        Ok(Self {
            publisher,
            channel: channel.to_string(),
            sequence,
            version,
            created_ms,
            artifacts: Vec::new(),
            raw_sha256: [0u8; 32],
        })
    }

    pub fn add_artifact(
        &mut self,
        name: &str,
        size: u64,
        sha256: [u8; 32],
    ) -> Result<&mut Self, UpdateError> {
        if !is_valid_artifact_name(name) {
            return Err(UpdateError::Malformed(format!(
                "unsafe or invalid artifact name '{name}'"
            )));
        }
        if self.artifacts.len() >= MAX_ARTIFACTS {
            return Err(UpdateError::Malformed(format!(
                "more than {MAX_ARTIFACTS} artifacts"
            )));
        }
        if size > MAX_ARTIFACT_BYTES {
            return Err(UpdateError::Malformed(format!(
                "artifact '{name}' size {size} exceeds maximum"
            )));
        }
        if self.artifacts.iter().any(|a| a.name == name) {
            return Err(UpdateError::Malformed(format!(
                "duplicate artifact name '{name}'"
            )));
        }
        self.artifacts.push(ArtifactRef {
            name: name.to_string(),
            size,
            sha256,
        });
        Ok(self)
    }

    pub fn add_artifact_bytes(
        &mut self,
        name: &str,
        bytes: &[u8],
    ) -> Result<&mut Self, UpdateError> {
        self.add_artifact(name, bytes.len() as u64, sha256_bytes(bytes))
    }

    pub fn publisher(&self) -> &[u8; 32] {
        &self.publisher
    }

    pub fn channel(&self) -> &str {
        &self.channel
    }

    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    pub fn version(&self) -> (u32, u32, u32) {
        self.version
    }

    pub fn created_ms(&self) -> u64 {
        self.created_ms
    }

    pub fn artifacts(&self) -> &[ArtifactRef] {
        &self.artifacts
    }

    /// SHA-256 of the complete signed manifest bytes.
    pub fn sha256(&self) -> [u8; 32] {
        self.raw_sha256
    }

    fn render_signed_region(&self) -> Result<Vec<u8>, UpdateError> {
        if self.artifacts.is_empty() {
            return Err(UpdateError::Malformed(
                "manifest must list at least one artifact".into(),
            ));
        }
        let mut out = String::new();
        out.push_str(MANIFEST_HEADER);
        out.push('\n');
        out.push_str(&format!("publisher {}\n", hex_encode(&self.publisher)));
        out.push_str(&format!("channel {}\n", self.channel));
        out.push_str(&format!("sequence {}\n", self.sequence));
        out.push_str(&format!(
            "version {}.{}.{}\n",
            self.version.0, self.version.1, self.version.2
        ));
        out.push_str(&format!("created_ms {}\n", self.created_ms));
        for a in &self.artifacts {
            out.push_str(&format!(
                "artifact {} {} {}\n",
                a.name,
                a.size,
                hex_encode(&a.sha256)
            ));
        }
        Ok(out.into_bytes())
    }

    /// Sign the manifest with the publisher identity. The identity's public
    /// key must equal the manifest's `publisher` field.
    pub fn sign(&self, publisher_identity: &DeviceIdentity) -> Result<Vec<u8>, UpdateError> {
        if publisher_identity.public_key() != self.publisher {
            return Err(UpdateError::PublisherMismatch);
        }
        let signed_region = self.render_signed_region()?;
        let mut msg = Vec::with_capacity(SIGNING_DOMAIN.len() + signed_region.len());
        msg.extend_from_slice(SIGNING_DOMAIN);
        msg.extend_from_slice(&signed_region);
        let signature = publisher_identity.sign(&msg);
        let mut full = signed_region;
        full.extend_from_slice(b"signature ");
        full.extend_from_slice(hex_encode(&signature).as_bytes());
        full.push(b'\n');
        Ok(full)
    }
}

/// Convenience builder: create and sign a manifest in one call.
pub fn sign_manifest(
    publisher_identity: &DeviceIdentity,
    channel: &str,
    sequence: u64,
    version: (u32, u32, u32),
    created_ms: u64,
    artifacts: &[(&str, &[u8])],
) -> Result<Vec<u8>, UpdateError> {
    let mut manifest = Manifest::new(
        publisher_identity.public_key(),
        channel,
        sequence,
        version,
        created_ms,
    )?;
    for (name, bytes) in artifacts {
        manifest.add_artifact_bytes(name, bytes)?;
    }
    manifest.sign(publisher_identity)
}

/// Verify a manifest's self-consistency, pinned publisher key and trusted
/// channel. Does not touch artifacts or rollback state.
pub fn verify_manifest(
    bytes: &[u8],
    trusted_publisher: &[u8; 32],
    allowed_channels: &[&str],
) -> Result<Manifest, UpdateError> {
    let parsed = parse_manifest_internal(bytes)?;
    // Structure is valid; check the trusted publisher BEFORE signature
    // verification so an attacker-chosen key is rejected immediately.
    if !bool::from(parsed.manifest.publisher.ct_eq(trusted_publisher)) {
        return Err(UpdateError::PublisherMismatch);
    }
    verify_signature(
        &parsed.manifest.publisher,
        &parsed.signed_region,
        &parsed.signature,
    )?;
    if !allowed_channels.contains(&parsed.manifest.channel.as_str()) {
        return Err(UpdateError::UntrustedChannel(
            parsed.manifest.channel.clone(),
        ));
    }
    Ok(parsed.manifest)
}

/// Verify an in-memory artifact payload against a manifest entry.
pub fn verify_artifact_bytes(artifact: &ArtifactRef, bytes: &[u8]) -> Result<(), UpdateError> {
    if bytes.len() as u64 != artifact.size {
        return Err(UpdateError::Artifact(format!(
            "{}: size mismatch (declared {}, actual {})",
            artifact.name,
            artifact.size,
            bytes.len()
        )));
    }
    let actual = sha256_bytes(bytes);
    if !bool::from(actual.ct_eq(&artifact.sha256)) {
        return Err(UpdateError::Artifact(format!(
            "{}: sha256 mismatch",
            artifact.name
        )));
    }
    Ok(())
}

/// Verify one artifact file in `dir` (size + streaming SHA-256).
pub fn verify_artifact_file(dir: &Path, artifact: &ArtifactRef) -> Result<(), UpdateError> {
    // Artifact names are validated to contain no separators; joining is safe.
    let path = dir.join(&artifact.name);
    let mut file = File::open(&path).map_err(|e| {
        UpdateError::Artifact(format!(
            "{}: cannot open {}: {e}",
            artifact.name,
            path.display()
        ))
    })?;
    let meta = file
        .metadata()
        .map_err(|e| UpdateError::Artifact(format!("{}: cannot stat: {e}", artifact.name)))?;
    if !meta.is_file() {
        return Err(UpdateError::Artifact(format!(
            "{}: not a regular file",
            artifact.name
        )));
    }
    if meta.len() != artifact.size {
        return Err(UpdateError::Artifact(format!(
            "{}: size mismatch (declared {}, actual {})",
            artifact.name,
            artifact.size,
            meta.len()
        )));
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; ARTIFACT_HASH_CHUNK];
    let mut total: u64 = 0;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| UpdateError::Artifact(format!("{}: read failed: {e}", artifact.name)))?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .ok_or_else(|| UpdateError::Artifact(format!("{}: size overflow", artifact.name)))?;
        if total > artifact.size {
            return Err(UpdateError::Artifact(format!(
                "{}: file grew beyond declared size",
                artifact.name
            )));
        }
        hasher.update(&buf[..n]);
    }
    if total != artifact.size {
        return Err(UpdateError::Artifact(format!(
            "{}: short read ({total} of {} bytes)",
            artifact.name, artifact.size
        )));
    }
    let actual: [u8; 32] = hasher.finalize().into();
    if !bool::from(actual.ct_eq(&artifact.sha256)) {
        return Err(UpdateError::Artifact(format!(
            "{}: sha256 mismatch",
            artifact.name
        )));
    }
    Ok(())
}

/// Verify every artifact of `manifest` inside `dir`.
pub fn verify_artifacts_in_dir(dir: &Path, manifest: &Manifest) -> Result<(), UpdateError> {
    for artifact in &manifest.artifacts {
        verify_artifact_file(dir, artifact)?;
    }
    Ok(())
}

/// DPAPI-protected rollback-protection state: the highest accepted sequence
/// and version for a channel, plus the exact manifest hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateState {
    pub channel: String,
    pub sequence: u64,
    pub version: (u32, u32, u32),
    pub manifest_sha256: [u8; 32],
}

impl UpdateState {
    pub fn from_manifest(manifest: &Manifest) -> Self {
        Self {
            channel: manifest.channel.clone(),
            sequence: manifest.sequence,
            version: manifest.version,
            manifest_sha256: manifest.raw_sha256,
        }
    }

    /// Rollback / downgrade rules against a candidate manifest.
    pub fn check(&self, manifest: &Manifest) -> Result<(), UpdateError> {
        if self.channel != manifest.channel {
            return Err(UpdateError::ChannelMismatch {
                state: self.channel.clone(),
                manifest: manifest.channel.clone(),
            });
        }
        if manifest.sequence < self.sequence {
            return Err(UpdateError::Rollback(format!(
                "sequence {} is lower than last accepted {}",
                manifest.sequence, self.sequence
            )));
        }
        if manifest.sequence == self.sequence && manifest.raw_sha256 != self.manifest_sha256 {
            return Err(UpdateError::Rollback(format!(
                "sequence {} was already accepted with different manifest content",
                manifest.sequence
            )));
        }
        if manifest.version < self.version {
            return Err(UpdateError::Rollback(format!(
                "version {}.{}.{} is lower than last accepted {}.{}.{}",
                manifest.version.0,
                manifest.version.1,
                manifest.version.2,
                self.version.0,
                self.version.1,
                self.version.2
            )));
        }
        Ok(())
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + 1 + 8 + 12 + 32 + 1 + self.channel.len());
        out.extend_from_slice(UPDATE_STATE_MAGIC);
        out.push(UPDATE_STATE_VERSION);
        out.extend_from_slice(&self.sequence.to_le_bytes());
        out.extend_from_slice(&self.version.0.to_le_bytes());
        out.extend_from_slice(&self.version.1.to_le_bytes());
        out.extend_from_slice(&self.version.2.to_le_bytes());
        out.extend_from_slice(&self.manifest_sha256);
        out.push(self.channel.len() as u8);
        out.extend_from_slice(self.channel.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, UpdateError> {
        const FIXED: usize = 8 + 1 + 8 + 12 + 32 + 1;
        if bytes.len() < FIXED || bytes.len() > FIXED + MAX_CHANNEL_LEN {
            return Err(UpdateError::Malformed("bad update state length".into()));
        }
        if &bytes[..8] != UPDATE_STATE_MAGIC || bytes[8] != UPDATE_STATE_VERSION {
            return Err(UpdateError::Malformed(
                "bad update state magic/version".into(),
            ));
        }
        let sequence = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
        let version = (
            u32::from_le_bytes(bytes[17..21].try_into().unwrap()),
            u32::from_le_bytes(bytes[21..25].try_into().unwrap()),
            u32::from_le_bytes(bytes[25..29].try_into().unwrap()),
        );
        let mut manifest_sha256 = [0u8; 32];
        manifest_sha256.copy_from_slice(&bytes[29..61]);
        let channel_len = bytes[61] as usize;
        if bytes.len() != FIXED + channel_len {
            return Err(UpdateError::Malformed(
                "update state channel length mismatch".into(),
            ));
        }
        let channel = std::str::from_utf8(&bytes[62..])
            .map_err(|_| UpdateError::Malformed("update state channel is not UTF-8".into()))?
            .to_string();
        if !is_valid_channel(&channel) {
            return Err(UpdateError::Malformed(
                "invalid channel in update state".into(),
            ));
        }
        Ok(Self {
            channel,
            sequence,
            version,
            manifest_sha256,
        })
    }

    /// Load the DPAPI-protected state file. Missing file -> `Ok(None)`; a
    /// corrupt/tampered file fails closed (never treated as "no state").
    pub fn load(path: &Path) -> Result<Option<Self>, UpdateError> {
        match store::read_protected(path) {
            Ok(plain) => Ok(Some(Self::decode(&plain)?)),
            Err(StoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(UpdateError::Store(e.to_string())),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), UpdateError> {
        store::write_protected(path, &self.encode()).map_err(UpdateError::from)
    }
}

/// Result of a successful [`verify_update`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedUpdate {
    pub manifest: Manifest,
    /// True when the state file was advanced (false for an idempotent re-run
    /// of the already-accepted manifest or when `accept == false`).
    pub state_updated: bool,
}

/// Full update verification pipeline (see module docs). When `accept` is true
/// and every check passes (including rollback protection), the rollback state
/// file at `state_path` is advanced to this manifest.
pub fn verify_update(
    manifest_bytes: &[u8],
    artifact_dir: &Path,
    trusted_publisher: &[u8; 32],
    allowed_channels: &[&str],
    state_path: &Path,
    accept: bool,
    now_ms: u64,
) -> Result<VerifiedUpdate, UpdateError> {
    let manifest = verify_manifest(manifest_bytes, trusted_publisher, allowed_channels)?;
    // Reject downgrades before doing artifact I/O, but never accept anything
    // that has not passed artifact verification.
    let state = UpdateState::load(state_path)?;
    if let Some(state) = &state {
        state.check(&manifest)?;
    }
    verify_artifacts_in_dir(artifact_dir, &manifest)?;
    let mut state_updated = false;
    if accept {
        let already_accepted = state
            .as_ref()
            .map(|s| s.sequence == manifest.sequence && s.manifest_sha256 == manifest.raw_sha256)
            .unwrap_or(false);
        if !already_accepted {
            let next = UpdateState::from_manifest(&manifest);
            next.save(state_path)?;
            state_updated = true;
        }
    }
    let _ = now_ms;
    Ok(VerifiedUpdate {
        manifest,
        state_updated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "deskomega-update-{}-{}-{}",
                tag,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const CH: &[&str] = &["stable"];

    #[test]
    fn signed_manifest_verifies_and_pins_publisher_and_channel() {
        let publisher = DeviceIdentity::generate();
        let attacker = DeviceIdentity::generate();
        let bytes = sign_manifest(
            &publisher,
            "stable",
            7,
            (0, 2, 0),
            1_700_000_000_000,
            &[("DeskOmega_0.2.0_x64.msi", b"installer-bytes")],
        )
        .unwrap();
        let parsed = verify_manifest(&bytes, &publisher.public_key(), CH).unwrap();
        assert_eq!(parsed.publisher(), &publisher.public_key());
        assert_eq!(parsed.channel(), "stable");
        assert_eq!(parsed.sequence(), 7);
        assert_eq!(parsed.version(), (0, 2, 0));
        assert_eq!(parsed.created_ms(), 1_700_000_000_000);
        assert_eq!(parsed.artifacts().len(), 1);
        assert_eq!(parsed.artifacts()[0].name, "DeskOmega_0.2.0_x64.msi");
        assert_eq!(parsed.artifacts()[0].size, 15);
        assert_eq!(parsed.sha256(), sha256_bytes(&bytes));

        // Wrong pinned publisher (even though the manifest is validly signed
        // by `attacker`).
        let forged =
            sign_manifest(&attacker, "stable", 8, (0, 3, 0), 1, &[("a.bin", b"x")]).unwrap();
        assert_eq!(
            verify_manifest(&forged, &publisher.public_key(), CH).unwrap_err(),
            UpdateError::PublisherMismatch
        );
        assert!(parse_manifest(&forged).is_ok());

        // Untrusted channel.
        let beta = sign_manifest(&publisher, "beta", 9, (0, 4, 0), 1, &[("a.bin", b"x")]).unwrap();
        assert_eq!(
            verify_manifest(&beta, &publisher.public_key(), CH).unwrap_err(),
            UpdateError::UntrustedChannel("beta".into())
        );
        assert!(verify_manifest(&beta, &publisher.public_key(), &["stable", "beta"]).is_ok());

        // Signing with an identity that does not match the publisher field.
        let mut m = Manifest::new(attacker.public_key(), "stable", 1, (0, 1, 0), 0).unwrap();
        m.add_artifact_bytes("a.bin", b"x").unwrap();
        assert_eq!(
            m.sign(&publisher).unwrap_err(),
            UpdateError::PublisherMismatch
        );
    }

    #[test]
    fn tampering_any_signed_field_or_artifact_is_rejected() {
        let publisher = DeviceIdentity::generate();
        let bytes = sign_manifest(
            &publisher,
            "stable",
            12,
            (1, 2, 3),
            100,
            &[("app.bin", b"hello world")],
        )
        .unwrap();
        let text = String::from_utf8(bytes.clone()).unwrap();

        // Tamper each signed line in turn; signature verification must fail.
        for (from, to) in [
            ("channel stable", "channel beta"),
            ("sequence 12", "sequence 13"),
            ("version 1.2.3", "version 1.2.4"),
            ("created_ms 100", "created_ms 101"),
            ("artifact app.bin 11", "artifact app.bin 12"),
            ("artifact app.bin 11", "artifact evil.bin 11"),
        ] {
            let tampered = text.replacen(from, to, 1);
            assert_ne!(tampered, text);
            let err =
                verify_manifest(tampered.as_bytes(), &publisher.public_key(), CH).unwrap_err();
            assert!(
                matches!(err, UpdateError::SignatureInvalid),
                "{to}: {err:?}"
            );
        }
        // Tamper the publisher line to another valid key: key mismatch.
        let other = DeviceIdentity::generate();
        let pub_line = format!("publisher {}", hex_encode(&publisher.public_key()));
        let other_line = format!("publisher {}", hex_encode(&other.public_key()));
        let swapped = text.replacen(&pub_line, &other_line, 1);
        assert_eq!(
            verify_manifest(swapped.as_bytes(), &publisher.public_key(), CH).unwrap_err(),
            UpdateError::PublisherMismatch
        );
        assert_eq!(
            verify_manifest(swapped.as_bytes(), &other.public_key(), CH).unwrap_err(),
            UpdateError::SignatureInvalid
        );
        // Tamper only the signature bytes.
        let mut flipped = bytes.clone();
        let last_hex = flipped.len() - 2; // before trailing '\n'
        flipped[last_hex] = if flipped[last_hex] == b'0' {
            b'1'
        } else {
            b'0'
        };
        assert_eq!(
            verify_manifest(&flipped, &publisher.public_key(), CH).unwrap_err(),
            UpdateError::SignatureInvalid
        );
        // Signature over the manifest without domain separation is rejected.
        let mut m = Manifest::new(publisher.public_key(), "stable", 20, (2, 0, 0), 0).unwrap();
        m.add_artifact_bytes("app.bin", b"data").unwrap();
        let region = m.render_signed_region().unwrap();
        let raw_sig = publisher.sign(&region);
        let mut bad = region.clone();
        bad.extend_from_slice(b"signature ");
        bad.extend_from_slice(hex_encode(&raw_sig).as_bytes());
        bad.push(b'\n');
        assert_eq!(
            verify_manifest(&bad, &publisher.public_key(), CH).unwrap_err(),
            UpdateError::SignatureInvalid
        );
    }

    #[test]
    fn malformed_manifests_are_rejected() {
        let publisher = DeviceIdentity::generate();
        let good =
            sign_manifest(&publisher, "stable", 1, (0, 1, 0), 0, &[("a.bin", b"x")]).unwrap();
        let good_text = String::from_utf8(good.clone()).unwrap();

        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty", Vec::new()),
            ("crlf", good_text.replace('\n', "\r\n").into_bytes()),
            (
                "no trailing newline",
                good_text.trim_end_matches('\n').as_bytes().to_vec(),
            ),
            (
                "bad header",
                good_text
                    .replacen("deskomega-manifest-v1", "deskomega-manifest-vX", 1)
                    .into_bytes(),
            ),
            (
                "unknown line",
                good_text
                    .replacen("signature ", "comment x\nsignature ", 1)
                    .into_bytes(),
            ),
            (
                "duplicate field",
                good_text
                    .replacen("channel stable\n", "channel stable\nchannel stable\n", 1)
                    .into_bytes(),
            ),
            ("missing artifact", {
                let mut bad = String::from_utf8(good.clone()).unwrap();
                bad = bad.replace(
                    &format!("artifact a.bin 1 {}\n", hex_encode(&sha256_bytes(b"x"))),
                    "",
                );
                bad.into_bytes()
            }),
            (
                "leading zero sequence",
                good_text
                    .replacen("sequence 1", "sequence 01", 1)
                    .into_bytes(),
            ),
            (
                "bad version",
                good_text
                    .replacen("version 0.1.0", "version 0.1", 1)
                    .into_bytes(),
            ),
            (
                "bad channel",
                good_text
                    .replacen("channel stable", "channel Stable", 1)
                    .into_bytes(),
            ),
            (
                "path traversal artifact",
                good_text
                    .replacen("artifact a.bin", "artifact ../a.bin", 1)
                    .into_bytes(),
            ),
            (
                "backslash artifact",
                good_text
                    .replacen("artifact a.bin", "artifact ..\\a.bin", 1)
                    .into_bytes(),
            ),
            (
                "absolute artifact",
                good_text
                    .replacen("artifact a.bin", "artifact C:a.bin", 1)
                    .into_bytes(),
            ),
            ("duplicate artifact", {
                let line = format!("artifact a.bin 1 {}\n", hex_encode(&sha256_bytes(b"x")));
                good_text
                    .replacen(&line, &format!("{line}{line}"), 1)
                    .into_bytes()
            }),
            (
                "empty line",
                good_text
                    .replacen("\nsignature ", "\n\nsignature ", 1)
                    .into_bytes(),
            ),
            (
                "non-ascii",
                good_text
                    .replacen("channel stable", "channel stäble", 1)
                    .into_bytes(),
            ),
        ];
        for (label, bytes) in cases {
            assert!(
                verify_manifest(&bytes, &publisher.public_key(), CH).is_err(),
                "case '{label}' should be rejected"
            );
        }

        // Oversized manifest rejected.
        let mut huge = good.clone();
        huge.resize(MAX_MANIFEST_BYTES + 1, b'\n');
        assert!(matches!(
            verify_manifest(&huge, &publisher.public_key(), CH),
            Err(UpdateError::Malformed(_))
        ));

        // Too many artifacts rejected by the builder.
        let mut m = Manifest::new(publisher.public_key(), "stable", 1, (0, 1, 0), 0).unwrap();
        for i in 0..MAX_ARTIFACTS {
            m.add_artifact_bytes(&format!("a{i}.bin"), b"x").unwrap();
        }
        assert!(m.add_artifact_bytes("extra.bin", b"x").is_err());
    }

    #[test]
    fn artifact_size_hash_and_path_confined_files_are_verified() {
        let dir = TempDir::new("artifacts");
        let publisher = DeviceIdentity::generate();
        let payload = b"real installer payload".to_vec();
        let manifest_bytes = sign_manifest(
            &publisher,
            "stable",
            3,
            (0, 3, 0),
            10,
            &[("setup.exe", &payload), ("notes.txt", b"release notes")],
        )
        .unwrap();
        let manifest = verify_manifest(&manifest_bytes, &publisher.public_key(), CH).unwrap();
        fs::write(dir.path().join("setup.exe"), &payload).unwrap();
        fs::write(dir.path().join("notes.txt"), b"release notes").unwrap();
        verify_artifacts_in_dir(dir.path(), &manifest).unwrap();

        // Tampered payload (same size) -> sha256 mismatch.
        let mut modified = payload.clone();
        modified[0] ^= 0x20;
        fs::write(dir.path().join("setup.exe"), &modified).unwrap();
        let err = verify_artifacts_in_dir(dir.path(), &manifest).unwrap_err();
        assert!(
            matches!(err, UpdateError::Artifact(ref m) if m.contains("sha256 mismatch")),
            "{err}"
        );

        // Wrong size.
        fs::write(dir.path().join("setup.exe"), &payload[..4]).unwrap();
        let err = verify_artifacts_in_dir(dir.path(), &manifest).unwrap_err();
        assert!(
            matches!(err, UpdateError::Artifact(ref m) if m.contains("size mismatch")),
            "{err}"
        );

        // Missing file.
        fs::remove_file(dir.path().join("setup.exe")).unwrap();
        let err = verify_artifacts_in_dir(dir.path(), &manifest).unwrap_err();
        assert!(
            matches!(err, UpdateError::Artifact(ref m) if m.contains("cannot open")),
            "{err}"
        );

        // In-memory verification helper agrees.
        verify_artifact_bytes(&manifest.artifacts()[0], &payload).unwrap();
        assert!(verify_artifact_bytes(&manifest.artifacts()[0], &modified).is_err());

        // Empty artifact is allowed (size 0) and verifies.
        let empty = sign_manifest(
            &publisher,
            "stable",
            4,
            (0, 3, 1),
            10,
            &[("empty.dat", b"")],
        )
        .unwrap();
        let m = verify_manifest(&empty, &publisher.public_key(), CH).unwrap();
        fs::write(dir.path().join("empty.dat"), b"").unwrap();
        verify_artifacts_in_dir(dir.path(), &m).unwrap();
    }

    #[test]
    fn rollback_and_downgrade_protection_is_monotonic() {
        let publisher = DeviceIdentity::generate();
        let pubkey = publisher.public_key();
        let mk = |seq, ver| {
            let bytes = sign_manifest(&publisher, "stable", seq, ver, 10, &[("a.bin", b"payload")])
                .unwrap();
            verify_manifest(&bytes, &pubkey, CH).unwrap()
        };
        let m2 = mk(2, (0, 2, 0));
        let state = UpdateState::from_manifest(&m2);
        // Same manifest again is idempotent.
        state.check(&m2).unwrap();
        // Higher sequence + higher version is fine.
        state.check(&mk(3, (0, 3, 0))).unwrap();
        // Same version, higher sequence is fine.
        state.check(&mk(3, (0, 2, 0))).unwrap();
        // Lower sequence is rejected even with a higher version.
        assert!(matches!(
            state.check(&mk(1, (9, 9, 9))),
            Err(UpdateError::Rollback(_))
        ));
        // Same sequence with different content (different version here) is
        // rejected.
        assert!(matches!(
            state.check(&mk(2, (0, 2, 1))),
            Err(UpdateError::Rollback(_))
        ));
        // Higher sequence but lower version (downgrade) is rejected.
        assert!(matches!(
            state.check(&mk(5, (0, 1, 9))),
            Err(UpdateError::Rollback(_))
        ));
        // Different channel is rejected.
        let beta = sign_manifest(
            &publisher,
            "beta",
            9,
            (1, 0, 0),
            10,
            &[("a.bin", b"payload")],
        )
        .unwrap();
        let beta = verify_manifest(&beta, &pubkey, &["stable", "beta"]).unwrap();
        assert!(matches!(
            state.check(&beta),
            Err(UpdateError::ChannelMismatch { .. })
        ));
    }

    #[test]
    fn update_state_is_dpapi_protected_and_tamper_evident() {
        let dir = TempDir::new("state");
        let state_path = dir.path().join("update-state.bin");
        // Missing state file -> None.
        assert_eq!(UpdateState::load(&state_path).unwrap(), None);
        let state = UpdateState {
            channel: "stable".into(),
            sequence: 42,
            version: (1, 4, 2),
            manifest_sha256: [9u8; 32],
        };
        state.save(&state_path).unwrap();
        let on_disk = fs::read(&state_path).unwrap();
        assert!(on_disk.starts_with(store::STORE_MAGIC));
        // Plaintext sequence bytes must not appear in the encrypted file.
        assert!(!on_disk.windows(8).any(|w| w == 42u64.to_le_bytes()));
        assert_eq!(UpdateState::load(&state_path).unwrap(), Some(state));

        // Raw encode/decode roundtrip.
        let encoded = UpdateState::decode(&{
            let s = UpdateState {
                channel: "beta".into(),
                sequence: 1,
                version: (0, 1, 0),
                manifest_sha256: [1u8; 32],
            };
            s.encode()
        })
        .unwrap();
        assert_eq!(encoded.channel, "beta");

        // Tampered state file fails closed (not treated as missing).
        let mut tampered = on_disk.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(&state_path, &tampered).unwrap();
        assert!(UpdateState::load(&state_path).is_err());

        // Bad raw encodings rejected.
        assert!(UpdateState::decode(b"").is_err());
        assert!(UpdateState::decode(&[0u8; 100]).is_err());
    }

    #[test]
    fn full_pipeline_accepts_once_and_rejects_tampered_artifacts_and_rollback() {
        let dir = TempDir::new("pipeline");
        let artifacts = dir.path().join("artifacts");
        fs::create_dir_all(&artifacts).unwrap();
        let state_path = dir.path().join("update-state.bin");
        let publisher = DeviceIdentity::generate();
        let pubkey = publisher.public_key();

        let payload = b"release-2-payload";
        let m2 = sign_manifest(
            &publisher,
            "stable",
            2,
            (0, 2, 0),
            10,
            &[("app.bin", payload)],
        )
        .unwrap();
        fs::write(artifacts.join("app.bin"), payload).unwrap();

        // Verify-only does not advance the state.
        let verified = verify_update(&m2, &artifacts, &pubkey, CH, &state_path, false, 1).unwrap();
        assert!(!verified.state_updated);
        assert_eq!(UpdateState::load(&state_path).unwrap(), None);

        // Accept advances the state.
        let verified = verify_update(&m2, &artifacts, &pubkey, CH, &state_path, true, 2).unwrap();
        assert!(verified.state_updated);
        let state = UpdateState::load(&state_path).unwrap().unwrap();
        assert_eq!(state.sequence, 2);
        assert_eq!(state.version, (0, 2, 0));
        assert_eq!(state.manifest_sha256, sha256_bytes(&m2));

        // Re-running the same accepted manifest is idempotent.
        let again = verify_update(&m2, &artifacts, &pubkey, CH, &state_path, true, 3).unwrap();
        assert!(!again.state_updated);

        // Tampered artifact with a newer manifest: fails BEFORE state advance.
        let payload3 = b"release-3-payload";
        let m3 = sign_manifest(
            &publisher,
            "stable",
            3,
            (0, 3, 0),
            20,
            &[("app.bin", payload3)],
        )
        .unwrap();
        let err = verify_update(&m3, &artifacts, &pubkey, CH, &state_path, true, 4).unwrap_err();
        assert!(matches!(err, UpdateError::Artifact(_)), "{err}");
        assert_eq!(UpdateState::load(&state_path).unwrap().unwrap().sequence, 2);

        // Rollback manifest signed by the real publisher is rejected.
        let m1 = sign_manifest(
            &publisher,
            "stable",
            1,
            (0, 1, 0),
            5,
            &[("app.bin", payload)],
        )
        .unwrap();
        let err = verify_update(&m1, &artifacts, &pubkey, CH, &state_path, true, 5).unwrap_err();
        assert!(matches!(err, UpdateError::Rollback(_)), "{err}");

        // Correct artifact for m3 lets the accepted state advance.
        fs::write(artifacts.join("app.bin"), payload3).unwrap();
        let verified = verify_update(&m3, &artifacts, &pubkey, CH, &state_path, true, 6).unwrap();
        assert!(verified.state_updated);
        assert_eq!(UpdateState::load(&state_path).unwrap().unwrap().sequence, 3);

        // Tampered manifest bytes are rejected before any state/artifact work.
        let mut bad = m3.clone();
        let idx = bad.len() - 2;
        bad[idx] = if bad[idx] == b'0' { b'1' } else { b'0' };
        let err = verify_update(&bad, &artifacts, &pubkey, CH, &state_path, true, 7).unwrap_err();
        assert_eq!(err, UpdateError::SignatureInvalid);
    }
}
