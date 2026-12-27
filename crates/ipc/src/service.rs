//! Typed request/response schema and state machine for the system service's
//! narrow agent-registration IPC.
//!
//! The service never accepts arbitrary commands or media payloads from
//! agents: every message is a fixed, versioned, length-checked schema below.
//! Registration ownership is bound to the kernel-derived peer identity
//! (`pid` + session id + user SID); an agent cannot heartbeat or unregister a
//! registration that belongs to another process/session.

use crate::wire::{Reader, WireStatus, Writer};
use crate::{IpcError, PeerIdentity};
use std::collections::BTreeMap;

pub mod op {
    pub const PING: u8 = 1;
    pub const DESCRIBE: u8 = 2;
    pub const REGISTER_AGENT: u8 = 3;
    pub const AGENT_HEARTBEAT: u8 = 4;
    pub const UNREGISTER_AGENT: u8 = 5;
    pub const LIST_AGENTS: u8 = 6;
}

/// Protocol version accepted in agent registrations.
pub const EXPECTED_PROTOCOL_VERSION: u16 = 1;
/// Registration lifetime without a heartbeat.
pub const REGISTRATION_TTL_MS: u64 = 45_000;
/// Advisory heartbeat interval returned to agents.
pub const HEARTBEAT_INTERVAL_MS: u32 = 15_000;
pub const MAX_AGENT_VERSION_LEN: usize = 32;
pub const MAX_LISTED_AGENTS: usize = 64;

pub const CAP_VIDEO: u32 = 1 << 0;
pub const CAP_LIVE_INPUT: u32 = 1 << 1;
pub const CAP_CONTROL_PIPE: u32 = 1 << 2;
pub const KNOWN_CAPABILITIES_MASK: u32 = CAP_VIDEO | CAP_LIVE_INPUT | CAP_CONTROL_PIPE;

fn bad(reason: &'static str) -> IpcError {
    IpcError::Wire(reason)
}

// ---------------------------------------------------------------------------
// Payload schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRegistration {
    pub session_id: u32,
    pub pid: u32,
    pub agent_version: String,
    pub protocol_version: u16,
    pub capabilities: u32,
    pub grant_policy: u16,
    pub listen_port: u16,
}

impl AgentRegistration {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.session_id == u32::MAX || self.pid == 0 {
            return Err("invalid session_id or pid");
        }
        if self.agent_version.is_empty() || self.agent_version.len() > MAX_AGENT_VERSION_LEN {
            return Err("agent_version must be 1..=32 bytes");
        }
        if !self
            .agent_version
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
        {
            return Err("agent_version must be printable ASCII without quotes/backslash");
        }
        if self.protocol_version != EXPECTED_PROTOCOL_VERSION {
            return Err("unsupported agent protocol_version");
        }
        if self.capabilities & !KNOWN_CAPABILITIES_MASK != 0 {
            return Err("unknown capability bits");
        }
        if self.listen_port == 0 {
            return Err("listen_port must be non-zero");
        }
        Ok(())
    }

    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        let mut w = Writer::new();
        w.u32(self.session_id)
            .u32(self.pid)
            .u16(self.protocol_version)
            .u32(self.capabilities)
            .u16(self.grant_policy)
            .u16(self.listen_port);
        if !w.string(&self.agent_version) {
            return Err(bad("agent_version too long"));
        }
        Ok(w.into_vec())
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let session_id = r.u32()?;
        let pid = r.u32()?;
        let protocol_version = r.u16()?;
        let capabilities = r.u32()?;
        let grant_policy = r.u16()?;
        let listen_port = r.u16()?;
        let agent_version = r.string()?;
        r.finish()?;
        let reg = Self {
            session_id,
            pid,
            agent_version,
            protocol_version,
            capabilities,
            grant_policy,
            listen_port,
        };
        reg.validate().map_err(bad)?;
        Ok(reg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pong {
    pub service_version: String,
    pub session_id: u32,
    pub uptime_ms: u64,
}

impl Pong {
    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        let mut w = Writer::new();
        w.u32(self.session_id).u64(self.uptime_ms);
        if !w.string(&self.service_version) {
            return Err(bad("service_version too long"));
        }
        Ok(w.into_vec())
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let session_id = r.u32()?;
        let uptime_ms = r.u64()?;
        let service_version = r.string()?;
        r.finish()?;
        Ok(Self {
            service_version,
            session_id,
            uptime_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub service_version: String,
    pub session_id: u32,
    pub uptime_ms: u64,
    pub registered_agents: u32,
    pub registrations_total: u64,
    pub expired_total: u64,
}

impl ServiceInfo {
    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        let mut w = Writer::new();
        w.u32(self.session_id)
            .u64(self.uptime_ms)
            .u32(self.registered_agents)
            .u64(self.registrations_total)
            .u64(self.expired_total);
        if !w.string(&self.service_version) {
            return Err(bad("service_version too long"));
        }
        Ok(w.into_vec())
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let session_id = r.u32()?;
        let uptime_ms = r.u64()?;
        let registered_agents = r.u32()?;
        let registrations_total = r.u64()?;
        let expired_total = r.u64()?;
        let service_version = r.string()?;
        r.finish()?;
        Ok(Self {
            service_version,
            session_id,
            uptime_ms,
            registered_agents,
            registrations_total,
            expired_total,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registered {
    pub registration_id: u64,
    pub ttl_ms: u32,
    pub heartbeat_interval_ms: u32,
}

impl Registered {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.registration_id)
            .u32(self.ttl_ms)
            .u32(self.heartbeat_interval_ms);
        w.into_vec()
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let registration_id = r.u64()?;
        let ttl_ms = r.u32()?;
        let heartbeat_interval_ms = r.u32()?;
        r.finish()?;
        Ok(Self {
            registration_id,
            ttl_ms,
            heartbeat_interval_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heartbeat {
    pub registration_id: u64,
    pub session_id: u32,
    pub pid: u32,
}

impl Heartbeat {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.registration_id)
            .u32(self.session_id)
            .u32(self.pid);
        w.into_vec()
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let registration_id = r.u64()?;
        let session_id = r.u32()?;
        let pid = r.u32()?;
        r.finish()?;
        Ok(Self {
            registration_id,
            session_id,
            pid,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatAck {
    pub expires_in_ms: u32,
}

impl HeartbeatAck {
    pub fn to_payload(&self) -> Vec<u8> {
        self.expires_in_ms.to_le_bytes().to_vec()
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let expires_in_ms = r.u32()?;
        r.finish()?;
        Ok(Self { expires_in_ms })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unregister {
    pub registration_id: u64,
    pub session_id: u32,
    pub pid: u32,
}

impl Unregister {
    pub fn to_payload(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u64(self.registration_id)
            .u32(self.session_id)
            .u32(self.pid);
        w.into_vec()
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let registration_id = r.u64()?;
        let session_id = r.u32()?;
        let pid = r.u32()?;
        r.finish()?;
        Ok(Self {
            registration_id,
            session_id,
            pid,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSummary {
    pub registration_id: u64,
    pub session_id: u32,
    pub pid: u32,
    pub agent_version: String,
    pub protocol_version: u16,
    pub capabilities: u32,
    pub grant_policy: u16,
    pub listen_port: u16,
    pub expires_in_ms: u32,
}

impl AgentSummary {
    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        let mut w = Writer::new();
        w.u64(self.registration_id)
            .u32(self.session_id)
            .u32(self.pid)
            .u16(self.protocol_version)
            .u32(self.capabilities)
            .u16(self.grant_policy)
            .u16(self.listen_port)
            .u32(self.expires_in_ms);
        if !w.string(&self.agent_version) {
            return Err(bad("agent_version too long"));
        }
        Ok(w.into_vec())
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let registration_id = r.u64()?;
        let session_id = r.u32()?;
        let pid = r.u32()?;
        let protocol_version = r.u16()?;
        let capabilities = r.u32()?;
        let grant_policy = r.u16()?;
        let listen_port = r.u16()?;
        let expires_in_ms = r.u32()?;
        let agent_version = r.string()?;
        r.finish()?;
        if agent_version.is_empty() || agent_version.len() > MAX_AGENT_VERSION_LEN {
            return Err(bad("agent_version out of range"));
        }
        Ok(Self {
            registration_id,
            session_id,
            pid,
            agent_version,
            protocol_version,
            capabilities,
            grant_policy,
            listen_port,
            expires_in_ms,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AgentList {
    pub agents: Vec<AgentSummary>,
}

impl AgentList {
    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        if self.agents.len() > MAX_LISTED_AGENTS {
            return Err(bad("too many agents in list"));
        }
        let mut w = Writer::new();
        w.u16(self.agents.len() as u16);
        for agent in &self.agents {
            let entry = agent.to_payload()?;
            if entry.len() > u16::MAX as usize {
                return Err(bad("agent entry too large"));
            }
            w.u16(entry.len() as u16);
            w.raw(&entry);
        }
        Ok(w.into_vec())
    }

    pub fn from_payload(bytes: &[u8]) -> Result<Self, IpcError> {
        let mut r = Reader::new(bytes);
        let count = r.u16()? as usize;
        if count > MAX_LISTED_AGENTS {
            return Err(bad("agent list exceeds cap"));
        }
        let mut agents = Vec::with_capacity(count);
        for _ in 0..count {
            let len = r.u16()? as usize;
            let entry = r.bytes(len)?;
            let mut er = Reader::new(entry);
            let registration_id = er.u64()?;
            let session_id = er.u32()?;
            let pid = er.u32()?;
            let protocol_version = er.u16()?;
            let capabilities = er.u32()?;
            let grant_policy = er.u16()?;
            let listen_port = er.u16()?;
            let expires_in_ms = er.u32()?;
            let agent_version = er.string()?;
            er.finish()?;
            if agent_version.is_empty() || agent_version.len() > MAX_AGENT_VERSION_LEN {
                return Err(bad("agent_version out of range"));
            }
            agents.push(AgentSummary {
                registration_id,
                session_id,
                pid,
                agent_version,
                protocol_version,
                capabilities,
                grant_policy,
                listen_port,
                expires_in_ms,
            });
        }
        r.finish()?;
        Ok(Self { agents })
    }
}

// ---------------------------------------------------------------------------
// Requests / replies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceRequest {
    Ping,
    Describe,
    RegisterAgent(AgentRegistration),
    Heartbeat(Heartbeat),
    Unregister(Unregister),
    ListAgents,
}

impl ServiceRequest {
    pub fn op(&self) -> u8 {
        match self {
            ServiceRequest::Ping => op::PING,
            ServiceRequest::Describe => op::DESCRIBE,
            ServiceRequest::RegisterAgent(_) => op::REGISTER_AGENT,
            ServiceRequest::Heartbeat(_) => op::AGENT_HEARTBEAT,
            ServiceRequest::Unregister(_) => op::UNREGISTER_AGENT,
            ServiceRequest::ListAgents => op::LIST_AGENTS,
        }
    }

    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        match self {
            ServiceRequest::Ping | ServiceRequest::Describe | ServiceRequest::ListAgents => {
                Ok(Vec::new())
            }
            ServiceRequest::RegisterAgent(reg) => reg.to_payload(),
            ServiceRequest::Heartbeat(hb) => Ok(hb.to_payload()),
            ServiceRequest::Unregister(un) => Ok(un.to_payload()),
        }
    }

    pub fn from_frame(op: u8, payload: &[u8]) -> Result<Self, IpcError> {
        match op {
            op::PING => {
                ensure_empty(payload)?;
                Ok(ServiceRequest::Ping)
            }
            op::DESCRIBE => {
                ensure_empty(payload)?;
                Ok(ServiceRequest::Describe)
            }
            op::LIST_AGENTS => {
                ensure_empty(payload)?;
                Ok(ServiceRequest::ListAgents)
            }
            op::REGISTER_AGENT => Ok(ServiceRequest::RegisterAgent(
                AgentRegistration::from_payload(payload)?,
            )),
            op::AGENT_HEARTBEAT => Ok(ServiceRequest::Heartbeat(Heartbeat::from_payload(payload)?)),
            op::UNREGISTER_AGENT => Ok(ServiceRequest::Unregister(Unregister::from_payload(
                payload,
            )?)),
            _ => Err(bad("unknown service operation")),
        }
    }
}

fn ensure_empty(payload: &[u8]) -> Result<(), IpcError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(bad("operation takes no payload"))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceReply {
    Pong(Pong),
    ServiceInfo(ServiceInfo),
    Registered(Registered),
    HeartbeatAck(HeartbeatAck),
    Ack,
    Agents(AgentList),
}

impl ServiceReply {
    pub fn status(&self) -> WireStatus {
        WireStatus::Ok
    }

    pub fn to_payload(&self) -> Result<Vec<u8>, IpcError> {
        match self {
            ServiceReply::Pong(p) => p.to_payload(),
            ServiceReply::ServiceInfo(i) => i.to_payload(),
            ServiceReply::Registered(r) => Ok(r.to_payload()),
            ServiceReply::HeartbeatAck(a) => Ok(a.to_payload()),
            ServiceReply::Ack => Ok(Vec::new()),
            ServiceReply::Agents(l) => l.to_payload(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceError {
    BadRequest(String),
    Unauthorized(String),
    NotFound(String),
    Internal(String),
}

impl ServiceError {
    pub fn status(&self) -> WireStatus {
        match self {
            ServiceError::BadRequest(_) => WireStatus::BadRequest,
            ServiceError::Unauthorized(_) => WireStatus::Unauthorized,
            ServiceError::NotFound(_) => WireStatus::NotFound,
            ServiceError::Internal(_) => WireStatus::Internal,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            ServiceError::BadRequest(s)
            | ServiceError::Unauthorized(s)
            | ServiceError::NotFound(s)
            | ServiceError::Internal(s) => s,
        }
    }
}

/// Auditable state transitions emitted by [`ServiceState::handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceAudit {
    Registered {
        registration_id: u64,
        session_id: u32,
        pid: u32,
        agent_version: String,
        grant_policy: u16,
        listen_port: u16,
    },
    Unregistered {
        registration_id: u64,
        session_id: u32,
        pid: u32,
    },
    Expired {
        registration_id: u64,
        session_id: u32,
        pid: u32,
    },
}

impl ServiceAudit {
    pub fn event(&self) -> &'static str {
        match self {
            ServiceAudit::Registered { .. } => "agent.register",
            ServiceAudit::Unregistered { .. } => "agent.unregister",
            ServiceAudit::Expired { .. } => "agent.expired",
        }
    }

    pub fn fields(&self) -> Vec<(&'static str, String)> {
        match self {
            ServiceAudit::Registered {
                registration_id,
                session_id,
                pid,
                agent_version,
                grant_policy,
                listen_port,
            } => vec![
                ("registration_id", registration_id.to_string()),
                ("session_id", session_id.to_string()),
                ("pid", pid.to_string()),
                ("agent_version", agent_version.clone()),
                ("grant_policy", format!("0x{grant_policy:02X}")),
                ("listen_port", listen_port.to_string()),
            ],
            ServiceAudit::Unregistered {
                registration_id,
                session_id,
                pid,
            }
            | ServiceAudit::Expired {
                registration_id,
                session_id,
                pid,
            } => vec![
                ("registration_id", registration_id.to_string()),
                ("session_id", session_id.to_string()),
                ("pid", pid.to_string()),
            ],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceOutcome {
    pub reply: ServiceReply,
    pub audit: Vec<ServiceAudit>,
}

#[derive(Debug, Clone)]
struct AgentEntry {
    session_id: u32,
    pid: u32,
    agent_version: String,
    protocol_version: u16,
    capabilities: u32,
    grant_policy: u16,
    listen_port: u16,
    last_seen_ms: u64,
    ttl_ms: u64,
}

/// In-memory registry maintained by the system service.
#[derive(Debug)]
pub struct ServiceState {
    service_version: String,
    service_session_id: u32,
    started_ms: u64,
    next_registration_id: u64,
    registrations_total: u64,
    expired_total: u64,
    agents: BTreeMap<u64, AgentEntry>,
}

impl ServiceState {
    pub fn new(service_version: impl Into<String>, service_session_id: u32, now_ms: u64) -> Self {
        Self {
            service_version: service_version.into(),
            service_session_id,
            started_ms: now_ms,
            next_registration_id: 1,
            registrations_total: 0,
            expired_total: 0,
            agents: BTreeMap::new(),
        }
    }

    pub fn registered_count(&self) -> usize {
        self.agents.len()
    }

    fn prune_expired(&mut self, now_ms: u64, audit: &mut Vec<ServiceAudit>) {
        let expired: Vec<u64> = self
            .agents
            .iter()
            .filter(|(_, entry)| now_ms.saturating_sub(entry.last_seen_ms) > entry.ttl_ms)
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(entry) = self.agents.remove(&id) {
                self.expired_total = self.expired_total.saturating_add(1);
                audit.push(ServiceAudit::Expired {
                    registration_id: id,
                    session_id: entry.session_id,
                    pid: entry.pid,
                });
            }
        }
    }

    fn check_owner(entry: &AgentEntry, peer: &PeerIdentity) -> Result<(), ServiceError> {
        if entry.pid != peer.pid || entry.session_id != peer.session_id {
            return Err(ServiceError::Unauthorized(
                "registration belongs to a different peer".into(),
            ));
        }
        Ok(())
    }

    pub fn handle(
        &mut self,
        peer: &PeerIdentity,
        request: ServiceRequest,
        now_ms: u64,
    ) -> Result<ServiceOutcome, ServiceError> {
        let mut audit = Vec::new();
        self.prune_expired(now_ms, &mut audit);
        let uptime_ms = now_ms.saturating_sub(self.started_ms);
        let reply = match request {
            ServiceRequest::Ping => ServiceReply::Pong(Pong {
                service_version: self.service_version.clone(),
                session_id: self.service_session_id,
                uptime_ms,
            }),
            ServiceRequest::Describe => ServiceReply::ServiceInfo(ServiceInfo {
                service_version: self.service_version.clone(),
                session_id: self.service_session_id,
                uptime_ms,
                registered_agents: self.agents.len() as u32,
                registrations_total: self.registrations_total,
                expired_total: self.expired_total,
            }),
            ServiceRequest::RegisterAgent(reg) => {
                reg.validate()
                    .map_err(|e| ServiceError::BadRequest(e.to_string()))?;
                if reg.session_id != peer.session_id || reg.pid != peer.pid {
                    return Err(ServiceError::Unauthorized(
                        "registration identity does not match peer process".into(),
                    ));
                }
                let registration_id = self.next_registration_id;
                self.next_registration_id = self.next_registration_id.wrapping_add(1).max(1);
                self.registrations_total = self.registrations_total.saturating_add(1);
                self.agents.insert(
                    registration_id,
                    AgentEntry {
                        session_id: reg.session_id,
                        pid: reg.pid,
                        agent_version: reg.agent_version.clone(),
                        protocol_version: reg.protocol_version,
                        capabilities: reg.capabilities,
                        grant_policy: reg.grant_policy,
                        listen_port: reg.listen_port,
                        last_seen_ms: now_ms,
                        ttl_ms: REGISTRATION_TTL_MS,
                    },
                );
                audit.push(ServiceAudit::Registered {
                    registration_id,
                    session_id: reg.session_id,
                    pid: reg.pid,
                    agent_version: reg.agent_version,
                    grant_policy: reg.grant_policy,
                    listen_port: reg.listen_port,
                });
                ServiceReply::Registered(Registered {
                    registration_id,
                    ttl_ms: REGISTRATION_TTL_MS as u32,
                    heartbeat_interval_ms: HEARTBEAT_INTERVAL_MS,
                })
            }
            ServiceRequest::Heartbeat(hb) => {
                if hb.session_id != peer.session_id || hb.pid != peer.pid {
                    return Err(ServiceError::Unauthorized(
                        "heartbeat identity does not match peer process".into(),
                    ));
                }
                let entry = self.agents.get_mut(&hb.registration_id).ok_or_else(|| {
                    ServiceError::NotFound(
                        "registration not found (expired or unregistered)".into(),
                    )
                })?;
                Self::check_owner(entry, peer)?;
                entry.last_seen_ms = now_ms;
                ServiceReply::HeartbeatAck(HeartbeatAck {
                    expires_in_ms: entry.ttl_ms as u32,
                })
            }
            ServiceRequest::Unregister(un) => {
                if un.session_id != peer.session_id || un.pid != peer.pid {
                    return Err(ServiceError::Unauthorized(
                        "unregister identity does not match peer process".into(),
                    ));
                }
                let entry = self
                    .agents
                    .get(&un.registration_id)
                    .ok_or_else(|| ServiceError::NotFound("registration not found".into()))?;
                Self::check_owner(entry, peer)?;
                let removed = self
                    .agents
                    .remove(&un.registration_id)
                    .expect("checked above");
                audit.push(ServiceAudit::Unregistered {
                    registration_id: un.registration_id,
                    session_id: removed.session_id,
                    pid: removed.pid,
                });
                ServiceReply::Ack
            }
            ServiceRequest::ListAgents => {
                let agents = self
                    .agents
                    .iter()
                    .take(MAX_LISTED_AGENTS)
                    .map(|(id, e)| AgentSummary {
                        registration_id: *id,
                        session_id: e.session_id,
                        pid: e.pid,
                        agent_version: e.agent_version.clone(),
                        protocol_version: e.protocol_version,
                        capabilities: e.capabilities,
                        grant_policy: e.grant_policy,
                        listen_port: e.listen_port,
                        expires_in_ms: e
                            .ttl_ms
                            .saturating_sub(now_ms.saturating_sub(e.last_seen_ms))
                            .min(u32::MAX as u64) as u32,
                    })
                    .collect();
                ServiceReply::Agents(AgentList { agents })
            }
        };
        Ok(ServiceOutcome { reply, audit })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(pid: u32, session: u32) -> PeerIdentity {
        PeerIdentity {
            pid,
            session_id: session,
            user_sid: "S-1-5-21-1-2-3-1001".into(),
        }
    }

    fn registration(session: u32, pid: u32) -> AgentRegistration {
        AgentRegistration {
            session_id: session,
            pid,
            agent_version: "0.1.0".into(),
            protocol_version: EXPECTED_PROTOCOL_VERSION,
            capabilities: CAP_VIDEO | CAP_CONTROL_PIPE,
            grant_policy: 0x03,
            listen_port: 4433,
        }
    }

    #[test]
    fn registration_lifecycle_is_peer_bound() {
        let mut state = ServiceState::new("0.1.0", 0, 1_000);
        let p = peer(4242, 1);

        let outcome = state
            .handle(
                &p,
                ServiceRequest::RegisterAgent(registration(1, 4242)),
                1_000,
            )
            .unwrap();
        let id = match outcome.reply {
            ServiceReply::Registered(r) => r.registration_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(id, 1);
        assert_eq!(outcome.audit.len(), 1);
        assert_eq!(outcome.audit[0].event(), "agent.register");
        assert_eq!(state.registered_count(), 1);

        // Spoofing another pid/session in RegisterAgent is rejected.
        assert!(matches!(
            state.handle(
                &p,
                ServiceRequest::RegisterAgent(registration(1, 9999)),
                1_000
            ),
            Err(ServiceError::Unauthorized(_))
        ));
        assert!(matches!(
            state.handle(
                &p,
                ServiceRequest::RegisterAgent(registration(2, 4242)),
                1_000
            ),
            Err(ServiceError::Unauthorized(_))
        ));

        // Heartbeat from an unrelated peer cannot refresh the registration.
        let other = peer(5555, 1);
        let hb = Heartbeat {
            registration_id: id,
            session_id: 1,
            pid: 4242,
        };
        assert!(matches!(
            state.handle(&other, ServiceRequest::Heartbeat(hb.clone()), 2_000),
            Err(ServiceError::Unauthorized(_))
        ));
        // Even if the heartbeats' claimed identity matches, ownership is
        // checked against the kernel-derived peer identity.
        let spoofed = Heartbeat {
            registration_id: id,
            session_id: 1,
            pid: 5555,
        };
        assert!(matches!(
            state.handle(&other, ServiceRequest::Heartbeat(spoofed), 2_000),
            Err(ServiceError::Unauthorized(_)) | Err(ServiceError::NotFound(_))
        ));
        // Real owner refreshes.
        let ack = state
            .handle(&p, ServiceRequest::Heartbeat(hb.clone()), 2_000)
            .unwrap();
        assert!(matches!(ack.reply, ServiceReply::HeartbeatAck(_)));

        // Heartbeat after TTL is NotFound because the entry was pruned.
        let late = 2_000 + REGISTRATION_TTL_MS + 1;
        let expired = state
            .handle(&p, ServiceRequest::Heartbeat(hb), late)
            .unwrap_err();
        assert!(matches!(expired, ServiceError::NotFound(_)));

        // Re-register then unregister.
        let outcome = state
            .handle(
                &p,
                ServiceRequest::RegisterAgent(registration(1, 4242)),
                late,
            )
            .unwrap();
        let id2 = match outcome.reply {
            ServiceReply::Registered(r) => r.registration_id,
            other => panic!("unexpected reply: {other:?}"),
        };
        assert_eq!(id2, 2);
        let unreg = Unregister {
            registration_id: id2,
            session_id: 1,
            pid: 4242,
        };
        assert!(matches!(
            state.handle(&other, ServiceRequest::Unregister(unreg.clone()), late),
            Err(ServiceError::Unauthorized(_)) | Err(ServiceError::NotFound(_))
        ));
        let done = state
            .handle(&p, ServiceRequest::Unregister(unreg), late)
            .unwrap();
        assert_eq!(done.reply, ServiceReply::Ack);
        assert_eq!(state.registered_count(), 0);
    }

    #[test]
    fn expiry_is_pruned_and_listed_agents_have_remaining_ttl() {
        let mut state = ServiceState::new("svc", 0, 100);
        let p = peer(10, 1);
        state
            .handle(&p, ServiceRequest::RegisterAgent(registration(1, 10)), 100)
            .unwrap();
        let outcome = state.handle(&p, ServiceRequest::ListAgents, 5_000).unwrap();
        match outcome.reply {
            ServiceReply::Agents(list) => {
                assert_eq!(list.agents.len(), 1);
                assert_eq!(
                    list.agents[0].expires_in_ms,
                    (REGISTRATION_TTL_MS - 4_900) as u32
                );
            }
            other => panic!("unexpected reply: {other:?}"),
        }

        let outcome = state.handle(&p, ServiceRequest::Describe, 200_000).unwrap();
        match outcome.reply {
            ServiceReply::ServiceInfo(info) => {
                assert_eq!(info.registered_agents, 0);
                assert_eq!(info.registrations_total, 1);
                assert_eq!(info.expired_total, 1);
            }
            other => panic!("unexpected reply: {other:?}"),
        }
        assert_eq!(outcome.audit.len(), 1);
        assert_eq!(outcome.audit[0].event(), "agent.expired");
        let _ = Pong::to_payload;
    }

    #[test]
    fn payload_schemas_roundtrip_and_reject_malformed_bytes() {
        let reg = registration(1, 42);
        let payload = reg.to_payload().unwrap();
        assert_eq!(AgentRegistration::from_payload(&payload).unwrap(), reg);
        let err = AgentRegistration::from_payload(&payload[..payload.len() - 1]).unwrap_err();
        assert!(matches!(err, IpcError::Wire(_)));
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(AgentRegistration::from_payload(&trailing).is_err());

        let bad_version = AgentRegistration {
            agent_version: String::new(),
            ..reg.clone()
        };
        assert!(bad_version.validate().is_err());
        let bad_proto = AgentRegistration {
            protocol_version: 2,
            ..reg.clone()
        };
        assert!(bad_proto.validate().is_err());
        let bad_caps = AgentRegistration {
            capabilities: 1 << 30,
            ..reg
        };
        assert!(bad_caps.validate().is_err());

        let pong = Pong {
            service_version: "0.1.0".into(),
            session_id: 1,
            uptime_ms: 77,
        };
        assert_eq!(
            Pong::from_payload(&pong.to_payload().unwrap()).unwrap(),
            pong
        );

        let info = ServiceInfo {
            service_version: "0.1.0".into(),
            session_id: 0,
            uptime_ms: 5,
            registered_agents: 2,
            registrations_total: 9,
            expired_total: 1,
        };
        assert_eq!(
            ServiceInfo::from_payload(&info.to_payload().unwrap()).unwrap(),
            info
        );

        let list = AgentList {
            agents: vec![AgentSummary {
                registration_id: 7,
                session_id: 1,
                pid: 42,
                agent_version: "0.1.0".into(),
                protocol_version: 1,
                capabilities: CAP_VIDEO,
                grant_policy: 0x03,
                listen_port: 4433,
                expires_in_ms: 1000,
            }],
        };
        let bytes = list.to_payload().unwrap();
        assert_eq!(AgentList::from_payload(&bytes).unwrap(), list);
        // Count field claims more entries than are present.
        let mut bogus = bytes.clone();
        bogus[0..2].copy_from_slice(&5u16.to_le_bytes());
        assert!(AgentList::from_payload(&bogus).is_err());
        // Huge declared agent count is rejected before allocation.
        let mut huge = bytes.clone();
        huge[0..2].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(AgentList::from_payload(&huge).is_err());

        // Request framing.
        assert!(matches!(
            ServiceRequest::from_frame(op::PING, b"").unwrap(),
            ServiceRequest::Ping
        ));
        assert!(ServiceRequest::from_frame(op::PING, b"x").is_err());
        assert!(ServiceRequest::from_frame(99, b"").is_err());
        let req = ServiceRequest::RegisterAgent(registration(1, 42));
        let req_payload = req.to_payload().unwrap();
        assert_eq!(
            ServiceRequest::from_frame(req.op(), &req_payload).unwrap(),
            req
        );
        let hb = ServiceRequest::Heartbeat(Heartbeat {
            registration_id: 1,
            session_id: 1,
            pid: 42,
        });
        assert_eq!(
            ServiceRequest::from_frame(hb.op(), &hb.to_payload().unwrap()).unwrap(),
            hb
        );
    }
}
