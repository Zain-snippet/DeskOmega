#![no_main]

use ipc::service::{
    AgentList, AgentRegistration, AgentSummary, Heartbeat, HeartbeatAck, Pong, Registered,
    ServiceInfo, ServiceRequest, Unregister,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // Drive ServiceRequest::from_frame across every operation byte plus the
    // fuzzer-provided byte; the remainder is treated as payload.
    if data.is_empty() {
        return;
    }
    let payload = &data[1..];
    let _ = ServiceRequest::from_frame(data[0], payload);
    for op in 0u8..=10 {
        let _ = ServiceRequest::from_frame(op, payload);
    }
    // Individual payload decoders.
    let _ = AgentRegistration::from_payload(payload);
    let _ = Pong::from_payload(payload);
    let _ = ServiceInfo::from_payload(payload);
    let _ = Registered::from_payload(payload);
    let _ = Heartbeat::from_payload(payload);
    let _ = HeartbeatAck::from_payload(payload);
    let _ = Unregister::from_payload(payload);
    let _ = AgentSummary::from_payload(payload);
    let _ = AgentList::from_payload(payload);
});
