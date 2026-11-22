use crate::behavior::BehaviorTracker;
use crate::packet::{Endpoint, Packet};
use crate::prefilter::classify;
use serde::Serialize;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::time::{Duration, Instant};

pub const SECOND: i64 = 10_000_000;
const MAX_FLOWS: usize = 100_000;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FlowKey(Endpoint, Endpoint, u8);

impl FlowKey {
    fn new(packet: Packet) -> Self {
        let (a, b) = if packet.src <= packet.dst {
            (packet.src, packet.dst)
        } else {
            (packet.dst, packet.src)
        };
        Self(a, b, packet.protocol)
    }
}

#[derive(Clone, Copy, Default, Debug)]
struct RunningStats {
    count: u32,
    mean: f64,
    m2: f64,
    min: f64,
    max: f64,
}

impl RunningStats {
    fn push(&mut self, value: f64) {
        self.count += 1;
        let delta = value - self.mean;
        self.mean += delta / f64::from(self.count);
        self.m2 += delta * (value - self.mean);
        if self.count == 1 {
            self.min = value;
            self.max = value;
        } else {
            self.min = self.min.min(value);
            self.max = self.max.max(value);
        }
    }

    fn stddev(self) -> f64 {
        if self.count > 1 {
            (self.m2 / f64::from(self.count - 1)).sqrt()
        } else {
            0.0
        }
    }
}

#[derive(Default)]
struct DirectionStats {
    packets: u64,
    bytes: u64,
    iat: RunningStats,
    last_ticks: Option<i64>,
}

impl DirectionStats {
    fn update(&mut self, packet: Packet) {
        self.packets += 1;
        self.bytes += packet.flow_bytes as u64;
        if let Some(last) = self.last_ticks {
            self.iat.push((packet.ticks - last) as f64 * 0.0001);
        }
        self.last_ticks = Some(packet.ticks);
    }
}

pub struct Flow {
    src: Endpoint,
    dst: Endpoint,
    protocol: u8,
    start: i64,
    last: i64,
    inbound: bool,
    directions: [DirectionStats; 2],
    sizes: RunningStats,
    flags: [u64; 5],
}

#[derive(Clone, Copy)]
pub struct FlowStats {
    pub port: u16,
    pub protocol: u8,
    pub forward: u64,
    pub backward: u64,
    pub duration: f64,
    pub mean: f64,
    pub stddev: f64,
    pub flags: [u64; 5],
}

impl Flow {
    fn new(packet: Packet, swap: bool, inbound: bool) -> Self {
        let (src, dst) = if swap {
            (packet.dst, packet.src)
        } else {
            (packet.src, packet.dst)
        };
        Self {
            src,
            dst,
            protocol: packet.protocol,
            start: packet.ticks,
            last: packet.ticks,
            inbound,
            directions: Default::default(),
            sizes: RunningStats::default(),
            flags: [0; 5],
        }
    }

    fn update(&mut self, packet: Packet) {
        self.directions[usize::from(packet.src != self.src)].update(packet);
        self.sizes.push(packet.flow_bytes as f64);
        for (count, flag) in self.flags.iter_mut().zip(packet.flags) {
            *count += u64::from(flag);
        }
        self.last = packet.ticks;
    }

    fn duration_seconds(&self) -> f64 {
        (self.last - self.start) as f64 * 0.000_000_1
    }

    fn stats(&self) -> FlowStats {
        let [fwd, bwd] = &self.directions;
        FlowStats {
            port: self.dst.port,
            protocol: self.protocol,
            forward: fwd.packets.max(bwd.packets),
            backward: fwd.packets.min(bwd.packets),
            duration: self.duration_seconds(),
            mean: self.sizes.mean,
            stddev: self.sizes.stddev(),
            flags: self.flags,
        }
    }

    fn features(&self) -> [f32; 20] {
        let [fwd, bwd] = &self.directions;
        let duration = clamp(self.duration_seconds() * 1000.0);
        let rate = |value: u64| {
            if duration > 0.0 {
                clamp(value as f64 / f64::from(duration))
            } else {
                0.0
            }
        };
        [
            duration,
            clamp(fwd.packets as f64),
            clamp(bwd.packets as f64),
            clamp(fwd.bytes as f64),
            clamp(bwd.bytes as f64),
            clamp(self.sizes.min),
            clamp(self.sizes.max),
            clamp(self.sizes.mean),
            clamp(self.sizes.stddev()),
            clamp(fwd.iat.mean),
            clamp(fwd.iat.stddev()),
            clamp(fwd.iat.max),
            clamp(fwd.iat.min),
            clamp(bwd.iat.mean),
            clamp(bwd.iat.stddev()),
            clamp(bwd.iat.max),
            clamp(bwd.iat.min),
            rate(fwd.bytes + bwd.bytes),
            rate(fwd.packets + bwd.packets),
            if fwd.packets > 0 {
                clamp(bwd.packets as f64 / fwd.packets as f64)
            } else {
                0.0
            },
        ]
    }

    fn event(&self, kind: &'static str, trigger: i64, verdict: Verdict) -> FlowEvent {
        FlowEvent {
            kind,
            trigger,
            source_ip: self.src.address,
            source_port: self.src.port,
            destination_ip: self.dst.address,
            destination_port: self.dst.port,
            protocol: self.protocol,
            start: self.start,
            end: self.last,
            inbound: self.inbound,
            flags: self.flags,
            features: self.features(),
            verdict,
        }
    }
}

fn clamp(value: f64) -> f32 {
    if value.is_finite() && value > 0.0 {
        value as f32
    } else {
        0.0
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Aggregate {
    pub total_packets: usize,
    pub distinct_ports: usize,
    pub distinct_destination_ips: usize,
    pub syn_count: usize,
    pub ack_count: usize,
    pub icmp_count: usize,
    pub auth_connections: usize,
    pub window_seconds: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    pub known: bool,
    pub spoofed: bool,
    pub attack_type: Option<&'static str>,
    pub description: String,
    pub aggregate: Option<Aggregate>,
}

impl Verdict {
    pub fn suspicious(description: impl Into<String>) -> Self {
        Self {
            known: false,
            spoofed: false,
            attack_type: None,
            description: description.into(),
            aggregate: None,
        }
    }

    pub fn known(attack: &'static str, description: String, aggregate: Option<Aggregate>) -> Self {
        Self {
            known: true,
            spoofed: aggregate.is_none(),
            attack_type: Some(attack),
            description,
            aggregate,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowEvent {
    pub kind: &'static str,
    pub trigger: i64,
    pub source_ip: IpAddr,
    pub source_port: u16,
    pub destination_ip: IpAddr,
    pub destination_port: u16,
    pub protocol: u8,
    pub start: i64,
    pub end: i64,
    pub inbound: bool,
    pub flags: [u64; 5],
    pub features: [f32; 20],
    pub verdict: Verdict,
}

pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    behavior: BehaviorTracker,
    heuristics: bool,
    idle_timeout: i64,
    local: Vec<IpAddr>,
    unknown_direction: bool,
    pub rejected_packets: usize,
}

impl FlowTable {
    pub fn new(
        local: Vec<IpAddr>,
        unknown_direction: bool,
        heuristics: bool,
        idle_seconds: u32,
    ) -> Self {
        Self {
            flows: HashMap::new(),
            behavior: BehaviorTracker::default(),
            heuristics,
            idle_timeout: i64::from(idle_seconds) * SECOND,
            local,
            unknown_direction,
            rejected_packets: 0,
        }
    }

    pub fn set_heuristics(&mut self, enabled: bool) {
        self.heuristics = enabled;
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn process(&mut self, packet: Packet) -> Option<FlowEvent> {
        let src_local = self.local.contains(&packet.src.address);
        let dst_local = self.local.contains(&packet.dst.address);
        let inbound = self.unknown_direction || (dst_local && !src_local);
        let verdict = if self.heuristics {
            if inbound {
                self.behavior.observe(packet);
            }
            self.behavior.evaluate_fast(packet)
        } else {
            None
        };

        let has_capacity = self.len() < MAX_FLOWS;
        let flow = match self.flows.entry(FlowKey::new(packet)) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(entry) if has_capacity => {
                Some(entry.insert(Flow::new(packet, src_local && !dst_local, inbound)))
            }
            Entry::Vacant(_) => {
                self.rejected_packets += 1;
                None
            }
        };
        if let Some(flow) = flow {
            flow.update(packet);
            return verdict.map(|v| flow.event("immediate", packet.ticks, v));
        }
        verdict.map(|verdict| FlowEvent {
            kind: "immediate",
            trigger: packet.ticks,
            source_ip: packet.src.address,
            source_port: packet.src.port,
            destination_ip: packet.dst.address,
            destination_port: packet.dst.port,
            protocol: packet.protocol,
            start: packet.ticks,
            end: packet.ticks,
            inbound,
            flags: packet.flags.map(u64::from),
            features: [0.0; 20],
            verdict,
        })
    }

    pub fn expire(&mut self, now: i64, mut deliver: impl FnMut(FlowEvent)) {
        self.behavior.prune(now);
        let deadline = Instant::now() + Duration::from_millis(200);
        self.flows.retain(|_, flow| {
            if now - flow.last <= self.idle_timeout || Instant::now() >= deadline {
                return true;
            }
            let verdict = if self.heuristics {
                self.behavior
                    .evaluate(flow.src.address, now)
                    .or_else(|| classify(flow.stats()))
            } else {
                Some(Verdict::suspicious(
                    "Heuristic detection disabled; forwarded to the AI engine.",
                ))
            };
            if let Some(verdict) = verdict {
                deliver(flow.event("expired", now, verdict));
            }
            false
        });
    }
}
