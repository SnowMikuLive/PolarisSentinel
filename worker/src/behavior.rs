use crate::flow::{Aggregate, SECOND, Verdict};
use crate::packet::{ACK, FIN, ICMP, Packet, SYN, TCP, UDP};
use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::IpAddr;

const WINDOW: i64 = 10 * SECOND;
const COOLDOWN: i64 = 5 * SECOND;
const SCAN_WINDOW: i64 = 180 * SECOND;
const MAX_TRACKED_SOURCES: usize = 50_000;
const MAX_SCAN_ENTRIES: usize = 4096;
const NEVER: i64 = i64::MIN / 2;

pub struct BehaviorTracker {
    sources: HashMap<IpAddr, SourceWindow>,
    scans: HashMap<IpAddr, ScanWindow>,
    global_packets: VecDeque<(i64, IpAddr)>,
    global_sources: HashMap<IpAddr, usize>,
    global_last_flagged: i64,
}

impl Default for BehaviorTracker {
    fn default() -> Self {
        Self {
            sources: HashMap::new(),
            scans: HashMap::new(),
            global_packets: VecDeque::new(),
            global_sources: HashMap::new(),
            global_last_flagged: NEVER,
        }
    }
}

impl BehaviorTracker {
    pub fn observe(&mut self, packet: Packet) {
        let source = packet.src.address;
        self.global_packets.push_back((packet.ticks, source));
        increment(&mut self.global_sources, source);
        self.trim_global(packet.ticks);

        let under_limit = self.sources.len() < MAX_TRACKED_SOURCES;
        let window = match self.sources.entry(source) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if under_limit => entry.insert(SourceWindow::default()),
            Entry::Vacant(_) => return,
        };
        window.observe(packet);

        let is_probe = (packet.protocol == TCP
            && ((packet.flags[SYN] && !packet.flags[ACK]) || packet.flags[FIN]))
            || (packet.protocol == UDP && packet.dst.port <= 49_151)
            || packet.protocol == ICMP;
        if is_probe {
            let under_limit = self.scans.len() < MAX_TRACKED_SOURCES;
            let scan = match self.scans.entry(source) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) if under_limit => entry.insert(ScanWindow::default()),
                Entry::Vacant(_) => return,
            };
            scan.observe(packet);
        }
    }

    pub fn evaluate_fast(&mut self, packet: Packet) -> Option<Verdict> {
        if self.global_packets.len() >= 150
            && self.global_sources.len() >= 8
            && packet.ticks - self.global_last_flagged >= COOLDOWN
        {
            self.global_last_flagged = packet.ticks;
            return Some(Verdict::known(
                "DoS",
                format!(
                    "Distributed flood: {} packets from {} sources in 10s",
                    self.global_packets.len(),
                    self.global_sources.len()
                ),
                None,
            ));
        }
        self.evaluate(packet.src.address, packet.ticks)
    }

    pub fn evaluate(&mut self, source: IpAddr, now: i64) -> Option<Verdict> {
        let window = self.sources.get_mut(&source)?;
        if now - window.last_flagged < COOLDOWN {
            return None;
        }
        let verdict = window.classify(self.scans.get(&source))?;
        window.last_flagged = now;
        Some(verdict)
    }

    pub fn prune(&mut self, now: i64) {
        self.trim_global(now);
        self.sources
            .retain(|_, window| now - window.last_seen <= WINDOW);
        self.scans
            .retain(|_, scan| now - scan.last_seen <= SCAN_WINDOW);
    }

    fn trim_global(&mut self, now: i64) {
        let cutoff = now - WINDOW;
        while self
            .global_packets
            .front()
            .is_some_and(|&(time, _)| time < cutoff)
        {
            let (_, source) = self.global_packets.pop_front().unwrap();
            decrement(&mut self.global_sources, source);
        }
    }
}

#[derive(Clone, Copy)]
enum ObservationType {
    Syn,
    Ack,
    Icmp,
    Other,
}

impl ObservationType {
    fn new(packet: Packet) -> Self {
        if packet.protocol == ICMP {
            Self::Icmp
        } else if packet.flags[SYN] {
            Self::Syn
        } else if packet.flags[ACK] {
            Self::Ack
        } else {
            Self::Other
        }
    }
}

struct Observation {
    time: i64,
    destination: IpAddr,
    port: u16,
    kind: ObservationType,
}

struct SourceWindow {
    observations: VecDeque<Observation>,
    ports: HashMap<u16, usize>,
    destinations: HashMap<IpAddr, usize>,
    auth_connections: usize,
    last_auth_port: u16,
    syn: usize,
    ack: usize,
    icmp: usize,
    last_seen: i64,
    last_flagged: i64,
}

impl Default for SourceWindow {
    fn default() -> Self {
        Self {
            observations: VecDeque::new(),
            ports: HashMap::new(),
            destinations: HashMap::new(),
            auth_connections: 0,
            last_auth_port: 0,
            syn: 0,
            ack: 0,
            icmp: 0,
            last_seen: NEVER,
            last_flagged: NEVER,
        }
    }
}

impl SourceWindow {
    // The C# window discards the old prefix after each observation. Maintain its counters as
    // entries enter and leave so evaluation does not scan the same observations again.
    fn observe(&mut self, packet: Packet) {
        let kind = ObservationType::new(packet);
        let port = packet.dst.port;
        let destination = packet.dst.address;
        self.last_seen = packet.ticks;
        self.observations.push_back(Observation {
            time: packet.ticks,
            destination,
            port,
            kind,
        });
        increment(&mut self.ports, port);
        increment(&mut self.destinations, destination);
        match kind {
            ObservationType::Syn => {
                self.syn += 1;
                if matches!(port, 21 | 22) {
                    self.auth_connections += 1;
                    self.last_auth_port = port;
                }
            }
            ObservationType::Ack => self.ack += 1,
            ObservationType::Icmp => self.icmp += 1,
            ObservationType::Other => {}
        }

        let cutoff = self.last_seen - WINDOW;
        while self
            .observations
            .front()
            .is_some_and(|item| item.time < cutoff)
        {
            let old = self.observations.pop_front().unwrap();
            decrement(&mut self.ports, old.port);
            decrement(&mut self.destinations, old.destination);
            match old.kind {
                ObservationType::Syn => {
                    self.syn -= 1;
                    if matches!(old.port, 21 | 22) {
                        self.auth_connections -= 1;
                    }
                }
                ObservationType::Ack => self.ack -= 1,
                ObservationType::Icmp => self.icmp -= 1,
                ObservationType::Other => {}
            }
        }
    }

    fn classify(&self, scan: Option<&ScanWindow>) -> Option<Verdict> {
        let (mut probed_ports, mut probed_hosts) = (0, 0);
        if let Some(scan) = scan {
            probed_ports = scan
                .ports
                .values()
                .filter(|sample| sample.packets <= 3)
                .count();
            probed_hosts = scan
                .hosts
                .values()
                .filter(|sample| sample.packets <= 2)
                .count();
        }
        let total = self.observations.len();
        let ports = self.ports.len();
        let destinations = self.destinations.len();
        let (attack, detail) = if probed_ports >= 6 {
            (
                "PortScan",
                format!("Port scan: {probed_ports} ports probed from one source"),
            )
        } else if probed_hosts >= 3 {
            (
                "PortScan",
                format!("Host sweep: {probed_hosts} hosts probed from one source"),
            )
        } else if total >= 60 && ports >= 3 {
            (
                "DoS",
                format!("Multi-port flood: {total} packets across {ports} ports from one source"),
            )
        } else if self.icmp >= 5 {
            (
                "DoS",
                format!("ICMP flood: {} ICMP packets from one source", self.icmp),
            )
        } else if total >= 60 {
            (
                "DoS",
                format!("Packet flood: {total} packets from one source"),
            )
        } else if destinations >= 3 && ports <= 2 && total <= destinations * 2 {
            (
                "PortScan",
                format!("Host sweep: {destinations} hosts probed from one source"),
            )
        } else if ports >= 6 && total <= ports * 3 {
            (
                "PortScan",
                format!("Port scan: {ports} distinct ports from one source"),
            )
        } else if self.auth_connections >= 2 && total <= self.auth_connections * 20 {
            let service = if self.last_auth_port == 22 {
                "SSH"
            } else {
                "FTP"
            };
            (
                "BruteForce",
                format!(
                    "{service} brute force: {} connections from one source",
                    self.auth_connections
                ),
            )
        } else if self.syn >= 8 && self.ack == 0 {
            (
                "DoS",
                format!("TCP SYN flood: {} SYNs from one source", self.syn),
            )
        } else {
            return None;
        };
        Some(Verdict::known(
            attack,
            detail,
            Some(Aggregate {
                total_packets: total,
                distinct_ports: ports,
                distinct_destination_ips: destinations,
                syn_count: self.syn,
                ack_count: self.ack,
                icmp_count: self.icmp,
                auth_connections: self.auth_connections,
                window_seconds: 10,
            }),
        ))
    }
}

struct ScanEntry {
    packets: usize,
    last_seen: i64,
}

struct ScanWindow {
    ports: HashMap<u16, ScanEntry>,
    hosts: HashMap<IpAddr, ScanEntry>,
    last_pruned_at: i64,
    last_seen: i64,
}

impl Default for ScanWindow {
    fn default() -> Self {
        Self {
            ports: HashMap::new(),
            hosts: HashMap::new(),
            last_pruned_at: NEVER,
            last_seen: NEVER,
        }
    }
}

impl ScanWindow {
    fn observe(&mut self, packet: Packet) {
        self.last_seen = packet.ticks;
        if packet.ticks - self.last_pruned_at >= SECOND {
            self.last_pruned_at = packet.ticks;
            self.ports
                .retain(|_, entry| packet.ticks - entry.last_seen <= SCAN_WINDOW);
            self.hosts
                .retain(|_, entry| packet.ticks - entry.last_seen <= SCAN_WINDOW);
        }
        bump(&mut self.ports, packet.dst.port, packet.ticks);
        bump(&mut self.hosts, packet.dst.address, packet.ticks);
    }
}

fn bump<K: Eq + Hash>(map: &mut HashMap<K, ScanEntry>, key: K, now: i64) {
    let under_limit = map.len() < MAX_SCAN_ENTRIES;
    match map.entry(key) {
        Entry::Occupied(mut entry) => {
            entry.get_mut().packets += 1;
            entry.get_mut().last_seen = now;
        }
        Entry::Vacant(entry) if under_limit => {
            entry.insert(ScanEntry {
                packets: 1,
                last_seen: now,
            });
        }
        Entry::Vacant(_) => {}
    }
}

fn increment<K: Eq + Hash>(map: &mut HashMap<K, usize>, key: K) {
    *map.entry(key).or_default() += 1;
}

fn decrement<K: Eq + Hash>(map: &mut HashMap<K, usize>, key: K) {
    if let Entry::Occupied(mut entry) = map.entry(key) {
        *entry.get_mut() -= 1;
        if *entry.get() == 0 {
            entry.remove();
        }
    }
}
