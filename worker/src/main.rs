mod behavior;
mod flow;
mod npcap;
mod output;
mod packet;
mod pcap;
mod prefilter;
mod process;

use crate::flow::{FlowTable, SECOND};
use crate::npcap::LiveCapture;
use crate::output::{LiveSummary, Output, ReplaySummary};
use crate::packet::{DecodeError, ICMP, Packet, TCP, UDP};
use crate::pcap::{Capture, Frame, Link};
use std::error::Error;
use std::fs::File;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Default)]
struct Totals {
    packets: u64,
    bytes: u64,
    tcp: u64,
    udp: u64,
    icmp: u64,
    malformed: u64,
}

impl Totals {
    fn add(&mut self, packet: Packet) {
        self.packets += 1;
        self.bytes += packet.ip_len as u64;
        match packet.protocol {
            TCP => self.tcp += 1,
            UDP => self.udp += 1,
            ICMP => self.icmp += 1,
            _ => {}
        }
    }

    fn summary(
        &self,
        previous: &Self,
        seconds: f64,
        table: &FlowTable,
        driver_drops: Option<u32>,
    ) -> LiveSummary {
        let packets = self.packets - previous.packets;
        let bytes = self.bytes - previous.bytes;
        let protocol_total =
            (self.tcp + self.udp + self.icmp - previous.tcp - previous.udp - previous.icmp).max(1)
                as f64;
        LiveSummary {
            packets_per_second: packets as f64 / seconds,
            bytes_per_second: bytes as f64 / seconds,
            bytes,
            active_flow_count: table.len(),
            tcp_share: (self.tcp - previous.tcp) as f64 / protocol_total,
            udp_share: (self.udp - previous.udp) as f64 / protocol_total,
            icmp_share: (self.icmp - previous.icmp) as f64 / protocol_total,
            driver_drops,
            rejected_packets: table.rejected_packets,
            malformed_packets: self.malformed,
        }
    }
}

struct CaptureEngine {
    table: FlowTable,
    totals: Totals,
    next_expiry: Option<i64>,
}

impl CaptureEngine {
    fn new(locals: Vec<IpAddr>, unknown_direction: bool, heuristics: bool, idle: u32) -> Self {
        Self {
            table: FlowTable::new(locals, unknown_direction, heuristics, idle),
            totals: Totals::default(),
            next_expiry: None,
        }
    }

    fn tick(&mut self, now: i64, output: &mut Output<impl Write>) -> io::Result<()> {
        let mut next = self.next_expiry.unwrap_or(now + SECOND);
        while now >= next {
            let expired_at = next;
            next += SECOND;
            if self.table.len() == 0 && now >= next {
                // After a gap with no flows there is no need to visit every empty interval.
                next += (now - next) / SECOND * SECOND;
            }
            self.expire(expired_at, output)?;
        }
        self.next_expiry = Some(next);
        Ok(())
    }

    fn expire(&mut self, now: i64, output: &mut Output<impl Write>) -> io::Result<()> {
        let trigger = process::qpc();
        // The expiry budget governs flow scanning. IPC backpressure must not change
        // which eligible flows are removed in this pass. At most the flow-table cap can
        // contribute an event, and the writer still flushes in batches of 64.
        let mut completed = Vec::new();
        self.table.expire(now, |event| completed.push(event));
        for event in completed {
            output.event(event, trigger)?;
        }
        output.flush_events()
    }

    fn accept(
        &mut self,
        frame: Frame<'_>,
        link: Link,
        output: &mut Output<impl Write>,
    ) -> io::Result<()> {
        let trigger = process::qpc();
        match Packet::decode(frame.bytes, link, frame.ticks) {
            Ok(packet) => {
                self.totals.add(packet);
                if let Some(event) = self.table.process(packet) {
                    output.event(event, trigger)?;
                }
            }
            Err(DecodeError::Ignored) => {}
            Err(DecodeError::Malformed) => self.totals.malformed += 1,
            Err(DecodeError::Unsupported) => {
                // The host can fall back to the managed parser when our supported IP subset is exceeded.
                return Err(io::Error::other(
                    "Unsupported IP frame encountered; managed fallback required",
                ));
            }
        }
        Ok(())
    }
}

struct Control {
    stop: AtomicBool,
    heuristics: AtomicBool,
}

fn read_control(heuristics: bool) -> Arc<Control> {
    let control = Arc::new(Control {
        stop: AtomicBool::new(false),
        heuristics: AtomicBool::new(heuristics),
    });
    let reader_state = control.clone();
    std::thread::spawn(move || {
        for line in io::stdin().lock().lines() {
            match line.as_deref() {
                Ok("heuristics true") => reader_state.heuristics.store(true, Ordering::Release),
                Ok("heuristics false") => reader_state.heuristics.store(false, Ordering::Release),
                _ => break,
            }
        }
        reader_state.stop.store(true, Ordering::Release);
    });
    control
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 7 {
        return Err("Usage: polaris-worker live DEVICE LOCALS HEURISTICS IDLE_SEC SUMMARY_SEC | replay PCAP LOCALS HEURISTICS IDLE_SEC RATE".into());
    }
    let unknown_direction = args[3] == "-";
    let addresses = if unknown_direction {
        vec![]
    } else {
        args[3]
            .split(',')
            // PacketDotNet supplies scope-zero packet addresses. Scoped device addresses
            // do not match them, yet their presence still disables the unknown-direction default.
            .filter(|address| !address.contains('%'))
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()?
    };
    let heuristics = args[4].parse()?;
    let idle_seconds = args[5].parse()?;
    let extra = args[6].parse()?;
    let engine = CaptureEngine::new(addresses, unknown_direction, heuristics, idle_seconds);
    let mut output = Output::new(BufWriter::with_capacity(64 * 1024, io::stdout().lock()));
    match args[1].as_str() {
        "live" => live(&args[2], heuristics, extra, engine, &mut output)?,
        "replay" => replay(&args[2], idle_seconds, extra, engine, &mut output)?,
        _ => return Err("Expected live or replay".into()),
    }
    Ok(())
}

fn live(
    path: &str,
    heuristics: bool,
    interval: u32,
    mut engine: CaptureEngine,
    output: &mut Output<impl Write>,
) -> io::Result<()> {
    let mut device = LiveCapture::open(path)?;
    let control = read_control(heuristics);
    let mut last_summary = Instant::now();
    let interval = Duration::from_secs(u64::from(interval.max(1)));
    let mut previous = Totals::default();
    output.ready()?;
    while !control.stop.load(Ordering::Acquire) {
        let link = device.link;
        let frame = device.next_frame()?;
        let now = (SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos()
            / 100) as i64;
        engine
            .table
            .set_heuristics(control.heuristics.load(Ordering::Acquire));
        engine.tick(now, output)?;
        if let Some(frame) = frame {
            engine.accept(
                Frame {
                    ticks: now,
                    ..frame
                },
                link,
                output,
            )?;
        }
        if last_summary.elapsed() >= interval {
            let summary = engine.totals.summary(
                &previous,
                last_summary.elapsed().as_secs_f64(),
                &engine.table,
                device.delivered_drops(),
            );
            output.summary(&summary)?;
            previous = engine.totals;
            last_summary = Instant::now();
        }
    }
    Ok(())
}

fn replay(
    path: &str,
    idle_seconds: u32,
    rate: u32,
    mut engine: CaptureEngine,
    output: &mut Output<impl Write>,
) -> io::Result<()> {
    let mut reader = Capture::new(BufReader::with_capacity(256 * 1024, File::open(path)?))?;
    let link = reader.link;
    let mut count = 0usize;
    let mut last = 0;
    output.ready()?;
    let start = Instant::now();
    let cpu = process::cpu_seconds();
    while let Some(frame) = reader.read_frame()? {
        if rate > 0 && count.is_multiple_of(64) {
            let expected = count as f64 / f64::from(rate);
            while start.elapsed().as_secs_f64() < expected {
                process::pacing_sleep();
            }
        }
        last = frame.ticks;
        engine.tick(last, output)?;
        engine.accept(frame, link, output)?;
        count += 1;
    }
    for pass in 1..=30 {
        if engine.table.len() == 0 {
            break;
        }
        engine.expire(last + (i64::from(idle_seconds) + 1 + pass) * SECOND, output)?;
    }
    output.done(&ReplaySummary {
        packets: count,
        ip_packets: engine.totals.packets as usize,
        cap_rejected_packets: engine.table.rejected_packets,
        malformed_packets: engine.totals.malformed,
        pending_flows: engine.table.len(),
        cpu_seconds: cpu
            .zip(process::cpu_seconds())
            .map(|(before, after)| after - before),
        peak_working_set_bytes: process::peak_working_set(),
        elapsed_seconds: start.elapsed().as_secs_f64(),
    })
}
