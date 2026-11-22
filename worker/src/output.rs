use crate::flow::FlowEvent;
use serde::Serialize;
use std::io::{self, Write};

const BATCH_SIZE: usize = 64;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TimedEvent {
    trigger_qpc: i64,
    produced_qpc: i64,
    event: FlowEvent,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiveSummary {
    pub packets_per_second: f64,
    pub bytes_per_second: f64,
    pub bytes: u64,
    pub active_flow_count: usize,
    pub tcp_share: f64,
    pub udp_share: f64,
    pub icmp_share: f64,
    pub driver_drops: Option<u32>,
    pub rejected_packets: usize,
    pub malformed_packets: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplaySummary {
    pub packets: usize,
    pub ip_packets: usize,
    pub cap_rejected_packets: usize,
    pub malformed_packets: u64,
    pub pending_flows: usize,
    pub cpu_seconds: Option<f64>,
    pub peak_working_set_bytes: Option<usize>,
    pub elapsed_seconds: f64,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
enum Message<'a> {
    Ready { version: u32 },
    Events { events: &'a [TimedEvent] },
    Summary { summary: &'a LiveSummary },
    Done { replay: &'a ReplaySummary },
}

pub struct Output<W> {
    stream: W,
    batch: Vec<TimedEvent>,
}

impl<W: Write> Output<W> {
    pub fn new(stream: W) -> Self {
        Self {
            stream,
            batch: Vec::with_capacity(BATCH_SIZE),
        }
    }

    pub fn ready(&mut self) -> io::Result<()> {
        send(&mut self.stream, Message::Ready { version: 1 })
    }

    pub fn event(&mut self, event: FlowEvent, trigger_qpc: i64) -> io::Result<()> {
        let immediate = event.kind == "immediate";
        if immediate {
            self.flush_events()?;
        }
        self.batch.push(TimedEvent {
            trigger_qpc,
            produced_qpc: crate::process::qpc(),
            event,
        });
        if immediate || self.batch.len() >= BATCH_SIZE {
            self.flush_events()?;
        }
        Ok(())
    }

    pub fn flush_events(&mut self) -> io::Result<()> {
        if !self.batch.is_empty() {
            send(
                &mut self.stream,
                Message::Events {
                    events: &self.batch,
                },
            )?;
            self.batch.clear();
        }
        Ok(())
    }

    pub fn summary(&mut self, summary: &LiveSummary) -> io::Result<()> {
        self.flush_events()?;
        send(&mut self.stream, Message::Summary { summary })
    }

    pub fn done(&mut self, replay: &ReplaySummary) -> io::Result<()> {
        self.flush_events()?;
        send(&mut self.stream, Message::Done { replay })
    }
}

fn send(stream: &mut impl Write, message: Message<'_>) -> io::Result<()> {
    serde_json::to_writer(&mut *stream, &message)?;
    stream.write_all(b"\n")?;
    stream.flush()
}
