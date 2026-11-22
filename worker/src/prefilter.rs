use crate::flow::{FlowStats, Verdict};
use crate::packet::{ACK, ICMP, SYN, UDP};

pub fn classify(flow: FlowStats) -> Option<Verdict> {
    scan(flow).or_else(|| {
        if flow.forward + flow.backward < 2 {
            return None;
        }
        flood(flow).or_else(|| auth(flow)).or_else(|| {
            let fwd = flow.forward as f64;
            let bwd = flow.backward as f64;
            let relevant_data = flow.forward >= 4 && flow.mean < 200.0;
            let mostly_one_way = bwd <= fwd * 0.3;
            let relevant = matches!(flow.port, 21 | 22)
                || flow.protocol == ICMP
                || (bwd <= fwd * 0.1 && relevant_data)
                || (mostly_one_way && (flow.flags[SYN] >= 2 || flow.flags[ACK] >= 2))
                || (flow.duration < 2.0 && mostly_one_way && relevant_data);
            relevant.then(|| {
                Verdict::suspicious(
                    "Flow relevant to a tracked attack; forwarded to the AI engine.",
                )
            })
        })
    })
}

fn scan(flow: FlowStats) -> Option<Verdict> {
    if flow.duration >= 2.0 || flow.backward as f64 > flow.forward as f64 * 0.3 {
        return None;
    }
    let [syn, ack, fin, rst, _] = flow.flags;
    let reason = if syn > 3 && rst as f64 > syn as f64 * 0.5 {
        "TCP SYN port scan"
    } else if syn > 3 && flow.backward == 0 {
        "TCP SYN scan (filtered)"
    } else if syn > 3 && ack > syn && rst > 0 {
        "TCP connect port scan"
    } else if syn == 0 && ack == 0 && (fin > 3 || rst > 3) {
        "FIN/NULL/Xmas port scan"
    } else if flow.protocol == UDP
        && (6..=50).contains(&flow.forward)
        && flow.backward == 0
        && flow.mean < 200.0
    {
        "UDP port scan"
    } else if flow.protocol == ICMP && (9..=50).contains(&flow.forward) && flow.backward <= 1 {
        "ICMP sweep"
    } else if flow.backward == 0 && flow.forward >= 4 && flow.mean < 200.0 {
        "Port probe burst (no replies)"
    } else {
        return None;
    };
    Some(suspect("PortScan", reason))
}

fn flood(flow: FlowStats) -> Option<Verdict> {
    let [syn, ack, _, rst, _] = flow.flags;
    let rate = if flow.duration > 0.0 {
        flow.forward as f64 / flow.duration
    } else {
        flow.forward as f64
    };
    let reason = if syn > 2 && ack == 0 && rst == 0 && flow.forward > flow.backward * 2 {
        "TCP SYN flood"
    } else if flow.protocol == UDP
        && flow.backward as f64 <= flow.forward as f64 * 0.1
        && flow.forward > 10
        && rate > 20.0
        && flow.mean < 200.0
    {
        "UDP flood"
    } else if ack > 3 && syn == 0 && flow.forward > flow.backward * 2 {
        "TCP ACK flood"
    } else if flow.protocol == ICMP && flow.forward > 3 && rate > 3.0 {
        "ICMP flood"
    } else {
        return None;
    };
    Some(suspect("DoS", reason))
}

fn auth(flow: FlowStats) -> Option<Verdict> {
    if !matches!(flow.port, 21 | 22)
        || flow.stddev >= 10.0
        || flow.mean <= 0.0
        || flow.flags[SYN] <= 1
        || flow.forward <= 5
        || flow.mean >= 200.0
    {
        return None;
    }
    Some(suspect(
        "BruteForce",
        if flow.port == 22 {
            "SSH brute force"
        } else {
            "FTP brute force"
        },
    ))
}

fn suspect(attack: &str, detail: &str) -> Verdict {
    Verdict::suspicious(format!("{attack}: {detail}"))
}
