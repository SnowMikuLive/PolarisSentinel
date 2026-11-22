use crate::pcap::Link;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMP: u8 = 1;
pub const SYN: usize = 0;
pub const ACK: usize = 1;
pub const FIN: usize = 2;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Endpoint {
    pub address: IpAddr,
    pub port: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct Packet {
    pub src: Endpoint,
    pub dst: Endpoint,
    pub protocol: u8,
    pub ip_len: usize,
    pub flow_bytes: usize,
    pub flags: [bool; 5],
    pub ticks: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Malformed,
    Ignored,
    Unsupported,
}

impl Packet {
    pub fn decode(frame: &[u8], link: Link, ticks: i64) -> Result<Self, DecodeError> {
        let (kind, ip) = match link {
            Link::Ethernet => ethernet(frame)?,
            Link::Null => {
                let header = frame.get(..4).ok_or(DecodeError::Malformed)?;
                let family = u32::from_le_bytes(header.try_into().unwrap());
                match family {
                    2 => (4, &frame[4..]),
                    24 | 28 | 30 => (6, &frame[4..]),
                    _ => return Err(DecodeError::Ignored),
                }
            }
            Link::Raw => (frame.first().ok_or(DecodeError::Malformed)? >> 4, frame),
            Link::Ipv4 => (4, frame),
            Link::Ipv6 => (6, frame),
        };
        let (src, dst, protocol, payload, ip_len) = match kind {
            4 => ipv4(ip)?,
            6 => ipv6(ip)?,
            _ => return Err(DecodeError::Unsupported),
        };

        let mut flags = [false; 5];
        let (src_port, dst_port, flow_bytes) = match protocol {
            TCP => {
                let header = payload.get(..20).ok_or(DecodeError::Malformed)?;
                let header_len = usize::from(header[12] >> 4) * 4;
                if !(20..=payload.len()).contains(&header_len) {
                    return Err(DecodeError::Malformed);
                }
                flags = [2, 16, 1, 4, 8].map(|mask| header[13] & mask != 0);
                (be16(header), be16(&header[2..]), payload.len() - header_len)
            }
            UDP => {
                let header = payload.get(..8).ok_or(DecodeError::Malformed)?;
                let udp_len = usize::from(be16(&header[4..]));
                if !(8..=payload.len()).contains(&udp_len) {
                    return Err(DecodeError::Malformed);
                }
                (be16(header), be16(&header[2..]), udp_len - 8)
            }
            _ => (0, 0, ip_len),
        };
        Ok(Self {
            src: Endpoint {
                address: src,
                port: src_port,
            },
            dst: Endpoint {
                address: dst,
                port: dst_port,
            },
            protocol,
            ip_len,
            flow_bytes,
            flags,
            ticks,
        })
    }
}

fn ethernet(frame: &[u8]) -> Result<(u8, &[u8]), DecodeError> {
    let header = frame.get(..14).ok_or(DecodeError::Malformed)?;
    let mut eth_type = be16(&header[12..]);
    let mut payload = &frame[14..];
    while matches!(eth_type, 0x8100 | 0x88a8) {
        let vlan = payload.get(..4).ok_or(DecodeError::Malformed)?;
        eth_type = be16(&vlan[2..]);
        payload = &payload[4..];
    }
    match eth_type {
        0x0800 => Ok((4, payload)),
        0x86dd => Ok((6, payload)),
        _ => Err(DecodeError::Ignored),
    }
}

type IpFields<'a> = (IpAddr, IpAddr, u8, &'a [u8], usize);

fn ipv4(ip: &[u8]) -> Result<IpFields<'_>, DecodeError> {
    let header = ip.get(..20).ok_or(DecodeError::Malformed)?;
    let header_len = usize::from(header[0] & 0x0f) * 4;
    let length = usize::from(be16(&header[2..]));
    if header[0] >> 4 != 4 || header_len < 20 || header_len > length || length > ip.len() {
        return Err(DecodeError::Malformed);
    }
    if be16(&header[6..]) & 0x3fff != 0 {
        return Err(DecodeError::Unsupported);
    }
    let address = |start| {
        IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(&header[start..start + 4]).unwrap(),
        ))
    };
    Ok((
        address(12),
        address(16),
        header[9],
        &ip[header_len..length],
        length,
    ))
}

fn ipv6(ip: &[u8]) -> Result<IpFields<'_>, DecodeError> {
    let header = ip.get(..40).ok_or(DecodeError::Malformed)?;
    let length = 40 + usize::from(be16(&header[4..]));
    if header[0] >> 4 != 6 || length > ip.len() {
        return Err(DecodeError::Malformed);
    }
    if matches!(header[6], 0 | 43 | 44 | 50 | 51 | 60 | 135 | 139 | 140) {
        return Err(DecodeError::Unsupported);
    }
    let address = |start| {
        IpAddr::V6(Ipv6Addr::from(
            <[u8; 16]>::try_from(&header[start..start + 16]).unwrap(),
        ))
    };
    Ok((address(8), address(24), header[6], &ip[40..length], length))
}

fn be16(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_tcp_header_length_is_rejected() {
        let mut frame = [0; 40];
        frame[0] = 0x45;
        frame[3] = 40;
        frame[9] = TCP;
        frame[32] = 0xf0;
        assert!(matches!(
            Packet::decode(&frame, Link::Raw, 0),
            Err(DecodeError::Malformed)
        ));
    }

    #[test]
    fn truncated_vlan_header_is_rejected() {
        let mut frame = [0; 17];
        frame[12..14].copy_from_slice(&[0x81, 0x00]);
        assert!(matches!(
            Packet::decode(&frame, Link::Ethernet, 0),
            Err(DecodeError::Malformed)
        ));
    }
}
