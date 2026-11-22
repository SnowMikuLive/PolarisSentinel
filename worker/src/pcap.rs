use std::io::{self, BufRead};

const MAX_FRAME_BYTES: usize = 262_144;

#[derive(Clone, Copy)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, bytes: [u8; 2]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        }
    }

    fn u32(self, bytes: [u8; 4]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Link {
    Ethernet,
    Null,
    Raw,
    Ipv4,
    Ipv6,
}

pub struct Capture<R> {
    reader: R,
    order: ByteOrder,
    fractions_per_second: u32,
    snap_len: usize,
    pub link: Link,
    frame: Vec<u8>,
}

pub struct Frame<'a> {
    pub ticks: i64,
    pub bytes: &'a [u8],
}

impl<R: BufRead> Capture<R> {
    pub fn new(mut reader: R) -> io::Result<Self> {
        let mut header = [0; 24];
        reader.read_exact(&mut header)?;
        let (order, fractions_per_second) = match header[..4] {
            [0xd4, 0xc3, 0xb2, 0xa1] => (ByteOrder::Little, 1_000_000),
            [0xa1, 0xb2, 0xc3, 0xd4] => (ByteOrder::Big, 1_000_000),
            [0x4d, 0x3c, 0xb2, 0xa1] => (ByteOrder::Little, 1_000_000_000),
            [0xa1, 0xb2, 0x3c, 0x4d] => (ByteOrder::Big, 1_000_000_000),
            _ => return Err(invalid("Expected a classic PCAP file")),
        };
        if order.u16(header[4..6].try_into().unwrap()) != 2
            || order.u16(header[6..8].try_into().unwrap()) != 4
        {
            return Err(invalid("Unsupported PCAP version"));
        }
        let link = match (order.u32(header[20..24].try_into().unwrap()) & 0xffff) as u16 {
            0 => Link::Null,
            1 => Link::Ethernet,
            101 => Link::Raw,
            228 => Link::Ipv4,
            229 => Link::Ipv6,
            _ => return Err(invalid("Unsupported PCAP link type")),
        };
        let snap_len = order.u32(header[16..20].try_into().unwrap()) as usize;
        if snap_len == 0 {
            return Err(invalid("Invalid zero-length PCAP snapshot limit"));
        }
        Ok(Self {
            reader,
            order,
            fractions_per_second,
            snap_len,
            link,
            frame: Vec::new(),
        })
    }

    pub fn read_frame(&mut self) -> io::Result<Option<Frame<'_>>> {
        if self.reader.fill_buf()?.is_empty() {
            return Ok(None);
        }
        let mut header = [0; 16];
        self.reader.read_exact(&mut header)?;
        let word = |start| self.order.u32(header[start..start + 4].try_into().unwrap());
        let (seconds, fraction, length, wire_length) =
            (word(0), word(4), word(8) as usize, word(12));
        if fraction >= self.fractions_per_second {
            return Err(invalid("Timestamp fraction exceeds one second"));
        }
        if length > MAX_FRAME_BYTES || length > self.snap_len || length > wire_length as usize {
            return Err(invalid("Invalid captured PCAP frame length"));
        }
        self.frame.resize(length, 0);
        self.reader.read_exact(&mut self.frame)?;
        let ticks = i64::from(seconds) * 10_000_000
            + i64::from(fraction) * 10_000_000 / i64::from(self.fractions_per_second);
        Ok(Some(Frame {
            ticks,
            bytes: &self.frame,
        }))
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn capture_data(frame: &[u8]) -> Vec<u8> {
        let mut data = vec![0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4];
        for value in [0u32, 0, 65535, 101, 12, 250_025_000, 3, 3] {
            data.extend(value.to_be_bytes());
        }
        data.extend(frame);
        data
    }

    #[test]
    fn big_endian_ticks_and_clean_eof() {
        let mut reader = Capture::new(Cursor::new(capture_data(&[1, 2, 3]))).unwrap();
        let frame = reader.read_frame().unwrap().unwrap();
        assert_eq!(frame.ticks, 122_500_250);
        assert_eq!(frame.bytes, &[1, 2, 3]);
        assert!(reader.read_frame().unwrap().is_none());
    }

    #[test]
    fn premature_eof_is_an_error() {
        let mut reader = Capture::new(Cursor::new(capture_data(&[0]))).unwrap();
        assert!(
            matches!(reader.read_frame(), Err(err) if err.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
}
