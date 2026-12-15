//! Read a pcap capture and decode the first few protocol layers.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Order {
    LittleMicro,
    BigMicro,
    LittleNano,
    BigNano,
}

impl Order {
    pub fn is_nano(self) -> bool {
        matches!(self, Order::LittleNano | Order::BigNano)
    }

    fn u16(self, bytes: &[u8], offset: usize) -> Option<u16> {
        let raw = bytes.get(offset..offset + 2)?;
        let pair = [raw[0], raw[1]];
        Some(match self {
            Order::LittleMicro | Order::LittleNano => u16::from_le_bytes(pair),
            Order::BigMicro | Order::BigNano => u16::from_be_bytes(pair),
        })
    }

    fn u32(self, bytes: &[u8], offset: usize) -> Option<u32> {
        let raw = bytes.get(offset..offset + 4)?;
        let quad = [raw[0], raw[1], raw[2], raw[3]];
        Some(match self {
            Order::LittleMicro | Order::LittleNano => u32::from_le_bytes(quad),
            Order::BigMicro | Order::BigNano => u32::from_be_bytes(quad),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub index: usize,
    pub seconds: u32,
    pub fraction: u32,
    pub captured_len: u32,
    pub original_len: u32,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub order: Order,
    pub version: (u16, u16),
    pub snaplen: u32,
    pub linktype: u32,
    pub packets: Vec<Packet>,
}

pub fn parse(bytes: &[u8]) -> Result<Capture, String> {
    let magic = bytes
        .get(0..4)
        .ok_or("file is shorter than a pcap header")?;
    let order = match magic {
        [0xd4, 0xc3, 0xb2, 0xa1] => Order::LittleMicro,
        [0xa1, 0xb2, 0xc3, 0xd4] => Order::BigMicro,
        [0x4d, 0x3c, 0xb2, 0xa1] => Order::LittleNano,
        [0xa1, 0xb2, 0x3c, 0x4d] => Order::BigNano,
        [0x0a, 0x0d, 0x0d, 0x0a] => {
            return Err("this is pcapng, not pcap; export it as pcap first".to_string())
        }
        _ => return Err("no pcap magic number".to_string()),
    };

    let version = (
        order.u16(bytes, 4).ok_or("truncated global header")?,
        order.u16(bytes, 6).ok_or("truncated global header")?,
    );
    let snaplen = order.u32(bytes, 16).ok_or("truncated global header")?;
    let linktype = order.u32(bytes, 20).ok_or("truncated global header")?;

    let mut packets = Vec::new();
    let mut cursor = 24usize;

    while cursor + 16 <= bytes.len() {
        let seconds = order.u32(bytes, cursor).ok_or("truncated packet header")?;
        let fraction = order
            .u32(bytes, cursor + 4)
            .ok_or("truncated packet header")?;
        let captured_len = order
            .u32(bytes, cursor + 8)
            .ok_or("truncated packet header")?;
        let original_len = order
            .u32(bytes, cursor + 12)
            .ok_or("truncated packet header")?;
        let start = cursor + 16;
        let end = start + captured_len as usize;

        // A capture cut mid-packet is common; keep what is there and stop.
        let data = bytes
            .get(start..end)
            .unwrap_or(&bytes[start.min(bytes.len())..])
            .to_vec();
        packets.push(Packet {
            index: packets.len(),
            seconds,
            fraction,
            captured_len,
            original_len,
            data,
        });

        if end > bytes.len() {
            break;
        }
        cursor = end;
    }

    Ok(Capture {
        order,
        version,
        snaplen,
        linktype,
        packets,
    })
}

/// The decoded view of one packet, as far as we can follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    pub protocol: &'static str,
    pub source: String,
    pub destination: String,
    pub source_port: Option<u16>,
    pub destination_port: Option<u16>,
    pub detail: String,
}

pub fn decode(linktype: u32, data: &[u8]) -> Option<Flow> {
    match linktype {
        1 => ethernet(data),
        101 | 12 | 14 => ipv4(data), // raw IP link types
        _ => None,
    }
}

pub fn linktype_name(linktype: u32) -> &'static str {
    match linktype {
        0 => "BSD loopback",
        1 => "Ethernet",
        101 => "raw IP",
        105 => "IEEE 802.11",
        113 => "Linux cooked (SLL)",
        276 => "Linux cooked v2",
        _ => "other",
    }
}

fn ethernet(data: &[u8]) -> Option<Flow> {
    let mut offset = 14;
    let mut ethertype = be16(data, 12)?;

    // 802.1Q VLAN tags can stack; each one adds four bytes.
    while ethertype == 0x8100 {
        ethertype = be16(data, offset + 2)?;
        offset += 4;
    }

    match ethertype {
        0x0800 => ipv4(&data[offset..]),
        0x86dd => ipv6(&data[offset..]),
        0x0806 => arp(&data[offset..]),
        other => Some(Flow {
            protocol: "Ethernet",
            source: format_mac(data.get(6..12)?),
            destination: format_mac(data.get(0..6)?),
            source_port: None,
            destination_port: None,
            detail: format!("ethertype 0x{other:04x}"),
        }),
    }
}

fn ipv4(data: &[u8]) -> Option<Flow> {
    let header_len = ((data.first()? & 0x0f) as usize) * 4;
    let protocol = *data.get(9)?;
    let source = ipv4_address(data.get(12..16)?);
    let destination = ipv4_address(data.get(16..20)?);
    let payload = data.get(header_len..).unwrap_or(&[]);

    let mut flow = match protocol {
        6 => tcp(payload, source, destination)?,
        17 => udp(payload, source, destination)?,
        1 => icmp(payload, source, destination)?,
        other => Flow {
            protocol: "IPv4",
            source,
            destination,
            source_port: None,
            destination_port: None,
            detail: format!("ip protocol {other}"),
        },
    };
    if flow.detail.is_empty() {
        flow.detail = format!("ttl {}", *data.get(8)?);
    }
    Some(flow)
}

fn ipv6(data: &[u8]) -> Option<Flow> {
    let next_header = *data.get(6)?;
    let source = format_ipv6(data.get(8..24)?);
    let destination = format_ipv6(data.get(24..40)?);
    let payload = data.get(40..).unwrap_or(&[]);

    match next_header {
        6 => tcp(payload, source, destination),
        17 => udp(payload, source, destination),
        58 => icmp(payload, source, destination),
        other => Some(Flow {
            protocol: "IPv6",
            source,
            destination,
            source_port: None,
            destination_port: None,
            detail: format!("next header {other}"),
        }),
    }
}

fn tcp(data: &[u8], source: String, destination: String) -> Option<Flow> {
    let source_port = be16(data, 0)?;
    let destination_port = be16(data, 2)?;
    let sequence = be32(data, 4)?;
    let data_offset = ((*data.get(12)? >> 4) as usize) * 4;
    let flags = *data.get(13)?;
    let payload_len = data.len().saturating_sub(data_offset);

    Some(Flow {
        protocol: "TCP",
        source,
        destination,
        source_port: Some(source_port),
        destination_port: Some(destination_port),
        detail: format!(
            "flags [{}] seq {sequence} len {payload_len}",
            tcp_flags(flags)
        ),
    })
}

fn udp(data: &[u8], source: String, destination: String) -> Option<Flow> {
    let source_port = be16(data, 0)?;
    let destination_port = be16(data, 2)?;
    let length = be16(data, 4)?;
    Some(Flow {
        protocol: "UDP",
        source,
        destination,
        source_port: Some(source_port),
        destination_port: Some(destination_port),
        detail: format!("len {length}"),
    })
}

fn icmp(data: &[u8], source: String, destination: String) -> Option<Flow> {
    let kind = *data.first()?;
    let name = match kind {
        0 => "echo reply",
        3 => "destination unreachable",
        8 => "echo request",
        11 => "time exceeded",
        _ => "other",
    };
    Some(Flow {
        protocol: "ICMP",
        source,
        destination,
        source_port: None,
        destination_port: None,
        detail: format!("type {kind} ({name})"),
    })
}

fn arp(data: &[u8]) -> Option<Flow> {
    let opcode = be16(data, 6)?;
    let sender = ipv4_address(data.get(14..18)?);
    let target = ipv4_address(data.get(24..28)?);
    let action = match opcode {
        1 => "request",
        2 => "reply",
        _ => "other",
    };
    Some(Flow {
        protocol: "ARP",
        source: sender,
        destination: target,
        source_port: None,
        destination_port: None,
        detail: format!("opcode {opcode} ({action})"),
    })
}

pub fn tcp_flags(flags: u8) -> String {
    const NAMES: [(u8, char); 8] = [
        (0x01, 'F'),
        (0x02, 'S'),
        (0x04, 'R'),
        (0x08, 'P'),
        (0x10, 'A'),
        (0x20, 'U'),
        (0x40, 'E'),
        (0x80, 'C'),
    ];
    let text: String = NAMES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, letter)| *letter)
        .collect();
    if text.is_empty() {
        "-".to_string()
    } else {
        text
    }
}

pub fn format_mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn ipv4_address(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| byte.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// RFC 5952 style: lowercase hex, the longest run of zero groups collapsed to `::`.
pub fn format_ipv6(bytes: &[u8]) -> String {
    if bytes.len() < 16 {
        return String::from("<short>");
    }
    let groups: Vec<u16> = (0..8)
        .map(|index| u16::from_be_bytes([bytes[index * 2], bytes[index * 2 + 1]]))
        .collect();

    let (mut best_start, mut best_len) = (0usize, 0usize);
    let mut index = 0;
    while index < 8 {
        if groups[index] == 0 {
            let start = index;
            while index < 8 && groups[index] == 0 {
                index += 1;
            }
            if index - start > best_len {
                best_start = start;
                best_len = index - start;
            }
        } else {
            index += 1;
        }
    }

    if best_len < 2 {
        return groups
            .iter()
            .map(|group| format!("{group:x}"))
            .collect::<Vec<_>>()
            .join(":");
    }

    let head: Vec<String> = groups[..best_start]
        .iter()
        .map(|g| format!("{g:x}"))
        .collect();
    let tail: Vec<String> = groups[best_start + best_len..]
        .iter()
        .map(|g| format!("{g:x}"))
        .collect();
    format!("{}::{}", head.join(":"), tail.join(":"))
}

fn be16(bytes: &[u8], offset: usize) -> Option<u16> {
    let raw = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([raw[0], raw[1]]))
}

fn be32(bytes: &[u8], offset: usize) -> Option<u32> {
    let raw = bytes.get(offset..offset + 4)?;
    Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ethernet + IPv4 + TCP SYN, the shape of every handshake you will ever read.
    fn tcp_syn_frame() -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 20 + 20];
        frame[0..6].copy_from_slice(&[0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        frame[6..12].copy_from_slice(&[0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb]);
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        // IPv4
        frame[14] = 0x45;
        frame[23] = 6; // TCP
        frame[22] = 64; // TTL
        frame[26..30].copy_from_slice(&[10, 0, 0, 1]);
        frame[30..34].copy_from_slice(&[10, 0, 0, 2]);
        // TCP
        frame[34..36].copy_from_slice(&51000u16.to_be_bytes());
        frame[36..38].copy_from_slice(&443u16.to_be_bytes());
        frame[38..42].copy_from_slice(&7u32.to_be_bytes());
        frame[46] = 0x50; // data offset 5 words
        frame[47] = 0x02; // SYN
        frame
    }

    fn capture_bytes(order: Order, packets: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        let magic = match order {
            Order::LittleMicro => [0xd4, 0xc3, 0xb2, 0xa1],
            Order::BigMicro => [0xa1, 0xb2, 0xc3, 0xd4],
            Order::LittleNano => [0x4d, 0x3c, 0xb2, 0xa1],
            Order::BigNano => [0xa1, 0xb2, 0x3c, 0x4d],
        };
        out.extend_from_slice(&magic);
        let push16 = |out: &mut Vec<u8>, value: u16| match order {
            Order::LittleMicro | Order::LittleNano => out.extend_from_slice(&value.to_le_bytes()),
            _ => out.extend_from_slice(&value.to_be_bytes()),
        };
        let push32 = |out: &mut Vec<u8>, value: u32| match order {
            Order::LittleMicro | Order::LittleNano => out.extend_from_slice(&value.to_le_bytes()),
            _ => out.extend_from_slice(&value.to_be_bytes()),
        };
        push16(&mut out, 2);
        push16(&mut out, 4);
        push32(&mut out, 0);
        push32(&mut out, 0);
        push32(&mut out, 65535);
        push32(&mut out, 1);
        for (index, packet) in packets.iter().enumerate() {
            push32(&mut out, 1_700_000_000 + index as u32);
            push32(&mut out, 123_456);
            push32(&mut out, packet.len() as u32);
            push32(&mut out, packet.len() as u32);
            out.extend_from_slice(packet);
        }
        out
    }

    #[test]
    fn reads_a_little_endian_capture() {
        let frame = tcp_syn_frame();
        let bytes = capture_bytes(Order::LittleMicro, &[&frame, &frame]);
        let capture = parse(&bytes).expect("valid capture");
        assert_eq!(capture.version, (2, 4));
        assert_eq!(capture.linktype, 1);
        assert_eq!(capture.snaplen, 65535);
        assert_eq!(capture.packets.len(), 2);
        assert_eq!(capture.packets[1].seconds, 1_700_000_001);
        assert_eq!(capture.packets[0].original_len as usize, frame.len());
    }

    #[test]
    fn reads_a_big_endian_capture() {
        let frame = tcp_syn_frame();
        let bytes = capture_bytes(Order::BigMicro, &[&frame]);
        let capture = parse(&bytes).expect("valid capture");
        assert_eq!(capture.order, Order::BigMicro);
        assert_eq!(capture.packets.len(), 1);
        assert_eq!(capture.packets[0].data, frame);
    }

    #[test]
    fn recognises_nanosecond_captures() {
        let frame = tcp_syn_frame();
        let bytes = capture_bytes(Order::LittleNano, &[&frame]);
        let capture = parse(&bytes).expect("valid capture");
        assert!(capture.order.is_nano());
    }

    #[test]
    fn rejects_pcapng_with_a_useful_message() {
        let error = parse(b"\x0a\x0d\x0d\x0a\x00\x00\x00\x00").unwrap_err();
        assert!(error.contains("pcapng"), "got: {error}");
    }

    #[test]
    fn rejects_short_input() {
        assert!(parse(b"\xd4\xc3").is_err());
        assert!(parse(b"\x00\x01\x02\x03\x04").is_err());
    }

    #[test]
    fn keeps_a_capture_cut_mid_packet() {
        let frame = tcp_syn_frame();
        let mut bytes = capture_bytes(Order::LittleMicro, &[&frame]);
        bytes.truncate(bytes.len() - 10);
        let capture = parse(&bytes).expect("partial capture still parses");
        assert_eq!(capture.packets.len(), 1);
        assert!(capture.packets[0].data.len() < frame.len());
    }

    #[test]
    fn decodes_ethernet_ipv4_tcp() {
        let flow = decode(1, &tcp_syn_frame()).expect("decodes");
        assert_eq!(flow.protocol, "TCP");
        assert_eq!(flow.source, "10.0.0.1");
        assert_eq!(flow.destination, "10.0.0.2");
        assert_eq!(flow.source_port, Some(51000));
        assert_eq!(flow.destination_port, Some(443));
        assert!(flow.detail.contains("flags [S]"), "got: {}", flow.detail);
        assert!(flow.detail.contains("seq 7"));
    }

    #[test]
    fn decodes_udp() {
        let mut frame = vec![0u8; 14 + 20 + 8];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[23] = 17;
        frame[26..30].copy_from_slice(&[192, 168, 1, 1]);
        frame[30..34].copy_from_slice(&[192, 168, 1, 2]);
        frame[34..36].copy_from_slice(&53u16.to_be_bytes());
        frame[36..38].copy_from_slice(&5353u16.to_be_bytes());
        frame[38..40].copy_from_slice(&8u16.to_be_bytes());

        let flow = decode(1, &frame).expect("decodes");
        assert_eq!(flow.protocol, "UDP");
        assert_eq!(flow.destination_port, Some(5353));
        assert_eq!(flow.detail, "len 8");
    }

    #[test]
    fn decodes_arp() {
        let mut frame = vec![0u8; 42];
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        frame[20..22].copy_from_slice(&1u16.to_be_bytes()); // request
        frame[28..32].copy_from_slice(&[10, 0, 0, 5]);
        frame[38..42].copy_from_slice(&[10, 0, 0, 1]);

        let flow = decode(1, &frame).expect("decodes");
        assert_eq!(flow.protocol, "ARP");
        assert_eq!(flow.source, "10.0.0.5");
        assert_eq!(flow.destination, "10.0.0.1");
        assert!(flow.detail.contains("request"));
    }

    #[test]
    fn decodes_ipv6_tcp() {
        let mut frame = vec![0u8; 14 + 40 + 20];
        frame[12..14].copy_from_slice(&0x86ddu16.to_be_bytes());
        frame[14] = 0x60;
        frame[20] = 6; // next header TCP
        frame[22..38]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        frame[38..54]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        frame[54..56].copy_from_slice(&1234u16.to_be_bytes());
        frame[56..58].copy_from_slice(&80u16.to_be_bytes());
        frame[66] = 0x50;

        let flow = decode(1, &frame).expect("decodes");
        assert_eq!(flow.protocol, "TCP");
        assert_eq!(flow.source, "2001:db8::1");
        assert_eq!(flow.destination, "2001:db8::2");
        assert_eq!(flow.destination_port, Some(80));
    }

    #[test]
    fn skips_vlan_tags() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0u8; 12]);
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&[0x00, 0x64]); // VLAN 100
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&tcp_syn_frame()[14..]);

        let flow = decode(1, &frame).expect("decodes");
        assert_eq!(flow.protocol, "TCP");
    }

    #[test]
    fn flags_are_read_in_order() {
        assert_eq!(tcp_flags(0x02), "S");
        assert_eq!(tcp_flags(0x12), "SA");
        assert_eq!(tcp_flags(0x18), "PA");
        assert_eq!(tcp_flags(0x04), "R");
        assert_eq!(tcp_flags(0x00), "-");
    }

    #[test]
    fn ipv6_compression_rules() {
        let mut bytes = [0u8; 16];
        bytes[0] = 0x20;
        bytes[1] = 0x01;
        assert_eq!(format_ipv6(&bytes), "2001::");
        assert_eq!(format_ipv6(&[0u8; 16]), "::");
        // A single zero group is written out, not compressed.
        let mut one = [0u8; 16];
        one[15] = 1;
        assert_eq!(format_ipv6(&one), "::1");
    }

    #[test]
    fn mac_and_address_formatting() {
        assert_eq!(
            format_mac(&[0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e]),
            "00:1a:2b:3c:4d:5e"
        );
        assert_eq!(ipv4_address(&[192, 168, 0, 1]), "192.168.0.1");
    }

    #[test]
    fn unknown_linktype_decodes_to_nothing() {
        assert!(decode(999, &tcp_syn_frame()).is_none());
    }

    #[test]
    fn short_frames_do_not_panic() {
        assert!(decode(1, b"\x00\x01").is_none());
        assert!(decode(101, b"\x45").is_none());
    }
}
