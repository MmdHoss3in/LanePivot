use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Protocol { Tcp, Udp }

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Flow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub protocol: Protocol,
}

pub struct Packet {
    pub flow: Flow,
    pub transport: usize,
    pub end: usize,
}

fn word(bytes: &[u8]) -> u16 { u16::from_be_bytes([bytes[0], bytes[1]]) }

impl Packet {
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        let (src, dst, mut next, mut offset, end) = match bytes.first()? >> 4 {
            4 if bytes.len() >= 20 => {
                let v4 = |start| IpAddr::V4(Ipv4Addr::new(bytes[start], bytes[start + 1], bytes[start + 2], bytes[start + 3]));
                if word(&bytes[6..8]) & 0x3fff != 0 { return None; }
                let offset = usize::from(bytes[0] & 15) * 4;
                if offset < 20 { return None; }
                (v4(12), v4(16), bytes[9], offset, usize::from(word(&bytes[2..4])))
            }
            6 if bytes.len() >= 40 => {
                let v6 = |start| -> Option<IpAddr> {
                    Some(Ipv6Addr::from(<[u8; 16]>::try_from(bytes.get(start..start + 16)?).ok()?).into())
                };
                (v6(8)?, v6(24)?, bytes[6], 40, 40 + usize::from(word(&bytes[4..6])))
            }
            _ => return None,
        };
        if end > bytes.len() { return None; }
        if src.is_ipv6() {
            while matches!(next, 0 | 43 | 60) {
                let header = bytes.get(offset..offset + 2)?;
                next = header[0];
                offset += (usize::from(header[1]) + 1) * 8;
                if offset > end { return None; }
            }
        }
        let protocol = match next { 6 => Protocol::Tcp, 17 => Protocol::Udp, _ => return None };
        let header = bytes.get(offset..end)?;
        let end = match protocol {
            Protocol::Tcp if header.len() >= 20 => end,
            Protocol::Udp if header.len() >= 8 => {
                let length = usize::from(word(&header[4..6]));
                if length < 8 || length > header.len() { return None; }
                offset + length
            }
            _ => return None,
        };
        Some(Self { flow: Flow {
            src: SocketAddr::new(src, word(header)),
            dst: SocketAddr::new(dst, word(&header[2..])),
            protocol,
        }, transport: offset, end })
    }

    pub fn new_tcp(&self, bytes: &[u8]) -> bool {
        bytes[self.transport + 13] & 0x12 == 0x02
    }

    pub fn sequence(&self, bytes: &[u8]) -> u32 {
        u32::from_be_bytes(bytes[self.transport + 4..self.transport + 8].try_into().unwrap())
    }

    pub fn rewrite_tcp(&self, bytes: &mut [u8], src: SocketAddr, dst: SocketAddr) {
        addresses(bytes, src.ip(), dst.ip());
        bytes[self.transport..self.transport + 2].copy_from_slice(&src.port().to_be_bytes());
        bytes[self.transport + 2..self.transport + 4].copy_from_slice(&dst.port().to_be_bytes());
    }
}

fn addresses(bytes: &mut [u8], src: IpAddr, dst: IpAddr) {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            bytes[12..16].copy_from_slice(&src.octets());
            bytes[16..20].copy_from_slice(&dst.octets());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            bytes[8..24].copy_from_slice(&src.octets());
            bytes[24..40].copy_from_slice(&dst.octets());
        }
        _ => unreachable!("a packet's addresses have the same family"),
    }
}

pub fn udp_reply(flow: Flow, payload: &[u8]) -> Option<Vec<u8>> {
    let ipv6 = flow.src.is_ipv6();
    let offset = if ipv6 { 40 } else { 20 };
    let length = u16::try_from(payload.len() + 8).ok()?;
    let total = usize::from(length) + offset;
    let mut bytes = vec![0; total];
    if ipv6 {
        bytes[0] = 0x60;
        bytes[4..6].copy_from_slice(&length.to_be_bytes());
        bytes[6] = 17;
        bytes[7] = 64;
    } else {
        bytes[0] = 0x45;
        bytes[2..4].copy_from_slice(&u16::try_from(total).ok()?.to_be_bytes());
        bytes[8] = 64;
        bytes[9] = 17;
    }
    addresses(&mut bytes, flow.dst.ip(), flow.src.ip());
    bytes[offset..offset + 2].copy_from_slice(&flow.dst.port().to_be_bytes());
    bytes[offset + 2..offset + 4].copy_from_slice(&flow.src.port().to_be_bytes());
    bytes[offset + 4..offset + 6].copy_from_slice(&length.to_be_bytes());
    bytes[offset + 8..].copy_from_slice(payload);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_reply_reverses_the_endpoints_for_both_address_families() {
        for (src, dst) in [
            ("192.0.2.10:60000", "198.51.100.1:50000"),
            ("[2001:db8:1::10]:60000", "[2001:db8:2::1]:50000"),
        ] {
            let flow = Flow { src: src.parse().unwrap(), dst: dst.parse().unwrap(), protocol: Protocol::Udp };
            let reply = udp_reply(flow, b"voice").unwrap();
            let packet = Packet::parse(&reply).unwrap();
            assert_eq!(packet.flow, Flow { src: flow.dst, dst: flow.src, protocol: Protocol::Udp });
            assert_eq!(&reply[packet.transport + 8..packet.end], b"voice");
        }
    }
}
