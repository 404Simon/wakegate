use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mac([u8; 6]);

impl FromStr for Mac {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let separator = if value.contains(':') { ':' } else { '-' };
        let parts: Vec<&str> = value.split(separator).collect();
        if parts.len() != 6 {
            return Err(format!("invalid MAC address `{value}`"));
        }
        let mut bytes = [0u8; 6];
        for (byte, part) in bytes.iter_mut().zip(parts) {
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("invalid MAC address `{value}`"));
            }
            *byte = u8::from_str_radix(part, 16)
                .map_err(|error| format!("invalid MAC address `{value}`: {error}"))?;
        }
        Ok(Self(bytes))
    }
}

impl<'de> serde::Deserialize<'de> for Mac {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = <String as serde::Deserialize>::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

#[must_use]
pub fn magic_packet(mac: Mac) -> [u8; 102] {
    let mut packet = [0xff; 102];
    for chunk in packet[6..].chunks_exact_mut(6) {
        chunk.copy_from_slice(&mac.0);
    }
    packet
}

pub async fn send_magic_packet(mac: Mac, broadcast: SocketAddr) -> io::Result<()> {
    let socket =
        tokio::net::UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await?;
    socket.set_broadcast(true)?;
    socket.send_to(&magic_packet(mac), broadcast).await?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_mac_with_colons_and_dashes() {
        let expected = Mac([0xf0, 0x2f, 0x74, 0x30, 0x18, 0x6d]);
        assert_eq!("f0:2f:74:30:18:6d".parse::<Mac>().unwrap(), expected);
        assert_eq!("F0-2F-74-30-18-6D".parse::<Mac>().unwrap(), expected);
    }

    #[test]
    fn rejects_invalid_mac() {
        for value in [
            "",
            "f0:2f:74:30:18",
            "f0:2f:74:30:18:6d:aa",
            "f0:2f:74:30:18:zz",
            "f0:2f-74:30:18:6d",
            "f0:2f:74:30:18:6",
        ] {
            assert!(value.parse::<Mac>().is_err(), "{value}");
        }
    }

    #[test]
    fn builds_magic_packet() {
        let mac = "f0:2f:74:30:18:6d".parse::<Mac>().unwrap();
        let packet = magic_packet(mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(packet[..6], [0xff; 6]);
        let repeats: Vec<&[u8]> = packet[6..].chunks_exact(6).collect();
        assert_eq!(repeats.len(), 16);
        for chunk in repeats {
            assert_eq!(chunk, &mac.0);
        }
    }
}
