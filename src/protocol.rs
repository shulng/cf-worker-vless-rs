//! VLESS request header parsing and early-data decoding.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use base64::{
    DecodeError, Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};

/// Destination requested by a VLESS request header.
pub(crate) enum Destination {
    /// TCP connection to the given host and port.
    Tcp { host: String, port: u16 },
    /// UDP port 53 DNS query forwarded as `DoH`.
    Dns,
}

/// Parsed VLESS request header with a borrowed payload slice.
pub(crate) struct Header<'src> {
    pub version: u8,
    pub destination: Destination,
    pub payload: &'src [u8],
}

/// Parsed address that is formatted into a host string only for TCP targets.
enum Host<'src> {
    Ip(IpAddr),
    Domain(&'src str),
}

impl Host<'_> {
    fn into_string(self) -> String {
        match self {
            Self::Ip(address) => address.to_string(),
            Self::Domain(domain) => domain.to_owned(),
        }
    }
}

/// Errors caused by a request or its early-data encoding.
#[derive(Debug)]
pub(crate) enum ProtocolError {
    /// Command byte is neither TCP (1) nor UDP (2).
    UnsupportedCommand,
    /// UDP is only accepted for DNS on port 53.
    UnsupportedUdpPort,
    /// Address type is not IPv4 (1), domain (2) or IPv6 (3).
    InvalidAddressType,
    /// Domain name decoded to an empty string.
    EmptyHostname,
    /// Domain name is not valid UTF-8.
    InvalidHostname,
    /// Base64 early data is malformed.
    InvalidEarlyData(DecodeError),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedCommand => formatter.write_str("unsupported command"),
            Self::UnsupportedUdpPort => {
                formatter.write_str("UDP proxy only supports DNS on port 53")
            }
            Self::InvalidAddressType => formatter.write_str("invalid address type"),
            Self::EmptyHostname => formatter.write_str("empty hostname"),
            Self::InvalidHostname => formatter.write_str("invalid hostname"),
            Self::InvalidEarlyData(error) => {
                write!(formatter, "invalid early data: {error}")
            }
        }
    }
}

impl std::error::Error for ProtocolError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidEarlyData(error) => Some(error),
            _ => None,
        }
    }
}

pub(crate) fn parse_header(bytes: &[u8]) -> Result<Option<Header<'_>>, ProtocolError> {
    // Version, 16-byte UUID and option length precede the command.
    let Some(&option_len) = bytes.get(17) else {
        return Ok(None);
    };
    let command_index = 18 + usize::from(option_len);
    let Some(([command, port_high, port_low, address_type], address)) = bytes
        .get(command_index..)
        .and_then(|tail| tail.split_first_chunk::<4>())
    else {
        return Ok(None);
    };
    let port = u16::from_be_bytes([*port_high, *port_low]);
    let is_dns = match (*command, port) {
        (1, _) => false,
        (2, 53) => true,
        (2, _) => return Err(ProtocolError::UnsupportedUdpPort),
        _ => return Err(ProtocolError::UnsupportedCommand),
    };

    let Some((host, payload)) = parse_address(address, *address_type)? else {
        return Ok(None);
    };

    let destination = if is_dns {
        Destination::Dns
    } else {
        Destination::Tcp {
            host: host.into_string(),
            port,
        }
    };
    Ok(Some(Header {
        version: bytes[0],
        destination,
        payload,
    }))
}

fn parse_address(
    address: &[u8],
    address_type: u8,
) -> Result<Option<(Host<'_>, &[u8])>, ProtocolError> {
    let parsed = match address_type {
        1 => {
            let Some((octets, payload)) = address.split_first_chunk::<4>() else {
                return Ok(None);
            };
            (Host::Ip(IpAddr::V4(Ipv4Addr::from(*octets))), payload)
        }
        2 => {
            let Some((&length, address)) = address.split_first() else {
                return Ok(None);
            };
            let Some((host, payload)) = address.split_at_checked(usize::from(length)) else {
                return Ok(None);
            };
            // TextDecoder (used by the original worker) removes one leading
            // UTF-8 BOM when decoding the domain name.
            let host = host.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(host);
            if host.is_empty() {
                return Err(ProtocolError::EmptyHostname);
            }
            let host = std::str::from_utf8(host).map_err(|_| ProtocolError::InvalidHostname)?;
            (Host::Domain(host), payload)
        }
        3 => {
            let Some((octets, payload)) = address.split_first_chunk::<16>() else {
                return Ok(None);
            };
            (Host::Ip(IpAddr::V6(Ipv6Addr::from(*octets))), payload)
        }
        _ => return Err(ProtocolError::InvalidAddressType),
    };
    Ok(Some(parsed))
}

pub(crate) fn decode_early_data(value: &str) -> Result<Vec<u8>, ProtocolError> {
    const EARLY_DATA: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let mut normalized = Vec::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'-' => normalized.push(b'+'),
            b'_' => normalized.push(b'/'),
            b'\t' | b'\n' | b'\x0c' | b'\r' | b' ' => {}
            _ => normalized.push(byte),
        }
    }
    if normalized.contains(&b'=') && !normalized.len().is_multiple_of(4) {
        return Err(ProtocolError::InvalidEarlyData(DecodeError::InvalidPadding));
    }
    EARLY_DATA
        .decode(normalized)
        .map_err(ProtocolError::InvalidEarlyData)
}

pub(crate) fn dns_datagram(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (length, payload) = bytes.split_first_chunk::<2>()?;
    payload.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn waits_for_the_entire_header_before_exposing_payload() {
        let mut request = vec![0; 18];
        request[0] = 7;
        request[17] = 2;
        request.extend_from_slice(&[0xaa, 0xbb, 1, 1, 187, 2, 9]);
        request.extend_from_slice(b"localhost");

        for length in 0..request.len() {
            assert!(parse_header(&request[..length]).unwrap().is_none());
        }

        request.extend_from_slice(b"hello");
        let header = parse_header(&request).unwrap().unwrap();
        assert_eq!(header.version, 7);
        assert_eq!(header.payload, b"hello");
        let Destination::Tcp { host, port } = header.destination else {
            panic!("expected a TCP destination");
        };
        assert_eq!((host.as_str(), port), ("localhost", 443));
    }

    #[test]
    fn limits_udp_to_dns() {
        let mut request = vec![0; 18];
        request.extend_from_slice(&[2, 0, 53, 1, 8, 8, 8, 8]);
        let header = parse_header(&request).unwrap().unwrap();
        assert!(matches!(header.destination, Destination::Dns));
        request[20] = 54;
        assert!(parse_header(&request).is_err());
    }

    #[test]
    fn parses_dns_domain_without_changing_payload() {
        let mut request = vec![0; 17];
        request.extend_from_slice(&[0, 2, 0, 53, 2, 7]);
        request.extend_from_slice(b"example");
        request.extend_from_slice(b"dnsdata");
        let header = parse_header(&request).unwrap().unwrap();
        assert!(matches!(header.destination, Destination::Dns));
        assert_eq!(header.payload, b"dnsdata");
    }

    #[test]
    fn decodes_domain_names_like_text_decoder() {
        let mut request = vec![0; 17];
        request.extend_from_slice(&[0, 1, 0, 80, 2, 12]);
        request.extend_from_slice(b"\xEF\xBB\xBFlocalhost");
        request.extend_from_slice(b"payload");
        let header = parse_header(&request).unwrap().unwrap();
        let Destination::Tcp { host, port } = header.destination else {
            panic!("expected a TCP destination");
        };
        assert_eq!((host.as_str(), port), ("localhost", 80));
        assert_eq!(header.payload, b"payload");

        let mut empty = vec![0; 17];
        empty.extend_from_slice(&[0, 1, 0, 80, 2, 3]);
        empty.extend_from_slice(b"\xEF\xBB\xBF");
        assert!(matches!(
            parse_header(&empty),
            Err(ProtocolError::EmptyHostname)
        ));
    }

    #[test]
    fn accepts_padded_and_unpadded_early_data() {
        for value in ["-_8", "-_8=", "+/8="] {
            assert_eq!(decode_early_data(value).unwrap(), [0xfb, 0xff]);
        }
        assert!(decode_early_data("hello, world").is_err());
        assert!(matches!(
            decode_early_data("YQ="),
            Err(ProtocolError::InvalidEarlyData(DecodeError::InvalidPadding))
        ));
    }

    #[test]
    fn matches_atob_padding_and_whitespace_rules() {
        for value in [
            "YQ", "YQ==", "YR", "YWI=", "YWI", "YWJj", "-_8", "+/8=", "iYU", "iYU=", "YQ==\n",
            "Y Q ==",
        ] {
            assert!(
                decode_early_data(value).is_ok(),
                "expected valid: {value:?}"
            );
        }
        for value in ["YQ=", "YWJj=", "YQ==AAAA", "/w=", "a", "="] {
            assert!(
                decode_early_data(value).is_err(),
                "expected invalid: {value:?}"
            );
        }
    }

    #[test]
    fn preserves_partial_dns_datagrams() {
        let data = [0, 3, 1, 2, 3, 0, 1, 4];
        for length in 0..5 {
            assert!(dns_datagram(&data[..length]).is_none());
        }
        let (first, remaining) = dns_datagram(&data).unwrap();
        assert_eq!(first, [1, 2, 3]);
        let (second, remaining) = dns_datagram(remaining).unwrap();
        assert_eq!(second, [4]);
        assert_eq!(remaining, &[] as &[u8]);
    }
}
