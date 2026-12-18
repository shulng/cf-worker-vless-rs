use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

use base64::{
    alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    DecodeError, Engine,
};

pub(crate) enum Destination {
    Tcp { host: String, port: u16 },
    Dns,
}

pub(crate) struct Header<'a> {
    pub version: u8,
    pub destination: Destination,
    pub payload: &'a [u8],
}

/// Errors caused by a VLESS request or its early-data encoding.
#[derive(Debug)]
pub(crate) enum ProtocolError {
    UnsupportedCommand,
    UnsupportedUdpPort,
    InvalidAddressType,
    EmptyHostname,
    InvalidHostname,
    InvalidEarlyData(DecodeError),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedCommand => formatter.write_str("unsupported VLESS command"),
            Self::UnsupportedUdpPort => {
                formatter.write_str("UDP proxy only supports DNS on port 53")
            }
            Self::InvalidAddressType => formatter.write_str("invalid VLESS address type"),
            Self::EmptyHostname => formatter.write_str("empty VLESS hostname"),
            Self::InvalidHostname => formatter.write_str("invalid VLESS hostname"),
            Self::InvalidEarlyData(error) => {
                write!(formatter, "invalid VLESS early data: {error}")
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

    let (host, payload) = match address_type {
        1 => {
            let Some((octets, payload)) = address.split_first_chunk::<4>() else {
                return Ok(None);
            };
            (Ipv4Addr::from(*octets).to_string(), payload)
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
            (host.to_owned(), payload)
        }
        3 => {
            let Some((octets, payload)) = address.split_first_chunk::<16>() else {
                return Ok(None);
            };
            (Ipv6Addr::from(*octets).to_string(), payload)
        }
        _ => return Err(ProtocolError::InvalidAddressType),
    };

    let destination = if is_dns {
        Destination::Dns
    } else {
        Destination::Tcp { host, port }
    };
    Ok(Some(Header {
        version: bytes[0],
        destination,
        payload,
    }))
}

pub(crate) fn early_data_subprotocol(value: &str) -> Option<&str> {
    let token = value.trim_matches([' ', '\t']);
    // A subprotocol must be a single HTTP token. Padding and '/' are only valid as raw early data.
    (!token.is_empty()
        && token.len() % 4 != 1
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'_')))
    .then_some(token)
}

pub(crate) fn decode_early_data(value: &str) -> Result<Vec<u8>, ProtocolError> {
    const EARLY_DATA: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let normalized: String = value
        .chars()
        .filter_map(|ch| match ch {
            '-' => Some('+'),
            '_' => Some('/'),
            '\t' | '\n' | '\x0c' | '\r' | ' ' => None,
            _ => Some(ch),
        })
        .collect();
    if normalized.contains('=') && !normalized.len().is_multiple_of(4) {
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
    fn selects_only_a_single_valid_early_data_subprotocol() {
        assert_eq!(early_data_subprotocol(" -_8	"), Some("-_8"));
        for value in ["", "-", "-_8=", "+/8", "a b", "YWJj, ZGVm"] {
            assert_eq!(early_data_subprotocol(value), None);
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
        assert!(remaining.is_empty());
    }
}
