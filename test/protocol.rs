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
        "YQ", "YQ==", "YR", "YWI=", "YWI", "YWJj", "-_8", "+/8=", "iYU", "iYU=", "YQ==\n", "Y Q ==",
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
