use cli_anything_ir::OrderedHeader;
use sha2::{Digest, Sha256};

const SHA256_BLOCK_SIZE: usize = 64;

/// Pure-Rust RFC 2104 HMAC-SHA256 implementation backed by `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; SHA256_BLOCK_SIZE];
    if key.len() > SHA256_BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; SHA256_BLOCK_SIZE];
    let mut opad = [0x5cu8; SHA256_BLOCK_SIZE];
    for i in 0..SHA256_BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

/// Computes a lowercase hex HMAC-SHA256 request signature over canonical
/// `METHOD\nTARGET\nTIMESTAMP\n` + raw `body` bytes.
pub fn sign_hmac_sha256_hex(
    secret: &[u8],
    method: &str,
    target: &str,
    timestamp: &str,
    body: &[u8],
) -> String {
    let prefix = format!("{}\n{target}\n{timestamp}\n", method.to_ascii_uppercase());
    let mut message = Vec::with_capacity(prefix.len() + body.len());
    message.extend_from_slice(prefix.as_bytes());
    message.extend_from_slice(body);
    hex_encode(&hmac_sha256(secret, &message))
}

/// Computes AWS Signature Version 4 request headers (`X-Amz-Date`, `X-Amz-Content-Sha256`,
/// and `Authorization`) in canonical deterministic order.
#[allow(clippy::too_many_arguments)]
pub fn sign_aws_sigv4_headers(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    amz_date: &str,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    host: &str,
    payload: &[u8],
) -> Vec<OrderedHeader> {
    let date_stamp = amz_date.get(..8).unwrap_or(amz_date);
    let payload_hash = sha256_hex(payload);

    let canonical_headers = format!(
        "host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let uri = if canonical_uri.is_empty() {
        "/"
    } else {
        canonical_uri
    };
    let canonical_request = format!(
        "{}\n{uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        method.to_ascii_uppercase()
    );

    let credential_scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    vec![
        OrderedHeader::new("X-Amz-Date", amz_date),
        OrderedHeader::new("X-Amz-Content-Sha256", payload_hash),
        OrderedHeader::new("Authorization", authorization),
    ]
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_encode(&digest)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vector_1_and_2() {
        // RFC 4231 Test Case 1: key = 20 bytes of 0x0b, data = "Hi There"
        let key1 = [0x0bu8; 20];
        let mac1 = hex_encode(&hmac_sha256(&key1, b"Hi There"));
        assert_eq!(
            mac1,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac2 = hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?"));
        assert_eq!(
            mac2,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sign_hmac_sha256_hex_is_deterministic_and_sensitive_to_body() {
        let s1 = sign_hmac_sha256_hex(b"topsecret", "post", "/v1/orders", "1700000000", b"{\"a\":1}");
        let s2 = sign_hmac_sha256_hex(b"topsecret", "POST", "/v1/orders", "1700000000", b"{\"a\":1}");
        let s3 = sign_hmac_sha256_hex(b"topsecret", "POST", "/v1/orders", "1700000000", b"{\"a\":2}");
        assert_eq!(s1, s2);
        assert_eq!(s1.len(), 64);
        assert_ne!(s1, s3);
    }

    #[test]
    fn sign_aws_sigv4_headers_produces_valid_authorization_header() {
        let headers = sign_aws_sigv4_headers(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "s3",
            "20260401T120000Z",
            "GET",
            "/bucket/key",
            "list-type=2",
            "s3.us-east-1.amazonaws.com",
            b"",
        );
        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].name, "X-Amz-Date");
        assert_eq!(headers[0].value, "20260401T120000Z");
        assert_eq!(headers[1].name, "X-Amz-Content-Sha256");
        assert_eq!(
            headers[1].value,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(headers[2].name, "Authorization");
        assert!(headers[2].value.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260401/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        // Signature is 64 lowercase hex chars.
        let sig = headers[2].value.rsplit("Signature=").next().unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
