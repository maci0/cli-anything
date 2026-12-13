use cli_anything_evidence::{ErrorKind, ToolError};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use serde::{Deserialize, Serialize};

/// PEM-encoded local development Certificate Authority (certificate + private key)
/// used for user-trusted local MITM capture proxy testing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevCaBundle {
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
}

/// PEM-encoded host leaf certificate and private key signed by a [`DevCaBundle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafCertBundle {
    pub host: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// Generates a self-signed X.509 v3 Certificate Authority certificate and private key
/// in PEM format for authorized local development proxy testing.
pub fn generate_dev_ca(common_name: &str) -> Result<DevCaBundle, ToolError> {
    let cn = common_name.trim();
    if cn.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "dev CA common_name must not be empty",
        ));
    }

    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, cn);
    params.distinguished_name = dn;

    let key_pair = KeyPair::generate().map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to generate dev CA key pair: {e}"),
        )
    })?;

    let cert = params.self_signed(&key_pair).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to self-sign dev CA certificate: {e}"),
        )
    })?;

    Ok(DevCaBundle {
        ca_cert_pem: cert.pem(),
        ca_key_pem: key_pair.serialize_pem(),
    })
}

/// Generates an X.509 v3 host leaf certificate with Subject Alternative Name set to `host`,
/// signed by the provided [`DevCaBundle`].
pub fn sign_leaf_cert(ca: &DevCaBundle, host: &str) -> Result<LeafCertBundle, ToolError> {
    let target_host = host.trim();
    if target_host.is_empty() {
        return Err(ToolError::new(
            ErrorKind::Usage,
            "leaf certificate host must not be empty",
        ));
    }

    let ca_key = KeyPair::from_pem(&ca.ca_key_pem).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid dev CA private key PEM: {e}"),
        )
    })?;

    let ca_params = CertificateParams::from_ca_cert_pem(&ca.ca_cert_pem).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid dev CA certificate PEM: {e}"),
        )
    })?;

    let ca_cert = ca_params.self_signed(&ca_key).map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to reconstruct dev CA issuer certificate: {e}"),
        )
    })?;

    let mut leaf_params = CertificateParams::new(vec![target_host.to_string()]).map_err(|e| {
        ToolError::new(
            ErrorKind::Usage,
            format!("invalid host `{target_host}` for leaf certificate SAN: {e}"),
        )
    })?;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];

    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, target_host);
    leaf_params.distinguished_name = dn;

    let leaf_key = KeyPair::generate().map_err(|e| {
        ToolError::new(
            ErrorKind::Internal,
            format!("failed to generate leaf key pair: {e}"),
        )
    })?;

    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .map_err(|e| {
            ToolError::new(
                ErrorKind::Internal,
                format!("failed to sign leaf certificate for `{target_host}`: {e}"),
            )
        })?;

    Ok(LeafCertBundle {
        host: target_host.to_string(),
        cert_pem: leaf_cert.pem(),
        key_pem: leaf_key.serialize_pem(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_dev_ca_and_signs_host_and_ip_leaf_certs() {
        let ca = generate_dev_ca("cli-anything Local Dev CA").unwrap();
        assert!(ca.ca_cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(ca.ca_cert_pem.contains("-----END CERTIFICATE-----"));
        assert!(ca.ca_key_pem.contains("-----BEGIN PRIVATE KEY-----"));
        assert!(ca.ca_key_pem.contains("-----END PRIVATE KEY-----"));

        let leaf_dns = sign_leaf_cert(&ca, "api.local.test").unwrap();
        assert_eq!(leaf_dns.host, "api.local.test");
        assert!(leaf_dns.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert!(leaf_dns.key_pem.contains("-----BEGIN PRIVATE KEY-----"));
        assert_ne!(leaf_dns.cert_pem, ca.ca_cert_pem);
        assert_ne!(leaf_dns.key_pem, ca.ca_key_pem);

        let leaf_ip = sign_leaf_cert(&ca, "127.0.0.1").unwrap();
        assert_eq!(leaf_ip.host, "127.0.0.1");
        assert!(leaf_ip.cert_pem.contains("-----BEGIN CERTIFICATE-----"));
        assert_ne!(leaf_ip.cert_pem, leaf_dns.cert_pem);
    }

    #[test]
    fn rejects_empty_inputs_and_malformed_ca_pem() {
        assert!(generate_dev_ca("   ").is_err());

        let ca = generate_dev_ca("test-ca").unwrap();
        assert!(sign_leaf_cert(&ca, "").is_err());

        let bad_ca = DevCaBundle {
            ca_cert_pem: "not-a-cert".to_string(),
            ca_key_pem: ca.ca_key_pem,
        };
        assert!(sign_leaf_cert(&bad_ca, "example.com").is_err());
    }
}
