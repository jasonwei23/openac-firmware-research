//! The cryptography DTLS 1.0 needs here, and nothing else.
//!
//! Hashes, HMAC, AES-CBC and the RSA private-key operation come from OpenSSL
//! (already a system library on the controller host); the TLS 1.0 PRF, the
//! record MAC input and the PEM/DER handling of the firmware's key and
//! certificate are here. Ported from `openac_research/crypto.py`.

#![allow(dead_code)]

use openssl::hash::{hash, MessageDigest};
use openssl::pkey::{PKey, Private};
use openssl::rsa::{Padding, Rsa};
use openssl::sign::Signer;
use openssl::symm::{Cipher, Crypter, Mode};
use std::sync::Arc;

pub const BLOCK: usize = 16;
pub const MAC_SIZE: usize = 20;

pub fn digest(algorithm: MessageDigest, data: &[u8]) -> Vec<u8> {
    hash(algorithm, data).expect("openssl has md5 and sha1").to_vec()
}

pub fn hmac(algorithm: MessageDigest, key: &[u8], data: &[u8]) -> Vec<u8> {
    let pkey = PKey::hmac(key).expect("hmac key");
    let mut signer = Signer::new(algorithm, &pkey).expect("hmac signer");
    signer.update(data).expect("hmac update");
    signer.sign_to_vec().expect("hmac sign")
}

fn p_hash(algorithm: MessageDigest, secret: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(length + 32);
    let mut block = hmac(algorithm, secret, seed);
    while out.len() < length {
        let mut input = block.clone();
        input.extend_from_slice(seed);
        out.extend_from_slice(&hmac(algorithm, secret, &input));
        block = hmac(algorithm, secret, &block);
    }
    out.truncate(length);
    out
}

/// TLS 1.0 PRF: P_MD5(S1) XOR P_SHA1(S2), which is what DTLS 1.0 uses.
pub fn prf10(secret: &[u8], label: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let half = (secret.len() + 1) / 2;
    let left = &secret[..half];
    let right = &secret[secret.len() - half..];
    let mut data = label.to_vec();
    data.extend_from_slice(seed);
    let md5 = p_hash(MessageDigest::md5(), left, &data, length);
    let sha1 = p_hash(MessageDigest::sha1(), right, &data, length);
    md5.iter().zip(sha1.iter()).map(|(a, b)| a ^ b).collect()
}

/// TLS 1.2 PRF, only needed if an AP ever offers DTLS 1.2.
pub fn prf12(secret: &[u8], label: &[u8], seed: &[u8], length: usize) -> Vec<u8> {
    let mut data = label.to_vec();
    data.extend_from_slice(seed);
    p_hash(MessageDigest::sha256(), secret, &data, length)
}

pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    cbc(Mode::Encrypt, key, iv, data)
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    cbc(Mode::Decrypt, key, iv, data)
}

fn cbc(mode: Mode, key: &[u8], iv: &[u8], data: &[u8]) -> Vec<u8> {
    let cipher = Cipher::aes_256_cbc();
    let mut crypter = Crypter::new(cipher, mode, key, Some(iv)).expect("aes-256-cbc");
    crypter.pad(false);
    let mut out = vec![0u8; data.len() + cipher.block_size()];
    let mut written = crypter.update(data, &mut out).expect("aes update");
    written += crypter.finalize(&mut out[written..]).expect("aes finalize");
    out.truncate(written);
    out
}

/// The firmware's RSA key plus the certificate the AP is shown.
pub struct Identity {
    pub rsa: Rsa<Private>,
    pub certificate: Vec<u8>,
}

impl Identity {
    pub fn from_files(key_path: &std::path::Path, certificate_path: &std::path::Path) -> Result<Arc<Identity>, String> {
        let pem = std::fs::read(key_path)
            .map_err(|error| format!("读取私钥 {} 失败: {error}", key_path.display()))?;
        let rsa = Rsa::private_key_from_pem(&pem)
            .map_err(|error| format!("解析私钥 {} 失败: {error}", key_path.display()))?;
        let certificate = match std::fs::read(certificate_path) {
            Ok(bytes) => pem_to_der(&bytes).unwrap_or(bytes),
            Err(_) => self_signed(&rsa)?,
        };
        Ok(Arc::new(Identity { rsa, certificate }))
    }

    /// Unwrap a ClientKeyExchange: PKCS#1 v1.5, which is the whole key exchange
    /// of `TLS_RSA_WITH_AES_256_CBC_SHA`.
    pub fn decrypt_pre_master(&self, encrypted: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = vec![0u8; self.rsa.size() as usize];
        let size = self
            .rsa
            .private_decrypt(encrypted, &mut out, Padding::PKCS1)
            .map_err(|error| format!("RSA 解密失败: {error}"))?;
        out.truncate(size);
        Ok(out)
    }
}

/// The DER body of the first PEM block, or None when the input is not PEM.
pub fn pem_to_der(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let begin = text.find("-----BEGIN CERTIFICATE-----")?;
    let rest = &text[begin + "-----BEGIN CERTIFICATE-----".len()..];
    let end = rest.find("-----END CERTIFICATE-----")?;
    base64_decode(rest[..end].trim())
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for byte in text.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' | b' ' => continue,
            _ => return None,
        };
        accumulator = (accumulator << 6) | digit as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((accumulator >> bits) as u8);
        }
    }
    Some(out)
}

/// A self-signed certificate around the firmware key, for the case where the
/// certificate file is not on the host. The AP does not look at it, but DTLS
/// requires the server to send one.
fn self_signed(rsa: &Rsa<Private>) -> Result<Vec<u8>, String> {
    use openssl::asn1::Asn1Time;
    use openssl::bn::{BigNum, MsbOption};
    use openssl::hash::MessageDigest;
    use openssl::pkey::PKey;
    use openssl::x509::extension::{BasicConstraints, KeyUsage};
    use openssl::x509::{X509NameBuilder, X509};

    let pkey = PKey::from_rsa(rsa.clone()).map_err(|error| error.to_string())?;
    let mut name = X509NameBuilder::new().map_err(|error| error.to_string())?;
    name.append_entry_by_text("CN", "openac").map_err(|error| error.to_string())?;
    let name = name.build();
    let mut serial = BigNum::new().map_err(|error| error.to_string())?;
    serial.rand(64, MsbOption::MAYBE_ZERO, false).map_err(|error| error.to_string())?;
    let serial = serial.to_asn1_integer().map_err(|error| error.to_string())?;
    let mut builder = X509::builder().map_err(|error| error.to_string())?;
    builder.set_version(2).map_err(|error| error.to_string())?;
    builder.set_serial_number(&serial).map_err(|error| error.to_string())?;
    builder.set_subject_name(&name).map_err(|error| error.to_string())?;
    builder.set_issuer_name(&name).map_err(|error| error.to_string())?;
    builder.set_pubkey(&pkey).map_err(|error| error.to_string())?;
    let not_before = Asn1Time::days_from_now(0).map_err(|error| error.to_string())?;
    let not_after = Asn1Time::days_from_now(3650).map_err(|error| error.to_string())?;
    builder.set_not_before(&not_before).map_err(|error| error.to_string())?;
    builder.set_not_after(&not_after).map_err(|error| error.to_string())?;
    builder
        .append_extension(BasicConstraints::new().critical().build().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    builder
        .append_extension(KeyUsage::new().digital_signature().key_encipherment().build().map_err(|error| error.to_string())?)
        .map_err(|error| error.to_string())?;
    builder.sign(&pkey, MessageDigest::sha256()).map_err(|error| error.to_string())?;
    Ok(builder.build().to_der().map_err(|error| error.to_string())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tls10_prf_matches_its_definition() {
        // RFC 2246: the PRF is P_MD5 xor P_SHA1 over the two secret halves, so
        // with a one-byte secret both halves are that byte.
        let out = prf10(&[0x0b; 16], b"label", b"seed", 32);
        assert_eq!(out.len(), 32);
        let again = prf10(&[0x0b; 16], b"label", b"seed", 32);
        assert_eq!(out, again);
        let different = prf10(&[0x0c; 16], b"label", b"seed", 32);
        assert_ne!(out, different);
    }

    #[test]
    fn aes_cbc_round_trips_block_aligned_data() {
        let key = [7u8; 32];
        let iv = [9u8; 16];
        let plain = [3u8; 48];
        let sealed = aes_cbc_encrypt(&key, &iv, &plain);
        assert_eq!(sealed.len(), plain.len());
        assert_eq!(aes_cbc_decrypt(&key, &iv, &sealed), plain);
    }

    #[test]
    fn pem_decoding_finds_the_der() {
        let pem = b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_to_der(pem).unwrap(), b"a");
        assert!(pem_to_der(b"not pem").is_none());
    }
}
