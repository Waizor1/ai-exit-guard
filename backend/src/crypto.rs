use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, bail, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const VERSION_PREFIX: &str = "v1:";

/// AES-256-GCM cipher ring with dual-key rotation (encrypt with primary, decrypt with primary or any retired key).
#[derive(Clone)]
pub struct PayloadCipher {
    primary: [u8; 32],
    retired: Vec<[u8; 32]>,
}

impl PayloadCipher {
    pub fn new(primary_secret: &str, retired_secrets: &[String]) -> Result<Self> {
        if primary_secret.len() < 32 {
            bail!("primary payload secret must be at least 32 characters");
        }
        let primary = derive_key(primary_secret);
        let retired = retired_secrets
            .iter()
            .filter(|s| s.len() >= 32)
            .map(|s| derive_key(s))
            .collect();
        Ok(Self { primary, retired })
    }

    pub fn encrypt_str(&self, plaintext: &str) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.primary)
            .map_err(|e| anyhow!("cipher init failed: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow!("encrypt failed: {e}"))?;
        let mut combined = Vec::with_capacity(12 + ciphertext.len());
        combined.extend_from_slice(&nonce_bytes);
        combined.extend_from_slice(&ciphertext);
        Ok(format!(
            "{VERSION_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(combined)
        ))
    }

    pub fn decrypt_str(&self, token: &str) -> Result<String> {
        let encoded = token
            .strip_prefix(VERSION_PREFIX)
            .ok_or_else(|| anyhow!("unknown ciphertext version"))?;
        let combined = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|e| anyhow!("invalid base64 ciphertext: {e}"))?;
        if combined.len() <= 12 {
            bail!("ciphertext too short");
        }
        let (nonce_bytes, ciphertext) = combined.split_at(12);
        let nonce = Nonce::from_slice(nonce_bytes);

        for key in std::iter::once(&self.primary).chain(self.retired.iter()) {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| anyhow!("cipher init failed: {e}"))?;
            if let Ok(plain) = cipher.decrypt(nonce, ciphertext) {
                return String::from_utf8(plain).map_err(|e| anyhow!("invalid utf-8 payload: {e}"));
            }
        }
        bail!("failed to decrypt payload with any configured key")
    }
}

fn derive_key(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"vectra.guard_store.payload.v1|");
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

/// Generate a high-entropy, URL-safe, unguessable bearer ID (`prefix` + 128-bit hex).
/// Contains no `/`, `\`, `?`, `#`, or whitespace (required by AIExitGuard `store.go`).
pub fn generate_token_id(prefix: &str) -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    format!("{prefix}_{}", hex::encode(bytes))
}

pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Constant-time string equality for bearer tokens and secrets.
pub fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_and_key_rotation() {
        let old_secret = "old_super_secret_key_for_testing_1234567890";
        let new_secret = "new_super_secret_key_for_testing_abcdefghij";

        let c1 = PayloadCipher::new(old_secret, &[]).unwrap();
        let enc = c1.encrypt_str(r#"{"proxyLine":"socks5://u:p@1.2.3.4:1080"}"#).unwrap();
        assert!(enc.starts_with("v1:"));
        assert!(!enc.contains("socks5"));

        let c2 = PayloadCipher::new(new_secret, &[old_secret.to_string()]).unwrap();
        let dec = c2.decrypt_str(&enc).unwrap();
        assert_eq!(dec, r#"{"proxyLine":"socks5://u:p@1.2.3.4:1080"}"#);

        let c3 = PayloadCipher::new(new_secret, &[]).unwrap();
        assert!(c3.decrypt_str(&enc).is_err());
    }

    #[test]
    fn token_id_is_url_safe_and_high_entropy() {
        let id = generate_token_id("ord");
        assert!(id.starts_with("ord_"));
        assert_eq!(id.len(), 4 + 32);
        assert!(!id.contains(['/', '\\', '?', '#', ' ']));
    }
}
