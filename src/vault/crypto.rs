use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use sha2::{Digest, Sha256};

const KEY_LENGTH: usize = 32; // 256 bits
const IV_LENGTH: usize = 12; // 96 bits for GCM

/// Convert a key string (base64 or password) to a 32-byte array.
/// If the string decodes as valid base64 to exactly 32 bytes, use directly.
/// Otherwise, derive key using SHA-256.
pub fn key_to_bytes(key: &str) -> [u8; KEY_LENGTH] {
    // Try base64 decode
    if let Ok(decoded) = BASE64.decode(key) {
        if decoded.len() == KEY_LENGTH {
            let mut buf = [0u8; KEY_LENGTH];
            buf.copy_from_slice(&decoded);
            return buf;
        }
    }

    // Derive key from string using SHA-256
    let hash = Sha256::digest(key.as_bytes());
    let mut buf = [0u8; KEY_LENGTH];
    buf.copy_from_slice(&hash);
    buf
}

/// Encrypt plaintext using AES-256-GCM.
/// Returns (ciphertext, iv).
pub fn encrypt(plaintext: &str, key: &[u8; KEY_LENGTH]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut iv_bytes = [0u8; IV_LENGTH];
    OsRng.fill_bytes(&mut iv_bytes);

    let cipher_key = Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(cipher_key);
    let nonce = Nonce::from_slice(&iv_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_bytes())
        .map_err(|e| format!("Encryption failed: {}", e))?;

    Ok((ciphertext, iv_bytes.to_vec()))
}

/// Decrypt ciphertext using AES-256-GCM.
pub fn decrypt(encrypted: &[u8], iv: &[u8], key: &[u8; KEY_LENGTH]) -> Result<String, String> {
    let cipher_key = Key::<Aes256Gcm>::from_slice(key);
    let cipher = Aes256Gcm::new(cipher_key);
    let nonce = Nonce::from_slice(iv);

    let plaintext = cipher
        .decrypt(nonce, encrypted)
        .map_err(|e| format!("Decryption failed: {}", e))?;

    String::from_utf8(plaintext).map_err(|e| format!("Invalid UTF-8: {}", e))
}

/// Generate a random encryption key, returned as base64.
pub fn generate_key() -> String {
    let mut bytes = [0u8; KEY_LENGTH];
    OsRng.fill_bytes(&mut bytes);
    BASE64.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = key_to_bytes("test-password");
        let plaintext = "hello world secret";

        let (encrypted, iv) = encrypt(plaintext, &key).unwrap();
        let decrypted = decrypt(&encrypted, &iv, &key).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_encrypt_produces_different_iv() {
        let key = key_to_bytes("test-password");
        let plaintext = "same text";

        let (_, iv1) = encrypt(plaintext, &key).unwrap();
        let (_, iv2) = encrypt(plaintext, &key).unwrap();

        assert_ne!(iv1, iv2, "IVs should be different for each encryption");
    }

    #[test]
    fn test_decrypt_wrong_key_fails() {
        let key1 = key_to_bytes("password1");
        let key2 = key_to_bytes("password2");

        let (encrypted, iv) = encrypt("secret", &key1).unwrap();
        let result = decrypt(&encrypted, &iv, &key2);

        assert!(result.is_err());
    }

    #[test]
    fn test_key_to_bytes_base64() {
        let key = generate_key();
        let bytes = key_to_bytes(&key);
        assert_eq!(bytes.len(), 32);
    }

    #[test]
    fn test_key_to_bytes_password() {
        let bytes = key_to_bytes("my-password");
        assert_eq!(bytes.len(), 32);

        // Same password should produce same key
        let bytes2 = key_to_bytes("my-password");
        assert_eq!(bytes, bytes2);
    }

    #[test]
    fn test_key_to_bytes_different_passwords() {
        let bytes1 = key_to_bytes("password1");
        let bytes2 = key_to_bytes("password2");
        assert_ne!(bytes1, bytes2);
    }

    #[test]
    fn test_encrypt_empty_string() {
        let key = key_to_bytes("test");
        let (encrypted, iv) = encrypt("", &key).unwrap();
        let decrypted = decrypt(&encrypted, &iv, &key).unwrap();
        assert_eq!(decrypted, "");
    }

    #[test]
    fn test_encrypt_unicode() {
        let key = key_to_bytes("test");
        let plaintext = "héllo wörld 🔐";
        let (encrypted, iv) = encrypt(plaintext, &key).unwrap();
        let decrypted = decrypt(&encrypted, &iv, &key).unwrap();
        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_generate_key_is_valid_base64() {
        let key = generate_key();
        let decoded = BASE64.decode(&key).unwrap();
        assert_eq!(decoded.len(), 32);
    }

    #[test]
    fn test_generate_key_unique() {
        let key1 = generate_key();
        let key2 = generate_key();
        assert_ne!(key1, key2);
    }
}
