use chacha20poly1305::{
    aead::{Aead, KeyInit, OsRng, rand_core::RngCore},
    ChaCha20Poly1305, Nonce,
};
use argon2::{
    password_hash::{PasswordHasher, SaltString},
    Argon2,
};
use crate::error::{CryptError, Result};

/// Size of the nonce in bytes (96 bits)
pub const NONCE_SIZE: usize = 12;

/// Size of the salt in bytes (128 bits)
pub const SALT_SIZE: usize = 16;

/// Size of the encryption key in bytes (256 bits)
const KEY_SIZE: usize = 32;

/// Derives a 256-bit encryption key from password using Argon2
///
/// # Arguments
/// * `password` - The password bytes
/// * `salt` - The salt bytes for key derivation
///
/// # Returns
/// * `Result<[u8; 32]>` - The derived 256-bit key
pub fn derive_key_from_password(password: &[u8], salt: &[u8]) -> Result<[u8; KEY_SIZE]> {
    let argon2 = Argon2::default();
    let salt_string = SaltString::encode_b64(salt)
        .map_err(|e| CryptError::KeyDerivationError(format!("Error encoding salt: {}", e)))?;

    let password_hash = argon2
        .hash_password(password, &salt_string)
        .map_err(|e| CryptError::KeyDerivationError(format!("Error hashing password: {}", e)))?;

    let hash = password_hash
        .hash
        .ok_or_else(|| CryptError::KeyDerivationError("No hash produced".to_string()))?;

    let hash_bytes = hash.as_bytes();

    let mut key = [0u8; KEY_SIZE];
    key.copy_from_slice(&hash_bytes[..KEY_SIZE]);
    Ok(key)
}

/// Generates random salt and nonce for encryption
///
/// # Returns
/// * `([u8; SALT_SIZE], [u8; NONCE_SIZE])` - Tuple of salt and nonce
pub fn generate_salt_and_nonce() -> ([u8; SALT_SIZE], [u8; NONCE_SIZE]) {
    let mut salt = [0u8; SALT_SIZE];
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    (salt, nonce)
}

/// Encrypts plaintext using ChaCha20-Poly1305
///
/// # Arguments
/// * `plaintext` - The data to encrypt
/// * `key` - The 256-bit encryption key
/// * `nonce` - The 96-bit nonce
///
/// # Returns
/// * `Result<Vec<u8>>` - The ciphertext with authentication tag
pub fn encrypt_data(plaintext: &[u8], key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_obj = Nonce::from(*nonce);

    cipher
        .encrypt(&nonce_obj, plaintext)
        .map_err(|e| CryptError::EncryptionError(format!("Encryption failed: {}", e)))
}

/// Decrypts ciphertext using ChaCha20-Poly1305
///
/// # Arguments
/// * `ciphertext` - The encrypted data with authentication tag
/// * `key` - The 256-bit decryption key
/// * `nonce` - The 96-bit nonce used during encryption
///
/// # Returns
/// * `Result<Vec<u8>>` - The decrypted plaintext
pub fn decrypt_data(ciphertext: &[u8], key: &[u8; KEY_SIZE], nonce: &[u8; NONCE_SIZE]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce_obj = Nonce::from(*nonce);

    cipher
        .decrypt(&nonce_obj, ciphertext)
        .map_err(|_| CryptError::DecryptionError("Decryption failed! Invalid key or corrupted file.".to_string()))
}

/// Generates a random 256-bit cryptographic key
///
/// # Returns
/// * `[u8; KEY_SIZE]` - The random key
pub fn generate_random_key() -> [u8; KEY_SIZE] {
    let mut key = [0u8; KEY_SIZE];
    OsRng.fill_bytes(&mut key);
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let password = b"test_password";
        let salt = [0u8; SALT_SIZE];
        let key = derive_key_from_password(password, &salt);
        assert!(key.is_ok());
        assert_eq!(key.unwrap().len(), KEY_SIZE);
    }

    #[test]
    fn test_encrypt_decrypt() {
        let plaintext = b"Hello, World!";
        let key = generate_random_key();
        let (_, nonce) = generate_salt_and_nonce();

        let ciphertext = encrypt_data(plaintext, &key, &nonce).unwrap();
        let decrypted = decrypt_data(&ciphertext, &key, &nonce).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_decrypt_with_wrong_key() {
        let plaintext = b"Secret data";
        let key1 = generate_random_key();
        let key2 = generate_random_key();
        let (_, nonce) = generate_salt_and_nonce();

        let ciphertext = encrypt_data(plaintext, &key1, &nonce).unwrap();
        let result = decrypt_data(&ciphertext, &key2, &nonce);

        assert!(result.is_err());
    }
}
