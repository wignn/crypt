use std::fs;
use crate::error::{CryptError, Result};
use crate::crypto::{self, SALT_SIZE, NONCE_SIZE};
use crate::key;

/// Encrypts a file and saves the result
///
/// # Arguments
/// * `input_path` - Path to the file to encrypt
/// * `output_path` - Path where the encrypted file will be saved
/// * `key_str` - The key string (password or file path)
/// * `is_key_file` - If true, `key_str` is treated as a file path
///
/// # Returns
/// * `Result<usize>` - Size of the encrypted output
pub fn encrypt_file(
    input_path: &str,
    output_path: &str,
    key_str: &str,
    is_key_file: bool,
) -> Result<usize> {
    // Read input file
    let plaintext = fs::read(input_path)?;

    // Get key material
    let key_material = key::read_key_material(key_str, is_key_file)?;

    // Generate random salt and nonce
    let (salt, nonce) = crypto::generate_salt_and_nonce();

    // Derive encryption key from password/file
    let encryption_key = crypto::derive_key_from_password(&key_material, &salt)?;

    // Encrypt data
    let ciphertext = crypto::encrypt_data(&plaintext, &encryption_key, &nonce)?;

    // Build output: [SALT][NONCE][CIPHERTEXT+TAG]
    let mut output_data = Vec::with_capacity(SALT_SIZE + NONCE_SIZE + ciphertext.len());
    output_data.extend_from_slice(&salt);
    output_data.extend_from_slice(&nonce);
    output_data.extend_from_slice(&ciphertext);

    // Write to file
    fs::write(output_path, &output_data)?;

    Ok(output_data.len())
}

/// Decrypts a file and saves the result
///
/// # Arguments
/// * `input_path` - Path to the encrypted file
/// * `output_path` - Path where the decrypted file will be saved
/// * `key_str` - The key string (password or file path)
/// * `is_key_file` - If true, `key_str` is treated as a file path
///
/// # Returns
/// * `Result<usize>` - Size of the decrypted output
pub fn decrypt_file(
    input_path: &str,
    output_path: &str,
    key_str: &str,
    is_key_file: bool,
) -> Result<usize> {
    // Read encrypted file
    let encrypted_data = fs::read(input_path)?;

    // Validate file size
    if encrypted_data.len() < SALT_SIZE + NONCE_SIZE {
        return Err(CryptError::InvalidFormat(
            "File is too small to be a valid encrypted file".to_string(),
        ));
    }

    // Extract components
    let salt = &encrypted_data[..SALT_SIZE];
    let nonce_bytes = &encrypted_data[SALT_SIZE..SALT_SIZE + NONCE_SIZE];
    let ciphertext = &encrypted_data[SALT_SIZE + NONCE_SIZE..];

    // Convert to fixed-size arrays
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(nonce_bytes);

    // Get key material
    let key_material = key::read_key_material(key_str, is_key_file)?;

    // Derive decryption key
    let decryption_key = crypto::derive_key_from_password(&key_material, salt)?;

    // Decrypt data
    let plaintext = crypto::decrypt_data(ciphertext, &decryption_key, &nonce)?;

    // Write to file
    fs::write(output_path, &plaintext)?;

    Ok(plaintext.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_encrypt_decrypt_file() {
        let original_file = "test_original.txt";
        let encrypted_file = "test_encrypted.enc";
        let decrypted_file = "test_decrypted.txt";
        let password = "test_password_123";

        // Create test file
        fs::write(original_file, b"Hello, World!").unwrap();

        // Encrypt
        encrypt_file(original_file, encrypted_file, password, false).unwrap();

        // Decrypt
        decrypt_file(encrypted_file, decrypted_file, password, false).unwrap();

        // Verify
        let original = fs::read(original_file).unwrap();
        let decrypted = fs::read(decrypted_file).unwrap();
        assert_eq!(original, decrypted);

        // Cleanup
        fs::remove_file(original_file).ok();
        fs::remove_file(encrypted_file).ok();
        fs::remove_file(decrypted_file).ok();
    }

    #[test]
    fn test_decrypt_with_wrong_password() {
        let original_file = "test_original2.txt";
        let encrypted_file = "test_encrypted2.enc";
        let decrypted_file = "test_decrypted2.txt";

        fs::write(original_file, b"Secret data").unwrap();

        encrypt_file(original_file, encrypted_file, "password1", false).unwrap();
        let result = decrypt_file(encrypted_file, decrypted_file, "password2", false);

        assert!(result.is_err());

        // Cleanup
        fs::remove_file(original_file).ok();
        fs::remove_file(encrypted_file).ok();
    }
}

