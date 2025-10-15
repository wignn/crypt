use std::fs;
use crate::error::{CryptError, Result};
use crate::crypto;

/// Reads key material from either a password string or a file
///
/// # Arguments
/// * `key` - The key string (password or file path)
/// * `is_file` - If true, treat `key` as a file path; otherwise as a password
///
/// # Returns
/// * `Result<Vec<u8>>` - The key material bytes
pub fn read_key_material(key: &str, is_file: bool) -> Result<Vec<u8>> {
    if is_file {
        // Read key from file
        fs::read(key).map_err(|e| CryptError::IoError(e))
    } else {
        // Use password string as key material
        Ok(key.as_bytes().to_vec())
    }
}

/// Generates a random key file in hexadecimal format
///
/// # Arguments
/// * `output_path` - Path where the key file will be saved
///
/// # Returns
/// * `Result<()>` - Success or error
pub fn generate_key_file(output_path: &str) -> Result<()> {
    let key = crypto::generate_random_key();
    let hex_key = hex::encode(key);

    fs::write(output_path, hex_key)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_read_key_material_string() {
        let password = "test_password";
        let result = read_key_material(password, false).unwrap();
        assert_eq!(result, password.as_bytes());
    }

    #[test]
    fn test_generate_key_file() {
        let path = "test_key.txt";
        generate_key_file(path).unwrap();

        let content = fs::read_to_string(path).unwrap();
        assert_eq!(content.len(), 64); // 32 bytes in hex = 64 chars

        fs::remove_file(path).ok();
    }
}

