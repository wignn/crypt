use std::fmt;

#[derive(Debug)]
pub enum CryptError {
    /// Error reading or writing files
    IoError(std::io::Error),
    /// Error during encryption operation
    EncryptionError(String),
    /// Error during decryption operation
    DecryptionError(String),
    /// Error during key derivation
    KeyDerivationError(String),
    /// Invalid file format
    InvalidFormat(String),
}

impl fmt::Display for CryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptError::IoError(e) => write!(f, "I/O error: {}", e),
            CryptError::EncryptionError(msg) => write!(f, "Encryption error: {}", msg),
            CryptError::DecryptionError(msg) => write!(f, "Decryption error: {}", msg),
            CryptError::KeyDerivationError(msg) => write!(f, "Key derivation error: {}", msg),
            CryptError::InvalidFormat(msg) => write!(f, "Invalid format: {}", msg),
        }
    }
}

impl std::error::Error for CryptError {}

impl From<std::io::Error> for CryptError {
    fn from(err: std::io::Error) -> Self {
        CryptError::IoError(err)
    }
}

pub type Result<T> = std::result::Result<T, CryptError>;

