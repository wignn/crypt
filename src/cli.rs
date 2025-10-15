/// Command-line interface module
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "crypt")]
#[command(version = "1.0.0")]
#[command(author = "Secure File Encryption Tool")]
#[command(about = "High-security file encryption and decryption utility", long_about = None)]
#[command(after_help = "EXAMPLES:\n  \
    # Encrypt a file with password:\n  \
    crypt encrypt -i file.txt -o file.enc -k mypassword\n\n  \
    # Encrypt a file with key file:\n  \
    crypt encrypt -i document.pdf -o document.enc -k keyfile.key -f\n\n  \
    # Decrypt a file with password:\n  \
    crypt decrypt -i file.enc -o file.txt -k mypassword\n\n  \
    # Decrypt a file with key file:\n  \
    crypt decrypt -i document.enc -o document.pdf -k keyfile.key -f\n\n  \
    # Generate a random key file:\n  \
    crypt generate-key -o my-secret.key\n\n\
SECURITY:\n  \
    • Algorithm: ChaCha20-Poly1305 (AEAD cipher)\n  \
    • Key Derivation: Argon2 (memory-hard password hashing)\n  \
    • Nonce: 96-bit random (unique per encryption)\n  \
    • Salt: 128-bit random (unique per encryption)\n  \
    • Key Size: 256-bit\n\n\
NOTES:\n  \
    • Use strong passwords (minimum 12 characters recommended)\n  \
    • Key files are more secure than passwords for sensitive data\n  \
    • Store keys/passwords securely - they cannot be recovered!\n  \
    • Each encryption uses unique salt & nonce (provides semantic security)\n\n\
For more information, visit: https://github.com/wignn/crypt")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Encrypt files using ChaCha20-Poly1305 AEAD cipher
    ///
    /// Encrypts the input file using authenticated encryption with associated data (AEAD).
    /// You can use either a password string or a key file as the encryption key.
    /// Each encryption operation generates unique random salt and nonce values.
    #[command(visible_alias = "enc")]
    Encrypt {
        /// Input file path to encrypt
        ///
        /// Specifies the file to be encrypted. The original file will remain unchanged.
        #[arg(short, long, value_name = "FILE")]
        input: String,

        /// Output file path for encrypted data
        ///
        /// The encrypted output will be stored here.
        /// Format: [salt(16)][nonce(12)][ciphertext+auth_tag]
        #[arg(short, long, value_name = "FILE")]
        output: String,

        /// Encryption key (password string or key file path)
        ///
        /// Without -f/--key-file flag: interpreted as a password string
        /// With -f/--key-file flag: interpreted as path to a key file
        #[arg(short, long, value_name = "PASSWORD|FILE")]
        key: String,

        /// Use file as key source instead of password
        ///
        /// When enabled, the -k parameter will be treated as a file path
        /// containing key material rather than a password string.
        #[arg(short = 'f', long, default_value = "false")]
        key_file: bool,

        /// Delete the original file after successful encryption
        #[arg(short = 'd', long, default_value = "false")]
        delete_old: bool,
    },

    /// Decrypt previously encrypted files
    ///
    /// Decrypts files that were encrypted using the 'encrypt' command.
    /// Must use the same password or key file that was used during encryption.
    /// Authentication tag is verified to ensure data integrity.
    #[command(visible_alias = "dec")]
    Decrypt {
        /// Encrypted file path to decrypt
        ///
        /// Path to the file that was previously encrypted with this tool.
        #[arg(short, long, value_name = "FILE")]
        input: String,

        /// Output file path for decrypted data
        ///
        /// The decrypted plaintext will be written to this location.
        #[arg(short, long, value_name = "FILE")]
        output: String,

        /// Decryption key (password string or key file path)
        ///
        /// Must match the key used during encryption.
        /// Without -f/--key-file flag: interpreted as a password string
        /// With -f/--key-file flag: interpreted as path to a key file
        #[arg(short, long, value_name = "PASSWORD|FILE")]
        key: String,

        /// Use file as key source instead of password
        ///
        /// When enabled, the -k parameter will be treated as a file path
        /// containing key material rather than a password string.
        #[arg(short = 'f', long, default_value = "false")]
        key_file: bool,

        /// Delete the original file after successful decryption
        #[arg(short = 'd', long, default_value = "false")]
        delete_old: bool,
    },

    /// Generate a random 256-bit cryptographic key file
    ///
    /// Creates a file containing a cryptographically secure random key.
    /// Key files provide better security than passwords for sensitive data.
    /// Use with the -f/--key-file flag during encrypt/decrypt operations.
    #[command(name = "generate-key")]
    #[command(visible_alias = "genkey")]
    GenerateKey {
        /// Output path for the generated key file
        ///
        /// The file will contain a 256-bit random key in hexadecimal format.
        /// IMPORTANT: Store this file securely - it cannot be recovered if lost!
        #[arg(short, long, value_name = "FILE")]
        output: String,
    },
}
