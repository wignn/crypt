use clap::Parser;
use crypt::cli::{Cli, Commands};
use crypt::error::Result;
use crypt::{file_ops, key};

/// Handles the encrypt command
fn handle_encrypt(input: &str, output: &str, key_str: &str, key_file: bool, delete_old: bool) -> Result<()> {
    println!("Starting file encryption...");

    let size = file_ops::encrypt_file(input, output, key_str, key_file)?;

    println!("Encryption completed successfully!");
    println!("Encrypted file: {}", output);
    println!("Size: {} bytes", size);

    if delete_old {
        if prompt_delete(input) {
            match std::fs::remove_file(input) {
                Ok(_) => println!("Deleted original file: {}", input),
                Err(e) => eprintln!("Failed to delete original file: {}: {}", input, e),
            }
        } else {
            println!("Original file not deleted.");
        }
    }

    Ok(())
}

/// Handles the decrypt command
fn handle_decrypt(input: &str, output: &str, key_str: &str, key_file: bool, delete_old: bool) -> Result<()> {
    println!("Starting file decryption...");

    let size = file_ops::decrypt_file(input, output, key_str, key_file)?;

    println!("Decryption completed successfully!");
    println!("Output file: {}", output);
    println!("Size: {} bytes", size);

    if delete_old {
        if prompt_delete(input) {
            match std::fs::remove_file(input) {
                Ok(_) => println!("Deleted original file: {}", input),
                Err(e) => eprintln!("Failed to delete original file: {}: {}", input, e),
            }
        } else {
            println!("Original file not deleted.");
        }
    }

    Ok(())
}

fn prompt_delete(filename: &str) -> bool {
    use std::io::{self, Write};
    print!("Delete original file '{}'? (y/n): ", filename);
    io::stdout().flush().unwrap();
    let mut input = String::new();
    if io::stdin().read_line(&mut input).is_ok() {
        matches!(input.trim().to_lowercase().as_str(), "y" | "yes")
    } else {
        false
    }
}

/// Handles the generate-key command
fn handle_generate_key(output: &str) -> Result<()> {
    println!("Generating random key file...");

    key::generate_key_file(output)?;

    println!("Key file generated successfully!");
    println!("Location: {}", output);
    println!("IMPORTANT: Store this file securely!");
    println!("Without this key, encrypted data cannot be recovered.");

    Ok(())
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::Encrypt {
            input,
            output,
            key,
            key_file,
            delete_old,
        } => handle_encrypt(&input, &output, &key, key_file, delete_old),

        Commands::Decrypt {
            input,
            output,
            key,
            key_file,
            delete_old,
        } => handle_decrypt(&input, &output, &key, key_file, delete_old),

        Commands::GenerateKey { output } => handle_generate_key(&output),
    };

    if let Err(e) = result {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}