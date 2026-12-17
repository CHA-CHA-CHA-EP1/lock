use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{Context, Result};
use argon2::Argon2;
use clap::{Parser, Subcommand};
use rand::{RngCore, rngs::OsRng};
use rpassword::prompt_password;
use std::{fs, path::{Path, PathBuf}};
use walkdir::WalkDir;

#[derive(Parser)]
#[command(name = "lock", about = "AES-256-GCM file encryptor")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Encrypt files from <input> and save .enc to <output>
    Encrypt {
        /// Source file or directory
        input: PathBuf,
        /// Destination directory (default: same as input)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Decrypt .enc files from <input> and save to <output>
    Decrypt {
        /// Source file or directory containing .enc files
        input: PathBuf,
        /// Destination directory (default: same as input)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

fn derive_key(secret: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(secret.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow::anyhow!("key derivation failed: {e}"))?;
    Ok(key)
}

fn encrypt_file(src: &Path, dst_dir: &Path, secret: &str) -> Result<()> {
    let plaintext = fs::read(src).context("read file")?;

    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce_bytes);

    let key = derive_key(secret, &salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, plaintext.as_ref())
        .map_err(|e| anyhow::anyhow!("encryption failed: {e}"))?;

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);

    let filename = src.file_name().context("no filename")?;
    let enc_name = format!("{}.encrypted", filename.to_string_lossy());
    let enc_path = dst_dir.join(enc_name);

    fs::create_dir_all(dst_dir).context("create output dir")?;
    fs::write(&enc_path, out).context("write encrypted file")?;

    let mut garbage = vec![0u8; plaintext.len()];
    OsRng.fill_bytes(&mut garbage);
    fs::write(src, &garbage).context("overwrite original")?;
    fs::remove_file(src).context("remove original")?;

    println!("  encrypted: {} -> {}", src.display(), enc_path.display());
    Ok(())
}

fn decrypt_file(src: &Path, dst_dir: &Path, secret: &str) -> Result<()> {
    let data = fs::read(src).context("read file")?;
    anyhow::ensure!(data.len() > SALT_LEN + NONCE_LEN, "file too short");

    let salt = &data[..SALT_LEN];
    let nonce_bytes = &data[SALT_LEN..SALT_LEN + NONCE_LEN];
    let ciphertext = &data[SALT_LEN + NONCE_LEN..];

    let key = derive_key(secret, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
    let nonce = Nonce::from_slice(nonce_bytes);

    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow::anyhow!("decryption failed (wrong secret?): {e}"))?;

    // foo.txt.enc -> foo.txt
    let stem = src.file_stem().context("no filename")?;
    let out_path = dst_dir.join(stem);

    fs::create_dir_all(dst_dir).context("create output dir")?;
    fs::write(&out_path, plaintext).context("write decrypted file")?;

    let mut garbage = vec![0u8; data.len()];
    OsRng.fill_bytes(&mut garbage);
    fs::write(src, &garbage).context("overwrite encrypted file")?;
    fs::remove_file(src).context("remove encrypted file")?;

    println!("  decrypted: {} -> {}", src.display(), out_path.display());
    Ok(())
}

fn collect_files<F>(input: &Path, filter: F) -> Result<Vec<PathBuf>>
where
    F: Fn(&Path) -> bool,
{
    if input.is_file() {
        if filter(input) {
            return Ok(vec![input.to_path_buf()]);
        } else {
            anyhow::bail!("file does not match expected type: {}", input.display());
        }
    }

    let files: Vec<_> = WalkDir::new(input)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file() && filter(e.path()))
        .map(|e| e.path().to_path_buf())
        .collect();

    Ok(files)
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Encrypt { input, output } => {
            let input = input.canonicalize().context("input path not found")?;
            let dst_dir = output.unwrap_or_else(|| input.parent().unwrap_or(&input).to_path_buf());

            let secret = prompt_password("Password: ").context("failed to read password")?;
            let confirm = prompt_password("Confirm:  ").context("failed to read password")?;
            anyhow::ensure!(secret == confirm, "passwords do not match");

            let files = collect_files(&input, |p| {
                p.extension().and_then(|x| x.to_str()) != Some("encrypted")
            })?;

            if files.is_empty() {
                println!("nothing to encrypt.");
                return Ok(());
            }

            println!("Encrypting {} file(s)...", files.len());
            for path in &files {
                encrypt_file(path, &dst_dir, &secret)?;
            }
            println!("Done.");
        }
        Command::Decrypt { input, output } => {
            let input = input.canonicalize().context("input path not found")?;
            let dst_dir = output.unwrap_or_else(|| input.parent().unwrap_or(&input).to_path_buf());

            let secret = prompt_password("Password: ").context("failed to read password")?;

            let files = collect_files(&input, |p| {
                p.extension().and_then(|x| x.to_str()) == Some("encrypted")
            })?;

            if files.is_empty() {
                println!("nothing to decrypt.");
                return Ok(());
            }

            println!("Decrypting {} file(s)...", files.len());
            for path in &files {
                decrypt_file(path, &dst_dir, &secret)?;
            }
            println!("Done.");
        }
    }

    Ok(())
}
