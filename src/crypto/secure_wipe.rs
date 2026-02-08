//! Secure file wiping — overwrite file contents before deletion.
//!
//! Implements a multi-pass overwrite strategy to resist data recovery:
//! 1. Pass 1: All zeros
//! 2. Pass 2: All ones (0xFF)
//! 3. Pass 3: Cryptographically random data
//! 4. Truncate to zero length
//! 5. Delete the file
//!
//! Note: On modern SSDs with wear-leveling, physical recovery is unlikely
//! after a single overwrite. Multiple passes provide defense-in-depth.

use rand::rngs::OsRng;
use rand::RngCore;
use std::fs::{self, OpenOptions};
use std::io::Write;

/// Number of overwrite passes.
const WIPE_PASSES: usize = 3;

/// Securely wipe a file: overwrite contents with multiple patterns, then delete.
pub fn secure_wipe(path: &str) -> Result<(), String> {
    let metadata = fs::metadata(path).map_err(|e| format!("Cannot access '{}': {e}", path))?;

    if !metadata.is_file() {
        return Err(format!("'{}' is not a regular file", path));
    }

    let file_len = metadata.len() as usize;

    if file_len == 0 {
        // Empty file — just delete
        fs::remove_file(path).map_err(|e| format!("Failed to delete '{}': {e}", path))?;
        return Ok(());
    }

    let mut file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|e| format!("Cannot open '{}' for writing: {e}", path))?;

    // Pass 1: zeros
    overwrite_pattern(&mut file, file_len, 0x00)?;

    // Pass 2: ones
    overwrite_pattern(&mut file, file_len, 0xFF)?;

    // Pass 3: random
    overwrite_random(&mut file, file_len)?;

    // Sync to disk
    file.flush()
        .map_err(|e| format!("Failed to flush '{}': {e}", path))?;
    file.sync_all()
        .map_err(|e| format!("Failed to sync '{}': {e}", path))?;

    // Truncate
    file.set_len(0)
        .map_err(|e| format!("Failed to truncate '{}': {e}", path))?;

    drop(file);

    // Delete the file
    fs::remove_file(path).map_err(|e| format!("Failed to delete '{}': {e}", path))?;

    Ok(())
}

fn overwrite_pattern(file: &mut fs::File, len: usize, byte: u8) -> Result<(), String> {
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|e| format!("Seek failed: {e}"))?;

    let chunk_size = 64 * 1024; // 64 KB chunks
    let pattern = vec![byte; chunk_size];
    let mut remaining = len;

    while remaining > 0 {
        let to_write = remaining.min(chunk_size);
        file.write_all(&pattern[..to_write])
            .map_err(|e| format!("Write failed: {e}"))?;
        remaining -= to_write;
    }

    file.flush().map_err(|e| format!("Flush failed: {e}"))?;
    Ok(())
}

fn overwrite_random(file: &mut fs::File, len: usize) -> Result<(), String> {
    use std::io::Seek;
    file.seek(std::io::SeekFrom::Start(0))
        .map_err(|e| format!("Seek failed: {e}"))?;

    let chunk_size = 64 * 1024;
    let mut buf = vec![0u8; chunk_size];
    let mut remaining = len;

    while remaining > 0 {
        let to_write = remaining.min(chunk_size);
        OsRng.fill_bytes(&mut buf[..to_write]);
        file.write_all(&buf[..to_write])
            .map_err(|e| format!("Write failed: {e}"))?;
        remaining -= to_write;
    }

    file.flush().map_err(|e| format!("Flush failed: {e}"))?;
    Ok(())
}

/// Get the number of wipe passes used for display purposes.
pub fn wipe_passes() -> usize {
    WIPE_PASSES
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn wipe_removes_file() {
        let mut tmp = NamedTempFile::new().unwrap();
        tmp.write_all(b"sensitive secret data!").unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        tmp.persist(&path).unwrap();

        assert!(std::path::Path::new(&path).exists());
        secure_wipe(&path).unwrap();
        assert!(!std::path::Path::new(&path).exists());
    }

    #[test]
    fn wipe_empty_file() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        tmp.persist(&path).unwrap();

        secure_wipe(&path).unwrap();
        assert!(!std::path::Path::new(&path).exists());
    }

    #[test]
    fn wipe_nonexistent_file() {
        assert!(secure_wipe("/tmp/nonexistent_qc_test_file_12345").is_err());
    }

    #[test]
    fn wipe_large_file() {
        let mut tmp = NamedTempFile::new().unwrap();
        let data = vec![0xABu8; 256 * 1024]; // 256 KB
        tmp.write_all(&data).unwrap();
        let path = tmp.path().to_str().unwrap().to_string();
        tmp.persist(&path).unwrap();

        secure_wipe(&path).unwrap();
        assert!(!std::path::Path::new(&path).exists());
    }
}
