use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use openremote_protocol::{FileTransferMessage, SessionPermissions};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::sanitize::resolve_confined_path;

pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;
pub const MAX_CHUNK_SIZE: u32 = 1024 * 1024;

static NEXT_TRANSFER_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum FileTransferError {
    #[error("file transfer permission denied")]
    PermissionDenied,

    #[error("unsafe file path rejected: {0}")]
    UnsafePath(String),

    #[error("transfer {0} not found")]
    NotFound(u64),

    #[error("invalid transfer offset: expected {expected}, got {actual}")]
    OffsetMismatch { expected: u64, actual: u64 },

    #[error("BLAKE3 integrity verification failed")]
    IntegrityMismatch,

    #[error("file I/O error: {0}")]
    Io(String),
}

#[derive(Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum TransferState {
    PendingOffer,
    Active,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transfer_id: u64,
    pub direction: String,
    pub relative_path: String,
    pub bytes_transferred: u64,
    pub total_bytes: u64,
    pub state: TransferState,
    pub verified: bool,
}

pub struct OutboundTransfer {
    pub transfer_id: u64,
    pub source_path: PathBuf,
    pub relative_path: String,
    pub total_bytes: u64,
    pub chunk_size: u32,
    pub digest: [u8; 32],
    pub next_offset: u64,
    pub sent_zero_chunk: bool,
    pub state: TransferState,
}

pub struct InboundTransfer {
    pub transfer_id: u64,
    pub final_path: PathBuf,
    pub part_path: PathBuf,
    pub relative_path: String,
    pub total_bytes: u64,
    pub expected_digest: [u8; 32],
    pub received_bytes: u64,
    pub state: TransferState,
}

pub struct FileTransferManager {
    download_dir: PathBuf,
    instance_salt: u64,
    outbound: HashMap<u64, OutboundTransfer>,
    inbound: HashMap<u64, InboundTransfer>,
}

impl FileTransferManager {
    pub fn new(download_dir: PathBuf) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_nanos() as u64;
        Self {
            download_dir,
            instance_salt: nanos & 0xFFFF_FFFF,
            outbound: HashMap::new(),
            inbound: HashMap::new(),
        }
    }

    pub fn set_download_dir(&mut self, dir: PathBuf) {
        self.download_dir = dir;
    }

    pub fn download_dir(&self) -> &Path {
        &self.download_dir
    }

    fn allocate_transfer_id(&self) -> u64 {
        let seq = NEXT_TRANSFER_SEQ.fetch_add(1, Ordering::Relaxed) & 0xFFFF_FFFF;
        (self.instance_salt << 32) | seq
    }

    pub fn prepare_send(
        &mut self,
        source_path: &Path,
        relative_path: String,
        perms: &SessionPermissions,
    ) -> Result<(u64, FileTransferMessage), FileTransferError> {
        if !perms.file_transfer {
            return Err(FileTransferError::PermissionDenied);
        }
        let _ = resolve_confined_path(&self.download_dir, &relative_path)?;
        let (total_bytes, digest) = compute_file_blake3(source_path)?;

        let id = self.allocate_transfer_id();
        self.outbound.insert(
            id,
            OutboundTransfer {
                transfer_id: id,
                source_path: source_path.to_path_buf(),
                relative_path: relative_path.clone(),
                total_bytes,
                chunk_size: DEFAULT_CHUNK_SIZE,
                digest,
                next_offset: 0,
                sent_zero_chunk: false,
                state: TransferState::PendingOffer,
            },
        );

        Ok((
            id,
            FileTransferMessage::Offer {
                transfer_id: id,
                relative_path,
                total_bytes,
                chunk_size: DEFAULT_CHUNK_SIZE,
                blake3_digest: digest,
            },
        ))
    }

    pub fn active_outbound_ids(&self) -> Vec<u64> {
        self.outbound
            .values()
            .filter(|tx| tx.state == TransferState::Active)
            .map(|tx| tx.transfer_id)
            .collect()
    }

    pub fn next_outbound_chunk(
        &mut self,
        transfer_id: u64,
        perms: &SessionPermissions,
    ) -> Result<Option<FileTransferMessage>, FileTransferError> {
        if !perms.file_transfer {
            return Err(FileTransferError::PermissionDenied);
        }
        let tx = self
            .outbound
            .get_mut(&transfer_id)
            .ok_or(FileTransferError::NotFound(transfer_id))?;

        if tx.state != TransferState::Active {
            return Ok(None);
        }
        if tx.total_bytes == 0 {
            if tx.sent_zero_chunk {
                return Ok(None);
            }
            tx.sent_zero_chunk = true;
            tx.state = TransferState::Completed;
            return Ok(Some(FileTransferMessage::Chunk {
                transfer_id,
                offset: 0,
                data: Vec::new(),
            }));
        }
        if tx.next_offset >= tx.total_bytes {
            return Ok(None);
        }

        let mut file =
            File::open(&tx.source_path).map_err(|e| FileTransferError::Io(e.to_string()))?;
        file.seek(SeekFrom::Start(tx.next_offset))
            .map_err(|e| FileTransferError::Io(e.to_string()))?;

        let remaining = (tx.total_bytes - tx.next_offset) as usize;
        let to_read = remaining.min(tx.chunk_size.min(MAX_CHUNK_SIZE) as usize);
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)
            .map_err(|e| FileTransferError::Io(e.to_string()))?;

        let offset = tx.next_offset;
        tx.next_offset += to_read as u64;
        if tx.next_offset >= tx.total_bytes {
            tx.state = TransferState::Completed;
        }

        Ok(Some(FileTransferMessage::Chunk {
            transfer_id,
            offset,
            data: buf,
        }))
    }

    pub fn pause_local(
        &mut self,
        transfer_id: u64,
    ) -> Result<FileTransferMessage, FileTransferError> {
        let mut matched = false;
        if let Some(tx) = self.outbound.get_mut(&transfer_id) {
            if matches!(
                tx.state,
                TransferState::Active | TransferState::PendingOffer
            ) {
                tx.state = TransferState::Paused;
            }
            matched = true;
        }
        if let Some(rx) = self.inbound.get_mut(&transfer_id) {
            if matches!(
                rx.state,
                TransferState::Active | TransferState::PendingOffer
            ) {
                rx.state = TransferState::Paused;
            }
            matched = true;
        }
        if !matched {
            return Err(FileTransferError::NotFound(transfer_id));
        }
        Ok(FileTransferMessage::Pause { transfer_id })
    }

    pub fn resume_local(
        &mut self,
        transfer_id: u64,
    ) -> Result<FileTransferMessage, FileTransferError> {
        if let Some(rx) = self.inbound.get_mut(&transfer_id) {
            if rx.state == TransferState::Paused {
                rx.state = TransferState::Active;
            }
            return Ok(FileTransferMessage::Resume {
                transfer_id,
                from_offset: rx.received_bytes,
            });
        }
        if let Some(tx) = self.outbound.get_mut(&transfer_id) {
            if tx.state == TransferState::Paused {
                tx.state = TransferState::Active;
            }
            return Ok(FileTransferMessage::Resume {
                transfer_id,
                from_offset: tx.next_offset,
            });
        }
        Err(FileTransferError::NotFound(transfer_id))
    }

    pub fn cancel_local(
        &mut self,
        transfer_id: u64,
        reason: String,
    ) -> Result<FileTransferMessage, FileTransferError> {
        let mut matched = false;
        if let Some(tx) = self.outbound.get_mut(&transfer_id) {
            tx.state = TransferState::Cancelled;
            matched = true;
        }
        if let Some(rx) = self.inbound.get_mut(&transfer_id) {
            rx.state = TransferState::Cancelled;
            let _ = fs::remove_file(&rx.part_path);
            matched = true;
        }
        if !matched {
            return Err(FileTransferError::NotFound(transfer_id));
        }
        Ok(FileTransferMessage::Cancel {
            transfer_id,
            reason,
        })
    }

    pub fn handle_message(
        &mut self,
        msg: FileTransferMessage,
        perms: &SessionPermissions,
    ) -> Result<Option<FileTransferMessage>, FileTransferError> {
        if matches!(
            msg,
            FileTransferMessage::Offer { .. } | FileTransferMessage::Chunk { .. }
        ) && !perms.file_transfer
        {
            return Err(FileTransferError::PermissionDenied);
        }

        match msg {
            FileTransferMessage::Offer {
                transfer_id,
                relative_path,
                total_bytes,
                blake3_digest,
                ..
            } => {
                let final_path = resolve_confined_path(&self.download_dir, &relative_path)?;
                if let Some(parent) = final_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| FileTransferError::Io(e.to_string()))?;
                }
                let part_path = PathBuf::from(format!("{}.part", final_path.display()));
                let existing = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
                let resume_from = existing.min(total_bytes);

                let file = OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(resume_from == 0)
                    .open(&part_path)
                    .map_err(|e| FileTransferError::Io(e.to_string()))?;
                file.set_len(resume_from)
                    .map_err(|e| FileTransferError::Io(e.to_string()))?;

                self.inbound.insert(
                    transfer_id,
                    InboundTransfer {
                        transfer_id,
                        final_path,
                        part_path,
                        relative_path,
                        total_bytes,
                        expected_digest: blake3_digest,
                        received_bytes: resume_from,
                        state: TransferState::Active,
                    },
                );

                Ok(Some(FileTransferMessage::Accept {
                    transfer_id,
                    resume_from_offset: resume_from,
                }))
            }
            FileTransferMessage::Accept {
                transfer_id,
                resume_from_offset,
            } => {
                let tx = self
                    .outbound
                    .get_mut(&transfer_id)
                    .ok_or(FileTransferError::NotFound(transfer_id))?;
                tx.next_offset = resume_from_offset.min(tx.total_bytes);
                tx.state = TransferState::Active;
                Ok(None)
            }
            FileTransferMessage::Chunk {
                transfer_id,
                offset,
                data,
            } => {
                let rx = self
                    .inbound
                    .get_mut(&transfer_id)
                    .ok_or(FileTransferError::NotFound(transfer_id))?;
                if rx.state == TransferState::Paused || rx.state == TransferState::Cancelled {
                    return Ok(None);
                }
                if offset != rx.received_bytes {
                    return Err(FileTransferError::OffsetMismatch {
                        expected: rx.received_bytes,
                        actual: offset,
                    });
                }

                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&rx.part_path)
                    .map_err(|e| FileTransferError::Io(e.to_string()))?;
                file.write_all(&data)
                    .map_err(|e| FileTransferError::Io(e.to_string()))?;
                rx.received_bytes += data.len() as u64;

                if rx.received_bytes >= rx.total_bytes {
                    let (_, actual_digest) = compute_file_blake3(&rx.part_path)?;
                    if actual_digest != rx.expected_digest {
                        rx.state = TransferState::Failed;
                        let _ = fs::remove_file(&rx.part_path);
                        return Err(FileTransferError::IntegrityMismatch);
                    }
                    if rx.final_path.exists() {
                        let _ = fs::remove_file(&rx.final_path);
                    }
                    fs::rename(&rx.part_path, &rx.final_path)
                        .map_err(|e| FileTransferError::Io(e.to_string()))?;
                    rx.state = TransferState::Completed;
                    Ok(Some(FileTransferMessage::Complete {
                        transfer_id,
                        verified: true,
                    }))
                } else {
                    Ok(Some(FileTransferMessage::Ack {
                        transfer_id,
                        acked_offset: rx.received_bytes,
                    }))
                }
            }
            FileTransferMessage::Pause { transfer_id } => {
                if let Some(tx) = self.outbound.get_mut(&transfer_id) {
                    tx.state = TransferState::Paused;
                }
                if let Some(rx) = self.inbound.get_mut(&transfer_id) {
                    rx.state = TransferState::Paused;
                }
                Ok(None)
            }
            FileTransferMessage::Resume {
                transfer_id,
                from_offset,
            } => {
                if let Some(tx) = self.outbound.get_mut(&transfer_id) {
                    tx.next_offset = from_offset.min(tx.total_bytes);
                    tx.state = TransferState::Active;
                }
                if let Some(rx) = self.inbound.get_mut(&transfer_id) {
                    rx.state = TransferState::Active;
                }
                Ok(None)
            }
            FileTransferMessage::Cancel { transfer_id, .. } => {
                if let Some(tx) = self.outbound.get_mut(&transfer_id) {
                    tx.state = TransferState::Cancelled;
                }
                if let Some(rx) = self.inbound.get_mut(&transfer_id) {
                    rx.state = TransferState::Cancelled;
                    let _ = fs::remove_file(&rx.part_path);
                }
                Ok(None)
            }
            FileTransferMessage::Complete {
                transfer_id,
                verified,
            } => {
                if let Some(tx) = self.outbound.get_mut(&transfer_id) {
                    tx.state = if verified {
                        TransferState::Completed
                    } else {
                        TransferState::Failed
                    };
                }
                Ok(None)
            }
            FileTransferMessage::Ack { .. } => Ok(None),
        }
    }

    pub fn progress_list(&self) -> Vec<TransferProgress> {
        let mut out = Vec::new();
        for tx in self.outbound.values() {
            out.push(TransferProgress {
                transfer_id: tx.transfer_id,
                direction: "outbound".into(),
                relative_path: tx.relative_path.clone(),
                bytes_transferred: tx.next_offset,
                total_bytes: tx.total_bytes,
                state: tx.state,
                verified: tx.state == TransferState::Completed,
            });
        }
        for rx in self.inbound.values() {
            out.push(TransferProgress {
                transfer_id: rx.transfer_id,
                direction: "inbound".into(),
                relative_path: rx.relative_path.clone(),
                bytes_transferred: rx.received_bytes,
                total_bytes: rx.total_bytes,
                state: rx.state,
                verified: rx.state == TransferState::Completed,
            });
        }
        out.sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
        out
    }
}

pub fn compute_file_blake3(path: &Path) -> Result<(u64, [u8; 32]), FileTransferError> {
    let mut file = File::open(path).map_err(|e| FileTransferError::Io(e.to_string()))?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| FileTransferError::Io(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, *hasher.finalize().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sanitize::collect_folder_entries;

    fn temp_pair(tag: &str) -> (PathBuf, PathBuf) {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let src_dir = std::env::temp_dir().join(format!("or_ft_src_{tag}_{nonce}"));
        let dst_dir = std::env::temp_dir().join(format!("or_ft_dst_{tag}_{nonce}"));
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        (src_dir, dst_dir)
    }

    #[test]
    fn chunked_transfer_supports_pause_resume_and_blake3_verification() {
        let (src_dir, dst_dir) = temp_pair("pause_resume");

        let src_file = src_dir.join("payload.bin");
        let payload: Vec<u8> = (0..180_000).map(|i| (i % 251) as u8).collect();
        fs::write(&src_file, &payload).unwrap();

        let perms = SessionPermissions::full_control();
        let mut sender = FileTransferManager::new(src_dir.clone());
        let mut receiver = FileTransferManager::new(dst_dir.clone());

        let (id, offer) = sender
            .prepare_send(&src_file, "docs/payload.bin".into(), &perms)
            .unwrap();
        let accept = receiver.handle_message(offer, &perms).unwrap().unwrap();
        sender.handle_message(accept, &perms).unwrap();

        let chunk1 = sender.next_outbound_chunk(id, &perms).unwrap().unwrap();
        let ack1 = receiver.handle_message(chunk1, &perms).unwrap().unwrap();
        assert!(matches!(ack1, FileTransferMessage::Ack { .. }));

        let pause_msg = sender.pause_local(id).unwrap();
        receiver.handle_message(pause_msg, &perms).unwrap();
        assert!(sender.next_outbound_chunk(id, &perms).unwrap().is_none());

        let resume_msg = receiver.resume_local(id).unwrap();
        sender.handle_message(resume_msg, &perms).unwrap();

        let mut completed = false;
        while let Some(chunk) = sender.next_outbound_chunk(id, &perms).unwrap() {
            if let Some(reply) = receiver.handle_message(chunk, &perms).unwrap() {
                if let FileTransferMessage::Complete { verified, .. } = reply {
                    assert!(verified);
                    completed = true;
                }
                sender.handle_message(reply, &perms).unwrap();
            }
        }
        assert!(completed);
        assert_eq!(fs::read(dst_dir.join("docs/payload.bin")).unwrap(), payload);
        assert!(sender.progress_list()[0].verified);

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn empty_file_and_cancel_cleanup_work() {
        let (src_dir, dst_dir) = temp_pair("empty_cancel");
        let empty = src_dir.join("empty.txt");
        fs::write(&empty, b"").unwrap();
        let big = src_dir.join("big.bin");
        fs::write(&big, vec![42u8; 90_000]).unwrap();

        let perms = SessionPermissions::full_control();
        let mut sender = FileTransferManager::new(src_dir.clone());
        let mut receiver = FileTransferManager::new(dst_dir.clone());

        // 0-byte empty file completes cleanly.
        let (empty_id, offer_empty) = sender
            .prepare_send(&empty, "empty.txt".into(), &perms)
            .unwrap();
        let accept_empty = receiver
            .handle_message(offer_empty, &perms)
            .unwrap()
            .unwrap();
        sender.handle_message(accept_empty, &perms).unwrap();
        let zero_chunk = sender
            .next_outbound_chunk(empty_id, &perms)
            .unwrap()
            .unwrap();
        let comp = receiver
            .handle_message(zero_chunk, &perms)
            .unwrap()
            .unwrap();
        assert!(matches!(
            comp,
            FileTransferMessage::Complete { verified: true, .. }
        ));
        assert_eq!(fs::read(dst_dir.join("empty.txt")).unwrap(), b"");

        // Cancel deletes transient .part file.
        let (big_id, offer_big) = sender.prepare_send(&big, "big.bin".into(), &perms).unwrap();
        let accept_big = receiver.handle_message(offer_big, &perms).unwrap().unwrap();
        sender.handle_message(accept_big, &perms).unwrap();
        let c1 = sender.next_outbound_chunk(big_id, &perms).unwrap().unwrap();
        receiver.handle_message(c1, &perms).unwrap();
        assert!(dst_dir.join("big.bin.part").exists());

        let cancel_msg = receiver
            .cancel_local(big_id, "User cancelled".into())
            .unwrap();
        sender.handle_message(cancel_msg, &perms).unwrap();
        assert!(!dst_dir.join("big.bin.part").exists());
        assert!(!dst_dir.join("big.bin").exists());

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn tampered_chunk_and_denied_permission_fail() {
        let (src_dir, dst_dir) = temp_pair("tamper_perm");
        let f = src_dir.join("secret.dat");
        fs::write(&f, b"hello openremote").unwrap();

        let denied = SessionPermissions::view_only();
        let allowed = SessionPermissions::full_control();
        let mut sender = FileTransferManager::new(src_dir.clone());
        let mut receiver = FileTransferManager::new(dst_dir.clone());

        assert!(matches!(
            sender.prepare_send(&f, "secret.dat".into(), &denied),
            Err(FileTransferError::PermissionDenied)
        ));

        let (id, offer) = sender
            .prepare_send(&f, "secret.dat".into(), &allowed)
            .unwrap();
        let acc = receiver.handle_message(offer, &allowed).unwrap().unwrap();
        sender.handle_message(acc, &allowed).unwrap();
        let mut chunk = sender.next_outbound_chunk(id, &allowed).unwrap().unwrap();
        if let FileTransferMessage::Chunk { ref mut data, .. } = chunk {
            data[0] ^= 0xFF;
        }
        assert!(matches!(
            receiver.handle_message(chunk, &allowed),
            Err(FileTransferError::IntegrityMismatch)
        ));
        assert!(!dst_dir.join("secret.dat").exists());
        assert!(!dst_dir.join("secret.dat.part").exists());

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn folder_collection_preserves_nested_tree() {
        let (src_dir, dst_dir) = temp_pair("folder_tree");
        let bundle = src_dir.join("bundle");
        fs::create_dir_all(bundle.join("nested")).unwrap();
        fs::write(bundle.join("a.txt"), b"alpha").unwrap();
        fs::write(bundle.join("nested").join("b.txt"), b"beta").unwrap();

        let entries = collect_folder_entries(&bundle).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].relative_posix_path, "bundle/a.txt");
        assert_eq!(entries[1].relative_posix_path, "bundle/nested/b.txt");

        let perms = SessionPermissions::full_control();
        let mut sender = FileTransferManager::new(src_dir.clone());
        let mut receiver = FileTransferManager::new(dst_dir.clone());
        for entry in entries {
            let (id, offer) = sender
                .prepare_send(&entry.absolute_path, entry.relative_posix_path, &perms)
                .unwrap();
            let acc = receiver.handle_message(offer, &perms).unwrap().unwrap();
            sender.handle_message(acc, &perms).unwrap();
            while let Some(c) = sender.next_outbound_chunk(id, &perms).unwrap() {
                receiver.handle_message(c, &perms).unwrap();
            }
        }
        assert_eq!(fs::read(dst_dir.join("bundle/a.txt")).unwrap(), b"alpha");
        assert_eq!(
            fs::read(dst_dir.join("bundle/nested/b.txt")).unwrap(),
            b"beta"
        );

        let _ = fs::remove_dir_all(&src_dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }
}
