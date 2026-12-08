//! Chunked E2EE file & folder transfer engine with pause/resume,
//! cancellation, directory traversal sanitization, and BLAKE3 verification.

pub mod manager;
pub mod sanitize;

pub use manager::{
    FileTransferError, FileTransferManager, InboundTransfer, OutboundTransfer, TransferProgress,
    TransferState, DEFAULT_CHUNK_SIZE,
};
pub use sanitize::{collect_folder_entries, resolve_confined_path, FolderEntry};
