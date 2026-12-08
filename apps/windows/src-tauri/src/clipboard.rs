use openremote_protocol::SessionPermissions;

#[cfg(windows)]
pub fn read_clipboard_text(perms: &SessionPermissions) -> Result<Option<String>, String> {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows::Win32::System::Memory::{GlobalLock, GlobalUnlock};

    if !perms.clipboard_sync {
        return Err("clipboard permission is disabled".into());
    }

    const CF_UNICODETEXT: u32 = 13;

    // SAFETY: Win32 clipboard sequence opens, locks CF_UNICODETEXT HGLOBAL, copies UTF-16
    // string before releasing lock and closing clipboard handle.
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT).is_err() {
            return Ok(None);
        }
        OpenClipboard(None).map_err(|e| format!("OpenClipboard failed: {e}"))?;
        struct ClipboardGuard;
        impl Drop for ClipboardGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseClipboard();
                }
            }
        }
        let _guard = ClipboardGuard;

        let handle: HANDLE =
            GetClipboardData(CF_UNICODETEXT).map_err(|e| format!("GetClipboardData: {e}"))?;
        let hglobal = HGLOBAL(handle.0);
        let ptr = GlobalLock(hglobal) as *const u16;
        if ptr.is_null() {
            return Ok(None);
        }

        let mut len = 0usize;
        while *ptr.add(len) != 0 && len < 1_048_576 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(ptr, len);
        let text = String::from_utf16_lossy(slice);
        let _ = GlobalUnlock(hglobal);
        Ok(Some(text))
    }
}

#[cfg(windows)]
pub fn write_clipboard_text(text: &str, perms: &SessionPermissions) -> Result<(), String> {
    use windows::Win32::Foundation::{HANDLE, HGLOBAL};
    use windows::Win32::System::DataExchange::{
        CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
    };
    use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};

    if !perms.clipboard_sync {
        return Err("clipboard permission is disabled".into());
    }

    const CF_UNICODETEXT: u32 = 13;

    let mut utf16: Vec<u16> = text.encode_utf16().collect();
    utf16.push(0);
    let byte_len = utf16.len() * std::mem::size_of::<u16>();

    // SAFETY: Allocates movable HGLOBAL owned by the OS clipboard once SetClipboardData succeeds.
    unsafe {
        OpenClipboard(None).map_err(|e| format!("OpenClipboard failed: {e}"))?;
        struct ClipboardGuard;
        impl Drop for ClipboardGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseClipboard();
                }
            }
        }
        let _guard = ClipboardGuard;

        EmptyClipboard().map_err(|e| format!("EmptyClipboard failed: {e}"))?;
        let hglobal: HGLOBAL =
            GlobalAlloc(GMEM_MOVEABLE, byte_len).map_err(|e| format!("GlobalAlloc failed: {e}"))?;
        let dst = GlobalLock(hglobal) as *mut u16;
        if dst.is_null() {
            return Err("GlobalLock failed".into());
        }
        std::ptr::copy_nonoverlapping(utf16.as_ptr(), dst, utf16.len());
        let _ = GlobalUnlock(hglobal);

        SetClipboardData(CF_UNICODETEXT, Some(HANDLE(hglobal.0)))
            .map_err(|e| format!("SetClipboardData failed: {e}"))?;
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn read_clipboard_text(_perms: &SessionPermissions) -> Result<Option<String>, String> {
    Ok(None)
}

#[cfg(not(windows))]
pub fn write_clipboard_text(_text: &str, _perms: &SessionPermissions) -> Result<(), String> {
    Err("clipboard write only supported on Windows".into())
}
