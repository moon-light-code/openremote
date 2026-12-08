use serde::{Deserialize, Serialize};
#[cfg(windows)]
use windows::core::BOOL;
#[cfg(windows)]
use windows::Win32::Foundation::{LPARAM, RECT};
#[cfg(windows)]
use windows::Win32::Graphics::Gdi::{
    EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORENUMPROC, MONITORINFO,
    MONITORINFOEXW,
};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{
    GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN,
};

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct MonitorDescriptor {
    pub id: u32,
    pub name: String,
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
    pub primary: bool,
}

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct VirtualDesktopBounds {
    pub left: i32,
    pub top: i32,
    pub width: i32,
    pub height: i32,
}

#[cfg(windows)]
pub fn virtual_desktop_bounds() -> VirtualDesktopBounds {
    // SAFETY: GetSystemMetrics with standard virtual-screen constants has no pointer arguments.
    unsafe {
        VirtualDesktopBounds {
            left: GetSystemMetrics(SM_XVIRTUALSCREEN),
            top: GetSystemMetrics(SM_YVIRTUALSCREEN),
            width: GetSystemMetrics(SM_CXVIRTUALSCREEN).max(1),
            height: GetSystemMetrics(SM_CYVIRTUALSCREEN).max(1),
        }
    }
}

#[cfg(not(windows))]
pub fn virtual_desktop_bounds() -> VirtualDesktopBounds {
    VirtualDesktopBounds {
        left: 0,
        top: 0,
        width: 1920,
        height: 1080,
    }
}

#[cfg(windows)]
pub fn enumerate_monitors() -> Vec<MonitorDescriptor> {
    let mut monitors: Vec<MonitorDescriptor> = Vec::new();
    let ptr = &mut monitors as *mut Vec<MonitorDescriptor> as isize;
    let cb: MONITORENUMPROC = Some(enum_monitor_proc);
    // SAFETY: EnumDisplayMonitors invokes enum_monitor_proc synchronously on this thread while
    // `monitors` remains exclusively borrowed and pinned on the stack.
    unsafe {
        let _ = EnumDisplayMonitors(None, None, cb, LPARAM(ptr));
    }
    if monitors.is_empty() {
        let bounds = virtual_desktop_bounds();
        monitors.push(MonitorDescriptor {
            id: 0,
            name: "Primary Display".into(),
            left: bounds.left,
            top: bounds.top,
            width: bounds.width,
            height: bounds.height,
            primary: true,
        });
    }
    monitors
}

#[cfg(not(windows))]
pub fn enumerate_monitors() -> Vec<MonitorDescriptor> {
    vec![MonitorDescriptor {
        id: 0,
        name: "Primary Display".into(),
        left: 0,
        top: 0,
        width: 1920,
        height: 1080,
        primary: true,
    }]
}

#[cfg(windows)]
unsafe extern "system" fn enum_monitor_proc(
    hmon: HMONITOR,
    _hdc: HDC,
    _rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let list = &mut *(lparam.0 as *mut Vec<MonitorDescriptor>);
    let mut info = MONITORINFOEXW::default();
    info.monitorInfo.cbSize = std::mem::size_of::<MONITORINFOEXW>() as u32;
    if GetMonitorInfoW(hmon, &mut info as *mut MONITORINFOEXW as *mut MONITORINFO).as_bool() {
        let rc = info.monitorInfo.rcMonitor;
        let len = info
            .szDevice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.szDevice.len());
        let raw_name = String::from_utf16_lossy(&info.szDevice[..len]);
        let primary = (info.monitorInfo.dwFlags & 1) != 0;
        let id = list.len() as u32;
        list.push(MonitorDescriptor {
            id,
            name: if raw_name.is_empty() {
                format!("Display {}", id + 1)
            } else {
                raw_name
            },
            left: rc.left,
            top: rc.top,
            width: (rc.right - rc.left).max(1),
            height: (rc.bottom - rc.top).max(1),
            primary,
        });
    }
    BOOL(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enumerates_at_least_one_monitor_with_valid_dimensions() {
        let list = enumerate_monitors();
        assert!(!list.is_empty());
        assert!(list[0].width > 0 && list[0].height > 0);
    }
}
