use std::time::Duration;

use crate::monitors::MonitorDescriptor;

#[derive(Clone, Debug)]
pub struct CapturedFrame {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
    pub backend_name: &'static str,
}

#[cfg(windows)]
pub struct DxgiDesktopDuplicator {
    device: windows::Win32::Graphics::Direct3D11::ID3D11Device,
    context: windows::Win32::Graphics::Direct3D11::ID3D11DeviceContext,
    duplication: windows::Win32::Graphics::Dxgi::IDXGIOutputDuplication,
    staging: Option<windows::Win32::Graphics::Direct3D11::ID3D11Texture2D>,
    width: u32,
    height: u32,
}

#[cfg(windows)]
impl DxgiDesktopDuplicator {
    pub fn try_new(monitor_index: u32) -> Result<Self, String> {
        use windows::core::Interface;
        use windows::Win32::Foundation::HMODULE;
        use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_HARDWARE;
        use windows::Win32::Graphics::Direct3D11::{
            D3D11CreateDevice, ID3D11Device, ID3D11DeviceContext, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            D3D11_SDK_VERSION,
        };
        use windows::Win32::Graphics::Dxgi::{IDXGIDevice, IDXGIOutput1};

        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;

        // SAFETY: Output pointers are valid stack locals for D3D11 device creation.
        unsafe {
            D3D11CreateDevice(
                None,
                D3D_DRIVER_TYPE_HARDWARE,
                HMODULE::default(),
                D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                None,
                D3D11_SDK_VERSION,
                Some(&mut device),
                None,
                Some(&mut context),
            )
            .map_err(|e| format!("D3D11CreateDevice: {e}"))?;
        }

        let device = device.ok_or_else(|| "D3D11 device was null".to_string())?;
        let context = context.ok_or_else(|| "D3D11 context was null".to_string())?;
        let dxgi_device: IDXGIDevice = device
            .cast()
            .map_err(|e| format!("IDXGIDevice cast: {e}"))?;

        // SAFETY: COM calls traverse adapter/output hierarchy on a valid D3D11 device.
        unsafe {
            let adapter = dxgi_device
                .GetAdapter()
                .map_err(|e| format!("GetAdapter: {e}"))?;
            let output = adapter
                .EnumOutputs(monitor_index)
                .map_err(|e| format!("EnumOutputs({monitor_index}): {e}"))?;
            let desc = output.GetDesc().map_err(|e| format!("GetDesc: {e}"))?;
            let output1: IDXGIOutput1 = output
                .cast()
                .map_err(|e| format!("IDXGIOutput1 cast: {e}"))?;
            let duplication = output1
                .DuplicateOutput(&device)
                .map_err(|e| format!("DuplicateOutput: {e}"))?;

            let rect = desc.DesktopCoordinates;
            Ok(Self {
                device,
                context,
                duplication,
                staging: None,
                width: (rect.right - rect.left).max(1) as u32,
                height: (rect.bottom - rect.top).max(1) as u32,
            })
        }
    }

    pub fn acquire_frame(&mut self, timeout_ms: u32) -> Result<Option<CapturedFrame>, String> {
        use windows::core::Interface;
        use windows::Win32::Graphics::Direct3D11::{
            ID3D11Texture2D, D3D11_CPU_ACCESS_READ, D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_READ,
            D3D11_TEXTURE2D_DESC, D3D11_USAGE_STAGING,
        };
        use windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC;
        use windows::Win32::Graphics::Dxgi::{
            IDXGIOutputDuplication, IDXGIResource, DXGI_ERROR_WAIT_TIMEOUT, DXGI_OUTDUPL_FRAME_INFO,
        };

        struct FrameGuard<'a>(&'a IDXGIOutputDuplication);
        impl Drop for FrameGuard<'_> {
            fn drop(&mut self) {
                // SAFETY: Dropped only after AcquireNextFrame returned Ok(()).
                unsafe {
                    let _ = self.0.ReleaseFrame();
                }
            }
        }

        let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
        let mut resource: Option<IDXGIResource> = None;

        // SAFETY: AcquireNextFrame fills stack info/resource or returns WAIT_TIMEOUT.
        unsafe {
            if let Err(e) = self
                .duplication
                .AcquireNextFrame(timeout_ms, &mut info, &mut resource)
            {
                if e.code() == DXGI_ERROR_WAIT_TIMEOUT {
                    return Ok(None);
                }
                return Err(format!("AcquireNextFrame: {e}"));
            }
        }
        let _guard = FrameGuard(&self.duplication);

        let resource = match resource {
            Some(r) => r,
            None => return Ok(None),
        };
        let tex: ID3D11Texture2D = resource
            .cast()
            .map_err(|e| format!("desktop resource cast: {e}"))?;

        let mut desc = D3D11_TEXTURE2D_DESC::default();
        // SAFETY: GetDesc reads immutable descriptor of acquired frame texture.
        unsafe {
            tex.GetDesc(&mut desc);
        }

        if desc.Width != self.width || desc.Height != self.height || self.staging.is_none() {
            let staging_desc = D3D11_TEXTURE2D_DESC {
                Width: desc.Width,
                Height: desc.Height,
                MipLevels: 1,
                ArraySize: 1,
                Format: desc.Format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging = None;
            // SAFETY: Creates staging texture sized cleanly to `desc`.
            unsafe {
                self.device
                    .CreateTexture2D(&staging_desc, None, Some(&mut staging))
                    .map_err(|e| format!("CreateTexture2D: {e}"))?;
            }
            self.staging = staging;
            self.width = desc.Width;
            self.height = desc.Height;
        }

        let staging = self
            .staging
            .as_ref()
            .ok_or_else(|| "missing staging texture".to_string())?;
        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();

        // SAFETY: Copies acquired GPU surface into readable staging texture and reads tightly packed
        // BGRA scanlines before immediately unmapping.
        unsafe {
            self.context.CopyResource(staging, &tex);
            self.context
                .Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped))
                .map_err(|e| format!("Map staging texture: {e}"))?;

            let w = self.width as usize;
            let h = self.height as usize;
            let row_bytes = w * 4;
            let pitch = mapped.RowPitch as usize;
            let mut bgra = vec![0u8; row_bytes * h];
            let src_ptr = mapped.pData as *const u8;
            if !src_ptr.is_null() && pitch >= row_bytes {
                for y in 0..h {
                    let src = std::slice::from_raw_parts(src_ptr.add(y * pitch), row_bytes);
                    bgra[y * row_bytes..(y + 1) * row_bytes].copy_from_slice(src);
                }
            }
            self.context.Unmap(staging, 0);
            Ok(Some(CapturedFrame {
                width: self.width,
                height: self.height,
                bgra,
                backend_name: "DXGI Desktop Duplication",
            }))
        }
    }
}

#[cfg(windows)]
pub fn capture_monitor_gdi(monitor: &MonitorDescriptor) -> Result<CapturedFrame, String> {
    use std::mem::size_of;
    use windows::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, CAPTUREBLT,
        DIB_RGB_COLORS, HGDIOBJ, SRCCOPY,
    };

    let w = monitor.width.max(1);
    let h = monitor.height.max(1);

    // SAFETY: Standard Win32 GDI screen capture; every acquired DC and bitmap is released cleanly.
    unsafe {
        let hdc_screen = GetDC(None);
        if hdc_screen.is_invalid() {
            return Err("GetDC(screen) failed".into());
        }
        let hdc_mem = CreateCompatibleDC(Some(hdc_screen));
        if hdc_mem.is_invalid() {
            let _ = ReleaseDC(None, hdc_screen);
            return Err("CreateCompatibleDC failed".into());
        }
        let hbmp = CreateCompatibleBitmap(hdc_screen, w, h);
        if hbmp.is_invalid() {
            let _ = DeleteDC(hdc_mem);
            let _ = ReleaseDC(None, hdc_screen);
            return Err("CreateCompatibleBitmap failed".into());
        }
        let old = SelectObject(hdc_mem, HGDIOBJ(hbmp.0));
        let blt = BitBlt(
            hdc_mem,
            0,
            0,
            w,
            h,
            Some(hdc_screen),
            monitor.left,
            monitor.top,
            SRCCOPY | CAPTUREBLT,
        );
        if blt.is_err() {
            SelectObject(hdc_mem, old);
            let _ = DeleteObject(HGDIOBJ(hbmp.0));
            let _ = DeleteDC(hdc_mem);
            let _ = ReleaseDC(None, hdc_screen);
            return Err("BitBlt failed".into());
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [Default::default()],
        };
        let mut buf = vec![0u8; (w as usize) * (h as usize) * 4];
        let lines = GetDIBits(
            hdc_mem,
            hbmp,
            0,
            h as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut bmi,
            DIB_RGB_COLORS,
        );
        SelectObject(hdc_mem, old);
        let _ = DeleteObject(HGDIOBJ(hbmp.0));
        let _ = DeleteDC(hdc_mem);
        let _ = ReleaseDC(None, hdc_screen);

        if lines == 0 {
            return Err("GetDIBits returned 0 scanlines".into());
        }
        Ok(CapturedFrame {
            width: w as u32,
            height: h as u32,
            bgra: buf,
            backend_name: "GDI Screen Capture Fallback",
        })
    }
}

pub struct WindowsScreenCapturer {
    monitor: MonitorDescriptor,
    #[cfg(windows)]
    dxgi: Option<DxgiDesktopDuplicator>,
    dxgi_attempted: bool,
}

impl WindowsScreenCapturer {
    pub fn new(monitor: MonitorDescriptor) -> Self {
        Self {
            monitor,
            #[cfg(windows)]
            dxgi: None,
            dxgi_attempted: false,
        }
    }

    pub fn select_monitor(&mut self, monitor: MonitorDescriptor) {
        if self.monitor.id != monitor.id {
            self.monitor = monitor;
            #[cfg(windows)]
            {
                self.dxgi = None;
            }
            self.dxgi_attempted = false;
        }
    }

    pub fn capture_next(&mut self, timeout: Duration) -> Result<Option<CapturedFrame>, String> {
        #[cfg(windows)]
        {
            if !self.dxgi_attempted {
                self.dxgi_attempted = true;
                if let Ok(duplicator) = DxgiDesktopDuplicator::try_new(self.monitor.id) {
                    self.dxgi = Some(duplicator);
                }
            }
            if let Some(dxgi) = self.dxgi.as_mut() {
                match dxgi.acquire_frame(timeout.as_millis().min(200) as u32) {
                    Ok(Some(frame)) => return Ok(Some(frame)),
                    Ok(None) => return Ok(None),
                    Err(_) => {
                        self.dxgi = None;
                    }
                }
            }
            capture_monitor_gdi(&self.monitor).map(Some)
        }
        #[cfg(not(windows))]
        {
            let _ = timeout;
            Err("Windows screen capture is unavailable on non-Windows targets".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::monitors::enumerate_monitors;

    #[test]
    fn captures_real_frame_via_dxgi_or_gdi_fallback() {
        let monitors = enumerate_monitors();
        let mut cap = WindowsScreenCapturer::new(monitors[0].clone());
        let frame = cap.capture_next(Duration::from_millis(80));
        if cfg!(windows) {
            let captured = frame.expect("Windows CI runner must support DXGI or GDI capture");
            if let Some(f) = captured {
                assert_eq!(f.bgra.len(), (f.width as usize) * (f.height as usize) * 4);
            }
        }
    }
}
