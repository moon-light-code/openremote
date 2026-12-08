use openremote_protocol::{InputEvent, KeyModifiers, MouseButton, SessionPermissions};

use crate::monitors::{enumerate_monitors, virtual_desktop_bounds, MonitorDescriptor};

/// Maps normalized coordinates on a specific monitor `(0.0..=1.0)` into
/// Windows virtual-screen SendInput normalized space `(0..=65535)`.
pub fn map_monitor_to_virtual_absolute(
    x_norm: f32,
    y_norm: f32,
    monitor: &MonitorDescriptor,
    vdesktop_left: i32,
    vdesktop_top: i32,
    vdesktop_width: i32,
    vdesktop_height: i32,
) -> (i32, i32) {
    let clamped_x = x_norm.clamp(0.0, 1.0);
    let clamped_y = y_norm.clamp(0.0, 1.0);
    let px_x = monitor.left as f64 + clamped_x as f64 * (monitor.width.max(1) - 1) as f64;
    let px_y = monitor.top as f64 + clamped_y as f64 * (monitor.height.max(1) - 1) as f64;

    let norm_x = ((px_x - vdesktop_left as f64) * 65535.0) / (vdesktop_width.max(1) as f64);
    let norm_y = ((px_y - vdesktop_top as f64) * 65535.0) / (vdesktop_height.max(1) as f64);
    (
        norm_x.round().clamp(0.0, 65535.0) as i32,
        norm_y.round().clamp(0.0, 65535.0) as i32,
    )
}

#[cfg(windows)]
pub fn inject_input_event(event: &InputEvent, perms: &SessionPermissions) -> Result<(), String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_KEYUP,
        KEYEVENTF_SCANCODE, KEYEVENTF_UNICODE, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL,
        MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP,
        MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK,
        MOUSEEVENTF_WHEEL, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_SHIFT,
    };

    let mut inputs: Vec<INPUT> = Vec::new();

    match event {
        InputEvent::MouseMove {
            x_norm,
            y_norm,
            monitor_id,
        } => {
            if !perms.remote_input {
                return Err("remote input permission not granted".into());
            }
            let monitors = enumerate_monitors();
            let monitor = monitors
                .iter()
                .find(|m| m.id == *monitor_id)
                .or_else(|| monitors.first())
                .ok_or_else(|| "no display monitors available".to_string())?;
            let vd = virtual_desktop_bounds();
            let (abs_x, abs_y) = map_monitor_to_virtual_absolute(
                *x_norm, *y_norm, monitor, vd.left, vd.top, vd.width, vd.height,
            );
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: windows::Win32::UI::Input::KeyboardAndMouse::MOUSEINPUT {
                        dx: abs_x,
                        dy: abs_y,
                        mouseData: 0,
                        dwFlags: MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        InputEvent::MouseButton { button, pressed } => {
            if !perms.remote_input {
                return Err("remote input permission not granted".into());
            }
            let flag = match (button, pressed) {
                (MouseButton::Left, true) => MOUSEEVENTF_LEFTDOWN,
                (MouseButton::Left, false) => MOUSEEVENTF_LEFTUP,
                (MouseButton::Right, true) => MOUSEEVENTF_RIGHTDOWN,
                (MouseButton::Right, false) => MOUSEEVENTF_RIGHTUP,
                (MouseButton::Middle, true) => MOUSEEVENTF_MIDDLEDOWN,
                (MouseButton::Middle, false) => MOUSEEVENTF_MIDDLEUP,
            };
            inputs.push(INPUT {
                r#type: INPUT_MOUSE,
                Anonymous: INPUT_0 {
                    mi: windows::Win32::UI::Input::KeyboardAndMouse::MOUSEINPUT {
                        dx: 0,
                        dy: 0,
                        mouseData: 0,
                        dwFlags: flag,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
        InputEvent::MouseScroll { delta_x, delta_y } => {
            if !perms.remote_input {
                return Err("remote input permission not granted".into());
            }
            if delta_y.abs() > 0.001 {
                let wheel = (*delta_y * 120.0).round() as i32;
                inputs.push(INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: windows::Win32::UI::Input::KeyboardAndMouse::MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: wheel as u32,
                            dwFlags: MOUSEEVENTF_WHEEL,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
            if delta_x.abs() > 0.001 {
                let hwheel = (*delta_x * 120.0).round() as i32;
                inputs.push(INPUT {
                    r#type: INPUT_MOUSE,
                    Anonymous: INPUT_0 {
                        mi: windows::Win32::UI::Input::KeyboardAndMouse::MOUSEINPUT {
                            dx: 0,
                            dy: 0,
                            mouseData: hwheel as u32,
                            dwFlags: MOUSEEVENTF_HWHEEL,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
        }
        InputEvent::Key {
            key_code,
            scan_code,
            pressed,
            modifiers,
        } => {
            if !perms.remote_input {
                return Err("remote input permission not granted".into());
            }
            if *pressed {
                push_modifiers(
                    &mut inputs,
                    modifiers,
                    true,
                    VK_CONTROL,
                    VK_SHIFT,
                    VK_MENU,
                    VK_LWIN,
                );
            }
            let mut flags = if *pressed {
                Default::default()
            } else {
                KEYEVENTF_KEYUP
            };
            if *key_code == 0 && *scan_code != 0 {
                flags |= KEYEVENTF_SCANCODE;
            }
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(*key_code as u16),
                        wScan: *scan_code as u16,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
            if !*pressed {
                push_modifiers(
                    &mut inputs,
                    modifiers,
                    false,
                    VK_CONTROL,
                    VK_SHIFT,
                    VK_MENU,
                    VK_LWIN,
                );
            }
        }
        InputEvent::TextInput { utf8_text } => {
            if !perms.remote_input {
                return Err("remote input permission not granted".into());
            }
            for unit in utf8_text.encode_utf16() {
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: VIRTUAL_KEY(0),
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
        }
        InputEvent::Touch { .. } | InputEvent::GlobalAction(_) => {
            return Ok(());
        }
    }

    if inputs.is_empty() {
        return Ok(());
    }

    // SAFETY: `inputs` points to valid initialized Win32 `INPUT` structs of exact element size.
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent == 0 {
        return Err("Win32 SendInput failed or was blocked by UIPI".into());
    }
    Ok(())
}

#[cfg(windows)]
fn push_modifiers(
    inputs: &mut Vec<windows::Win32::UI::Input::KeyboardAndMouse::INPUT>,
    mods: &KeyModifiers,
    pressed: bool,
    vk_ctrl: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY,
    vk_shift: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY,
    vk_alt: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY,
    vk_meta: windows::Win32::UI::Input::KeyboardAndMouse::VIRTUAL_KEY,
) {
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    };

    let flags = if pressed {
        Default::default()
    } else {
        KEYEVENTF_KEYUP
    };
    for (active, vk) in [
        (mods.ctrl, vk_ctrl),
        (mods.shift, vk_shift),
        (mods.alt, vk_alt),
        (mods.meta, vk_meta),
    ] {
        if active {
            inputs.push(INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: vk,
                        wScan: 0,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: 0,
                    },
                },
            });
        }
    }
}

#[cfg(not(windows))]
pub fn inject_input_event(_event: &InputEvent, _perms: &SessionPermissions) -> Result<(), String> {
    Err("SendInput is only supported on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_secondary_monitor_center_into_virtual_desktop() {
        let mon2 = MonitorDescriptor {
            id: 1,
            name: "DISPLAY2".into(),
            left: 1920,
            top: 0,
            width: 1920,
            height: 1080,
            primary: false,
        };
        let (x, y) = map_monitor_to_virtual_absolute(0.5, 0.5, &mon2, 0, 0, 3840, 1080);
        assert!(x > 48000 && x < 50000);
        assert!(y > 32000 && y < 33500);
    }

    #[test]
    fn rejects_input_when_permission_denied() {
        let perms = SessionPermissions::view_only();
        let err = inject_input_event(
            &InputEvent::MouseMove {
                x_norm: 0.5,
                y_norm: 0.5,
                monitor_id: 0,
            },
            &perms,
        );
        assert!(err.is_err());
    }
}
