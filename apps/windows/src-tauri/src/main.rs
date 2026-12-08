#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod audio;
mod capture;
mod clipboard;
mod commands;
mod encoder;
mod input;
mod monitors;
mod service;
mod session;

use std::sync::Arc;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

use crate::session::AppRuntime;

fn main() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "openremote_windows=info".into()),
        )
        .try_init();

    if std::env::args().any(|a| a == "--headless-host") {
        let rt = tokio::runtime::Runtime::new().expect("tokio runtime");
        rt.block_on(async {
            let app_rt = AppRuntime::initialize(None).expect("initialize OpenRemote headless host");
            app_rt.start_background_tasks().await;
            let _ = app_rt.start_hosting().await;
            let _ = tokio::signal::ctrl_c().await;
        });
        return;
    }

    tauri::Builder::default()
        .setup(|app| {
            let handle = app.handle().clone();
            let runtime = AppRuntime::initialize(Some(handle.clone()))
                .map_err(|e| std::io::Error::other(format!("init OpenRemote runtime: {e}")))?;

            let rt_bg = Arc::clone(&runtime);
            tauri::async_runtime::spawn(async move {
                rt_bg.start_background_tasks().await;
            });

            app.manage(Arc::clone(&runtime));

            let open_item = MenuItem::with_id(app, "open", "Open OpenRemote", true, None::<&str>)?;
            let host_item = MenuItem::with_id(
                app,
                "toggle_host",
                "Start / Stop Hosting",
                true,
                None::<&str>,
            )?;
            let disconnect_item = MenuItem::with_id(
                app,
                "emergency_stop",
                "Emergency Disconnect",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu =
                Menu::with_items(app, &[&open_item, &host_item, &disconnect_item, &quit_item])?;

            let mut tray = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("OpenRemote P2P Remote Desktop")
                .on_menu_event(|app, event| {
                    let rt = app.state::<Arc<AppRuntime>>().inner().clone();
                    match event.id.as_ref() {
                        "open" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "toggle_host" => {
                            tauri::async_runtime::spawn(async move {
                                let active = rt.snapshot().await.hosting_active;
                                if active {
                                    let _ = rt.stop_hosting().await;
                                } else {
                                    let _ = rt.start_hosting().await;
                                }
                            });
                        }
                        "emergency_stop" => {
                            tauri::async_runtime::spawn(async move {
                                let _ = rt.emergency_disconnect().await;
                            });
                        }
                        "quit" => {
                            let app_exit = app.clone();
                            tauri::async_runtime::spawn(async move {
                                let _ = rt.emergency_disconnect().await;
                                app_exit.exit(0);
                            });
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            let _ = tray.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let app = window.app_handle();
                let rt = app.state::<Arc<AppRuntime>>().inner().clone();
                let keep_bg = tauri::async_runtime::block_on(async {
                    let snap = rt.snapshot().await;
                    snap.settings.run_in_background && snap.hosting_active
                });
                if keep_bg {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_dashboard_snapshot,
            commands::generate_temp_password,
            commands::rotate_identity,
            commands::start_hosting,
            commands::stop_hosting,
            commands::save_settings,
            commands::connect_peer,
            commands::respond_incoming,
            commands::emergency_disconnect,
            commands::update_permissions,
            commands::select_monitor,
            commands::set_quality_preset,
            commands::set_audio_muted,
            commands::send_input_event,
            commands::send_clipboard_text,
            commands::sync_local_clipboard,
            commands::block_device,
            commands::unblock_device,
            commands::remove_trusted_device,
            commands::trust_active_peer,
            commands::send_file_path,
            commands::send_folder_path,
            commands::send_staged_file,
            commands::pause_file_transfer,
            commands::resume_file_transfer,
            commands::cancel_file_transfer,
        ])
        .run(tauri::generate_context!())
        .expect("error running OpenRemote Windows desktop app");
}
