use std::sync::Arc;

use openremote_protocol::{InputEvent, SessionPermissions};
use tauri::State;

use crate::service::AppSettings;
use crate::session::{AppRuntime, ConnectRequest, DashboardSnapshot};

#[tauri::command]
pub async fn get_dashboard_snapshot(
    state: State<'_, Arc<AppRuntime>>,
) -> Result<DashboardSnapshot, String> {
    Ok(state.snapshot().await)
}

#[tauri::command]
pub async fn generate_temp_password(
    state: State<'_, Arc<AppRuntime>>,
) -> Result<DashboardSnapshot, String> {
    state.generate_temporary_password().await
}

#[tauri::command]
pub async fn rotate_identity(
    state: State<'_, Arc<AppRuntime>>,
) -> Result<DashboardSnapshot, String> {
    state.rotate_identity().await
}

#[tauri::command]
pub async fn start_hosting(state: State<'_, Arc<AppRuntime>>) -> Result<DashboardSnapshot, String> {
    state.start_hosting().await
}

#[tauri::command]
pub async fn stop_hosting(state: State<'_, Arc<AppRuntime>>) -> Result<DashboardSnapshot, String> {
    state.stop_hosting().await
}

#[tauri::command]
pub async fn save_settings(
    state: State<'_, Arc<AppRuntime>>,
    settings: AppSettings,
    new_unattended_password: Option<String>,
) -> Result<DashboardSnapshot, String> {
    state
        .save_app_settings(settings, new_unattended_password)
        .await
}

#[tauri::command]
pub async fn connect_peer(
    state: State<'_, Arc<AppRuntime>>,
    request: ConnectRequest,
) -> Result<DashboardSnapshot, String> {
    state.connect_to_peer(request).await
}

#[tauri::command]
pub async fn respond_incoming(
    state: State<'_, Arc<AppRuntime>>,
    request_id: String,
    accept: bool,
    permissions: SessionPermissions,
) -> Result<DashboardSnapshot, String> {
    state
        .respond_incoming_connection(request_id, accept, permissions)
        .await
}

#[tauri::command]
pub async fn emergency_disconnect(
    state: State<'_, Arc<AppRuntime>>,
) -> Result<DashboardSnapshot, String> {
    state.emergency_disconnect().await
}

#[tauri::command]
pub async fn update_permissions(
    state: State<'_, Arc<AppRuntime>>,
    permissions: SessionPermissions,
) -> Result<DashboardSnapshot, String> {
    state.update_session_permissions(permissions).await
}

#[tauri::command]
pub async fn select_monitor(
    state: State<'_, Arc<AppRuntime>>,
    monitor_id: u32,
) -> Result<DashboardSnapshot, String> {
    state.select_monitor(monitor_id).await
}

#[tauri::command]
pub async fn set_quality_preset(
    state: State<'_, Arc<AppRuntime>>,
    preset: String,
) -> Result<DashboardSnapshot, String> {
    state.set_quality_preset(preset).await
}

#[tauri::command]
pub async fn set_audio_muted(
    state: State<'_, Arc<AppRuntime>>,
    muted: bool,
) -> Result<DashboardSnapshot, String> {
    state.set_audio_muted(muted).await
}

#[tauri::command]
pub async fn send_input_event(
    state: State<'_, Arc<AppRuntime>>,
    event: InputEvent,
) -> Result<(), String> {
    state.send_viewer_input(event).await
}

#[tauri::command]
pub async fn send_clipboard_text(
    state: State<'_, Arc<AppRuntime>>,
    text: String,
) -> Result<(), String> {
    state.send_clipboard_text(text).await
}

#[tauri::command]
pub async fn sync_local_clipboard(
    state: State<'_, Arc<AppRuntime>>,
) -> Result<Option<String>, String> {
    state.sync_local_clipboard().await
}

#[tauri::command]
pub async fn block_device(
    state: State<'_, Arc<AppRuntime>>,
    device_id: String,
    reason: String,
) -> Result<DashboardSnapshot, String> {
    state.block_device(device_id, reason).await
}

#[tauri::command]
pub async fn unblock_device(
    state: State<'_, Arc<AppRuntime>>,
    device_id: String,
) -> Result<DashboardSnapshot, String> {
    state.unblock_device(device_id).await
}

#[tauri::command]
pub async fn remove_trusted_device(
    state: State<'_, Arc<AppRuntime>>,
    device_id: String,
) -> Result<DashboardSnapshot, String> {
    state.remove_trusted_device(device_id).await
}

#[tauri::command]
pub async fn trust_active_peer(
    state: State<'_, Arc<AppRuntime>>,
    nickname: String,
) -> Result<DashboardSnapshot, String> {
    state.trust_active_peer(nickname).await
}

#[tauri::command]
pub async fn send_file_path(
    state: State<'_, Arc<AppRuntime>>,
    source_path: String,
    relative_path: Option<String>,
) -> Result<DashboardSnapshot, String> {
    state.send_file_path(source_path, relative_path).await
}

#[tauri::command]
pub async fn send_folder_path(
    state: State<'_, Arc<AppRuntime>>,
    folder_path: String,
) -> Result<DashboardSnapshot, String> {
    state.send_folder_path(folder_path).await
}

#[tauri::command]
pub async fn send_staged_file(
    state: State<'_, Arc<AppRuntime>>,
    relative_path: String,
    bytes_b64: String,
) -> Result<DashboardSnapshot, String> {
    state.send_staged_file(relative_path, bytes_b64).await
}

#[tauri::command]
pub async fn pause_file_transfer(
    state: State<'_, Arc<AppRuntime>>,
    transfer_id: u64,
) -> Result<DashboardSnapshot, String> {
    state.pause_file_transfer(transfer_id).await
}

#[tauri::command]
pub async fn resume_file_transfer(
    state: State<'_, Arc<AppRuntime>>,
    transfer_id: u64,
) -> Result<DashboardSnapshot, String> {
    state.resume_file_transfer(transfer_id).await
}

#[tauri::command]
pub async fn cancel_file_transfer(
    state: State<'_, Arc<AppRuntime>>,
    transfer_id: u64,
) -> Result<DashboardSnapshot, String> {
    state.cancel_file_transfer(transfer_id).await
}
