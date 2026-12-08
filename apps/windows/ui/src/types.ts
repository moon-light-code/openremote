export interface SessionPermissions {
  view_screen: boolean;
  remote_input: boolean;
  file_transfer: boolean;
  clipboard_sync: boolean;
  audio_stream: boolean;
}

export interface DeviceIdentityView {
  device_id: string;
  short_fingerprint: string;
  numeric_id: number;
  numeric_formatted: string;
  epoch: number;
  keystore_backend: string;
}

export interface NearbyPeerView {
  device_id: string;
  numeric_formatted: string;
  display_name: string;
  platform: string;
  addrs: string[];
  signaling_url: string | null;
}

export interface TrustedDeviceView {
  device_id: string;
  numeric_formatted: string;
  nickname: string;
  platform: string;
  sas_verified: boolean;
  allow_unattended: boolean;
}

export interface BlockedDeviceView {
  device_id: string;
  reason: string;
  blocked_at_ms: number;
}

export interface RecentSessionView {
  session_id: string;
  peer_device_id: string;
  peer_name: string;
  direction: string;
  transport_summary: string;
  started_at_ms: number;
  ended_at_ms: number;
  succeeded: boolean;
}

export interface MonitorDescriptor {
  id: number;
  name: string;
  left: number;
  top: number;
  width: number;
  height: number;
  primary: boolean;
}

export interface PendingIncomingView {
  request_id: string;
  peer_device_id: string;
  peer_numeric: string;
  peer_name: string;
  route_hint: string;
  sas_code: string;
  requested_permissions: SessionPermissions;
}

export interface TransferProgress {
  transfer_id: number;
  direction: string;
  relative_path: string;
  bytes_transferred: number;
  total_bytes: number;
  state: "PendingOffer" | "Active" | "Paused" | "Completed" | "Cancelled" | "Failed";
  verified: boolean;
}

export interface ActiveSessionView {
  session_id: string;
  role: string;
  peer_device_id: string;
  peer_name: string;
  sas_code: string;
  state: string;
  transport_label: string;
  relayed: boolean;
  rtt_ms: number;
  packet_loss_ppm: number;
  bitrate_kbps: number;
  permissions: SessionPermissions;
  monitors: MonitorDescriptor[];
  selected_monitor_id: number;
  quality_preset: string;
  audio_muted: boolean;
  encoder_label: string;
  transfers: TransferProgress[];
}

export interface DiscoveryServerProfile {
  name: string;
  base_url: string;
  community_access_token: string | null;
}

export interface TurnServerConfig {
  label: string;
  urls: string[];
  username: string;
  credential: string;
}

export interface AppSettings {
  device_name: string;
  theme: string;
  enable_mdns: boolean;
  enable_dht: boolean;
  bootstrap_peers: string[];
  discovery_servers: DiscoveryServerProfile[];
  signaling_url: string;
  stun_servers: string[];
  turn_servers: TurnServerConfig[];
  allow_relay_fallback: boolean;
  run_in_background: boolean;
  unattended_access_enabled: boolean;
  unattended_password_hash: string | null;
  default_quality: string;
  audio_enabled: boolean;
  audio_quality: string;
  download_dir: string;
}

export interface DashboardSnapshot {
  identity: DeviceIdentityView;
  hosting_active: boolean;
  local_lan_port: number | null;
  temporary_password: string | null;
  temporary_password_expires_ms: number | null;
  nearby_peers: NearbyPeerView[];
  trusted_devices: TrustedDeviceView[];
  blocked_devices: BlockedDeviceView[];
  recent_sessions: RecentSessionView[];
  monitors: MonitorDescriptor[];
  pending_incoming: PendingIncomingView | null;
  active_session: ActiveSessionView | null;
  settings: AppSettings;
  service_install_command: string;
  last_error: string | null;
}

export interface VideoFrameEvent {
  codec: string;
  monitor_id: number;
  width: number;
  height: number;
  keyframe: boolean;
  timestamp_us: number;
  payload_b64: string;
}

export interface AudioFrameEvent {
  sample_rate: number;
  channels: number;
  pcm_i16_b64: string;
}
