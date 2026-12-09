package app.openremote.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.OpenableColumns
import android.graphics.Bitmap
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaFormat
import android.view.Surface
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import uniffi.openremote_core_ffi.AndroidNodeCallbacks
import uniffi.openremote_core_ffi.OpenRemoteAndroidNode
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.util.concurrent.Executors

data class AndroidPermissionsState(
    val viewScreen: Boolean = true,
    val remoteInput: Boolean = true,
    val fileTransfer: Boolean = false,
    val clipboardSync: Boolean = false,
    val audioStream: Boolean = true
) {
    fun toJson(): String = JSONObject().apply {
        put("view_screen", viewScreen)
        put("remote_input", remoteInput)
        put("file_transfer", fileTransfer)
        put("clipboard_sync", clipboardSync)
        put("audio_stream", audioStream)
    }.toString()

    companion object {
        fun fromJson(obj: JSONObject?): AndroidPermissionsState {
            if (obj == null) return AndroidPermissionsState()
            return AndroidPermissionsState(
                viewScreen = obj.optBoolean("view_screen", true),
                remoteInput = obj.optBoolean("remote_input", true),
                fileTransfer = obj.optBoolean("file_transfer", false),
                clipboardSync = obj.optBoolean("clipboard_sync", false),
                audioStream = obj.optBoolean("audio_stream", true)
            )
        }
    }
}

data class NearbyPeerItem(
    val deviceId: String,
    val numericFormatted: String,
    val displayName: String,
    val platform: String,
    val addr: String
)

data class PendingIncomingItem(
    val requestId: String,
    val peerDeviceId: String,
    val peerNumeric: String,
    val peerName: String,
    val routeHint: String,
    val sasCode: String,
    val requestedPermissions: AndroidPermissionsState
)

data class AndroidTransferItem(
    val transferId: Long,
    val direction: String,
    val relativePath: String,
    val bytesTransferred: Long,
    val totalBytes: Long,
    val state: String,
    val verified: Boolean
)

data class ActiveSessionItem(
    val role: String,
    val peerDeviceId: String,
    val peerName: String,
    val sasCode: String,
    val transportLabel: String,
    val relayed: Boolean,
    val rttMs: Int,
    val packetLossPpm: Int = 0,
    val bitrateKbps: Int = 0,
    val permissions: AndroidPermissionsState,
    val transfers: List<AndroidTransferItem> = emptyList()
)

data class AndroidSettingsState(
    val deviceName: String = android.os.Build.MODEL ?: "Android Device",
    val enableMdns: Boolean = true,
    val discoveryUrl: String = "",
    val signalingUrl: String = "",
    val stunServers: List<String> = emptyList(),
    val turnUrls: List<String> = emptyList(),
    val turnUsername: String = "",
    val turnCredential: String = "",
    val allowRelayFallback: Boolean = false,
    val unattendedAccessEnabled: Boolean = false,
    val audioEnabled: Boolean = true
)

data class AndroidUiState(
    val deviceId: String = "",
    val shortFingerprint: String = "",
    val numericFormatted: String = "000 000 000",
    val hostingActive: Boolean = false,
    val temporaryPassword: String? = null,
    val nearbyPeers: List<NearbyPeerItem> = emptyList(),
    val pendingIncoming: PendingIncomingItem? = null,
    val activeSession: ActiveSessionItem? = null,
    val settings: AndroidSettingsState = AndroidSettingsState(),
    val darkTheme: Boolean = true,
    val accessibilityEnabled: Boolean = false,
    val audioMuted: Boolean = false,
    val error: String? = null
)

class OpenRemoteRepository(private val context: Context) {

    private val ioExecutor = Executors.newSingleThreadExecutor()
    private val mediaExecutor = Executors.newSingleThreadExecutor()

    private val _uiState = MutableStateFlow(AndroidUiState())
    val uiState: StateFlow<AndroidUiState> = _uiState.asStateFlow()

    private val _remoteRgbaBitmap = MutableStateFlow<Bitmap?>(null)
    val remoteRgbaBitmap: StateFlow<Bitmap?> = _remoteRgbaBitmap.asStateFlow()

    private var videoDecoder: MediaCodec? = null
    private var decoderSurface: Surface? = null
    private var decoderW = 0
    private var decoderH = 0
    private var audioTrack: AudioTrack? = null

    private val callbacks = object : AndroidNodeCallbacks {
        override fun onStateChanged(stateJson: String) {
            parseSnapshot(stateJson)
        }

        override fun onIncomingRequest(requestJson: String) {
            val s = node?.snapshotJson() ?: return
            parseSnapshot(s)
        }

        override fun onVideoFrame(
            codec: String,
            width: UInt,
            height: UInt,
            keyframe: Boolean,
            timestampUs: ULong,
            data: ByteArray
        ) {
            val w = width.toInt()
            val h = height.toInt()
            if (codec == "rgba") {
                if (data.size == w * h * 4) {
                    val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
                    bmp.copyPixelsFromBuffer(ByteBuffer.wrap(data))
                    _remoteRgbaBitmap.value = bmp
                }
            } else if (codec == "h264") {
                decodeH264ToSurface(w, h, keyframe, timestampUs.toLong(), data)
            }
        }

        override fun onAudioFrame(sampleRate: UInt, channels: UByte, pcmI16Le: ByteArray) {
            if (_uiState.value.audioMuted) return
            playPcmAudio(sampleRate.toInt(), channels.toInt(), pcmI16Le)
        }

        override fun onInputEvent(inputJson: String) {
            OpenRemoteAccessibilityService.dispatchRemoteInput(inputJson)
        }

        override fun onClipboardText(text: String) {
            try {
                val cm = context.getSystemService(ClipboardManager::class.java)
                cm?.setPrimaryClip(ClipData.newPlainText("OpenRemote", text))
            } catch (_: Exception) {
            }
        }
    }

    private var node: OpenRemoteAndroidNode? = null

    init {
        try {
            val core = OpenRemoteAndroidNode(
                context.filesDir.absolutePath,
                AndroidKeyStoreSealer(),
                callbacks
            )
            node = core
            parseSnapshot(core.snapshotJson())
        } catch (e: Exception) {
            _uiState.value = _uiState.value.copy(error = "Core init error: ${e.message}")
        }
    }

    fun refreshAccessibilityStatus() {
        _uiState.value = _uiState.value.copy(
            accessibilityEnabled = OpenRemoteAccessibilityService.isServiceEnabled()
        )
    }

    fun toggleTheme() {
        _uiState.value = _uiState.value.copy(darkTheme = !_uiState.value.darkTheme)
    }

    fun toggleAudioMuted() {
        _uiState.value = _uiState.value.copy(audioMuted = !_uiState.value.audioMuted)
    }

    fun dismissError() {
        _uiState.value = _uiState.value.copy(error = null)
    }

    fun attachDecoderSurface(surface: Surface?) {
        decoderSurface = surface
        if (surface == null) {
            releaseVideoDecoder()
        }
    }

    fun startHosting() = runBg { node?.startHosting() }

    fun stopHosting() = runBg {
        node?.stopHosting()
        context.stopService(Intent(context, ScreenShareService::class.java))
    }

    fun generateTempPassword() = runBg {
        node?.generateTempPassword()
    }

    fun rotateIdentity() = runBg {
        node?.rotateIdentity()
    }

    fun connectToPeer(targetId: String, password: String, perms: AndroidPermissionsState) = runBg {
        node?.connectToPeer(targetId, password, perms.toJson())
    }

    fun respondIncoming(requestId: String, accept: Boolean, perms: AndroidPermissionsState) = runBg {
        node?.respondIncoming(requestId, accept, perms.toJson())
    }

    fun updatePermissions(perms: AndroidPermissionsState) = runBg {
        node?.updatePermissions(perms.toJson())
    }

    fun emergencyDisconnect() {
        releaseVideoDecoder()
        releaseAudioTrack()
        _remoteRgbaBitmap.value = null
        context.stopService(Intent(context, ScreenShareService::class.java))
        runBg {
            node?.emergencyDisconnect()
            File(context.cacheDir, "outbound").deleteRecursively()
        }
    }

    fun sendFileFromUri(uri: Uri) = runBg {
        var displayName = uri.lastPathSegment?.substringAfterLast('/') ?: "shared_file.bin"
        context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    val queried = c.getString(idx)
                    if (!queried.isNullOrBlank()) {
                        displayName = queried
                    }
                }
            }
        }
        val safeName = displayName
            .substringAfterLast('/')
            .substringAfterLast('\\')
            .ifBlank { "shared_file.bin" }
        val outDir = File(context.cacheDir, "outbound/${System.currentTimeMillis()}")
        outDir.mkdirs()
        val stagedFile = File(outDir, safeName)
        context.contentResolver.openInputStream(uri)?.use { input ->
            FileOutputStream(stagedFile).use { output ->
                input.copyTo(output)
            }
        } ?: throw IllegalStateException("Unable to open selected document URI")
        node?.sendFile(stagedFile.absolutePath, safeName)
    }

    fun pauseTransfer(transferId: Long) = runBg {
        node?.pauseTransfer(transferId.toULong())
    }

    fun resumeTransfer(transferId: Long) = runBg {
        node?.resumeTransfer(transferId.toULong())
    }

    fun cancelTransfer(transferId: Long) = runBg {
        node?.cancelTransfer(transferId.toULong())
    }

    fun sendInputJson(json: String) {
        ioExecutor.execute {
            try {
                node?.sendInputJson(json)
            } catch (_: Exception) {
            }
        }
    }

    fun pushForegroundClipboard() {
        try {
            val cm = context.getSystemService(ClipboardManager::class.java)
            val txt = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
            if (!txt.isNullOrEmpty()) {
                runBg { node?.sendClipboard(txt) }
            }
        } catch (e: Exception) {
            _uiState.value = _uiState.value.copy(error = "Clipboard read blocked by OS: ${e.message}")
        }
    }

    fun pushHostH264Frame(width: Int, height: Int, keyframe: Boolean, tsUs: Long, data: ByteArray) {
        mediaExecutor.execute {
            try {
                node?.sendH264Frame(width.toUInt(), height.toUInt(), keyframe, tsUs.toULong(), data)
            } catch (_: Exception) {
            }
        }
    }

    fun pushHostPcmAudio(sampleRate: Int, channels: Int, tsUs: Long, pcmI16Le: ByteArray) {
        mediaExecutor.execute {
            try {
                node?.sendPcmAudio(sampleRate.toUInt(), channels.toUByte(), tsUs.toULong(), pcmI16Le)
            } catch (_: Exception) {
            }
        }
    }

    fun saveSettings(s: AndroidSettingsState, newUnattendedPassword: String?) = runBg {
        val turnArray = JSONArray()
        if (s.turnUrls.isNotEmpty()) {
            turnArray.put(JSONObject().apply {
                put("label", "User-Configured TURN")
                put("urls", JSONArray(s.turnUrls))
                put("username", s.turnUsername)
                put("credential", s.turnCredential)
            })
        }
        val json = JSONObject().apply {
            put("device_name", s.deviceName)
            put("enable_mdns", s.enableMdns)
            put("discovery_url", s.discoveryUrl)
            put("signaling_url", s.signalingUrl)
            put("stun_servers", JSONArray(s.stunServers))
            put("turn_servers", turnArray)
            put("allow_relay_fallback", s.allowRelayFallback)
            put("unattended_access_enabled", s.unattendedAccessEnabled)
            put("unattended_password_hash", JSONObject.NULL)
            put("audio_enabled", s.audioEnabled)
        }.toString()
        node?.saveSettingsJson(json, newUnattendedPassword?.takeIf { it.isNotBlank() })
    }

    private fun runBg(block: () -> Unit) {
        ioExecutor.execute {
            try {
                block()
            } catch (e: Exception) {
                _uiState.value = _uiState.value.copy(error = e.message ?: "Operation failed")
            }
        }
    }

    private fun decodeH264ToSurface(w: Int, h: Int, keyframe: Boolean, tsUs: Long, data: ByteArray) {
        val surf = decoderSurface ?: return
        try {
            if (videoDecoder == null || decoderW != w || decoderH != h) {
                releaseVideoDecoder()
                val fmt = MediaFormat.createVideoFormat(MediaFormat.MIMETYPE_VIDEO_AVC, w, h)
                val dec = MediaCodec.createDecoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
                dec.configure(fmt, surf, null, 0)
                dec.start()
                videoDecoder = dec
                decoderW = w
                decoderH = h
            }
            val dec = videoDecoder ?: return
            val inIdx = dec.dequeueInputBuffer(10_000L)
            if (inIdx >= 0) {
                val buf = dec.getInputBuffer(inIdx)
                buf?.clear()
                buf?.put(data)
                dec.queueInputBuffer(
                    inIdx,
                    0,
                    data.size,
                    tsUs,
                    if (keyframe) MediaCodec.BUFFER_FLAG_KEY_FRAME else 0
                )
            }
            val outInfo = MediaCodec.BufferInfo()
            var outIdx = dec.dequeueOutputBuffer(outInfo, 0L)
            while (outIdx >= 0) {
                dec.releaseOutputBuffer(outIdx, true)
                outIdx = dec.dequeueOutputBuffer(outInfo, 0L)
            }
        } catch (_: Exception) {
            releaseVideoDecoder()
        }
    }

    private fun releaseVideoDecoder() {
        try {
            videoDecoder?.stop()
            videoDecoder?.release()
        } catch (_: Exception) {
        }
        videoDecoder = null
        decoderW = 0
        decoderH = 0
    }

    private fun playPcmAudio(sampleRate: Int, channels: Int, pcm: ByteArray) {
        if (audioTrack == null) {
            val chMask = if (channels <= 1) AudioFormat.CHANNEL_OUT_MONO else AudioFormat.CHANNEL_OUT_STEREO
            val minSize = AudioTrack.getMinBufferSize(
                sampleRate,
                chMask,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(4096)
            audioTrack = AudioTrack.Builder()
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                .setAudioFormat(
                    AudioFormat.Builder()
                        .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setSampleRate(sampleRate)
                        .setChannelMask(chMask)
                        .build()
                )
                .setBufferSizeInBytes(minSize)
                .setTransferMode(AudioTrack.MODE_STREAM)
                .build()
            audioTrack?.play()
        }
        audioTrack?.write(pcm, 0, pcm.size)
    }

    private fun releaseAudioTrack() {
        try {
            audioTrack?.stop()
            audioTrack?.release()
        } catch (_: Exception) {
        }
        audioTrack = null
    }

    private fun parseSnapshot(json: String) {
        try {
            val obj = JSONObject(json)
            val peersArr = obj.optJSONArray("nearby_peers") ?: JSONArray()
            val peers = (0 until peersArr.length()).map { i ->
                val p = peersArr.getJSONObject(i)
                NearbyPeerItem(
                    deviceId = p.getString("device_id"),
                    numericFormatted = p.getString("numeric_formatted"),
                    displayName = p.getString("display_name"),
                    platform = p.getString("platform"),
                    addr = p.optString("addr", "")
                )
            }

            val incObj = obj.optJSONObject("pending_incoming")
            val incoming = incObj?.let {
                PendingIncomingItem(
                    requestId = it.getString("request_id"),
                    peerDeviceId = it.getString("peer_device_id"),
                    peerNumeric = it.getString("peer_numeric"),
                    peerName = it.getString("peer_name"),
                    routeHint = it.getString("route_hint"),
                    sasCode = it.getString("sas_code"),
                    requestedPermissions = AndroidPermissionsState.fromJson(
                        it.optJSONObject("requested_permissions")
                    )
                )
            }

            val sessObj = obj.optJSONObject("active_session")
            val active = sessObj?.let {
                val txArr = it.optJSONArray("transfers") ?: JSONArray()
                val transfers = (0 until txArr.length()).map { idx ->
                    val t = txArr.getJSONObject(idx)
                    AndroidTransferItem(
                        transferId = t.optLong("transfer_id", 0L),
                        direction = t.optString("direction", "outbound"),
                        relativePath = t.optString("relative_path", "file"),
                        bytesTransferred = t.optLong("bytes_transferred", 0L),
                        totalBytes = t.optLong("total_bytes", 0L),
                        state = t.optString("state", "Active"),
                        verified = t.optBoolean("verified", false)
                    )
                }
                ActiveSessionItem(
                    role = it.getString("role"),
                    peerDeviceId = it.getString("peer_device_id"),
                    peerName = it.getString("peer_name"),
                    sasCode = it.getString("sas_code"),
                    transportLabel = it.getString("transport_label"),
                    relayed = it.getBoolean("relayed"),
                    rttMs = it.optInt("rtt_ms", 0),
                    packetLossPpm = it.optInt("packet_loss_ppm", 0),
                    bitrateKbps = it.optInt("bitrate_kbps", 0),
                    permissions = AndroidPermissionsState.fromJson(it.optJSONObject("permissions")),
                    transfers = transfers
                )
            }

            val st = obj.optJSONObject("settings")
            val parsedSettings = if (st != null) {
                val stunArr = st.optJSONArray("stun_servers") ?: JSONArray()
                val stuns = (0 until stunArr.length()).map { stunArr.getString(it) }
                val turnArr = st.optJSONArray("turn_servers") ?: JSONArray()
                val t0 = if (turnArr.length() > 0) turnArr.getJSONObject(0) else null
                val tUrlsArr = t0?.optJSONArray("urls") ?: JSONArray()
                val tUrls = (0 until tUrlsArr.length()).map { tUrlsArr.getString(it) }
                AndroidSettingsState(
                    deviceName = st.optString("device_name", "Android Device"),
                    enableMdns = st.optBoolean("enable_mdns", true),
                    discoveryUrl = st.optString("discovery_url", ""),
                    signalingUrl = st.optString("signaling_url", ""),
                    stunServers = stuns,
                    turnUrls = tUrls,
                    turnUsername = t0?.optString("username", "") ?: "",
                    turnCredential = t0?.optString("credential", "") ?: "",
                    allowRelayFallback = st.optBoolean("allow_relay_fallback", false),
                    unattendedAccessEnabled = st.optBoolean("unattended_access_enabled", false),
                    audioEnabled = st.optBoolean("audio_enabled", true)
                )
            } else {
                _uiState.value.settings
            }

            _uiState.value = _uiState.value.copy(
                deviceId = obj.optString("device_id", ""),
                shortFingerprint = obj.optString("short_fingerprint", ""),
                numericFormatted = obj.optString("numeric_formatted", "000 000 000"),
                hostingActive = obj.optBoolean("hosting_active", false),
                temporaryPassword = obj.optString("temporary_password", "").takeIf { it.isNotEmpty() },
                nearbyPeers = peers,
                pendingIncoming = incoming,
                activeSession = active,
                settings = parsedSettings,
                accessibilityEnabled = OpenRemoteAccessibilityService.isServiceEnabled(),
                error = obj.optString("last_error", "").takeIf { it.isNotEmpty() }
                    ?: _uiState.value.error
            )
        } catch (_: Exception) {
        }
    }
}
