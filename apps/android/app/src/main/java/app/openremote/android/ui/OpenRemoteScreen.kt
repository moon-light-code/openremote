package app.openremote.android.ui

import android.graphics.Bitmap
import android.view.MotionEvent
import android.view.Surface
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.DarkMode
import androidx.compose.material.icons.filled.LightMode
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import app.openremote.android.AndroidPermissionsState
import app.openremote.android.AndroidSettingsState
import app.openremote.android.AndroidTransferItem
import app.openremote.android.AndroidUiState
import app.openremote.android.PendingIncomingItem
import org.json.JSONObject

private enum class AndroidTab { DASHBOARD, SESSION, SETTINGS }

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OpenRemoteRoot(
    state: AndroidUiState,
    remoteRgbaBitmap: Bitmap?,
    onStartHostingWithConsent: () -> Unit,
    onStopHosting: () -> Unit,
    onGeneratePassword: () -> Unit,
    onRotateIdentity: () -> Unit,
    onConnect: (String, String, AndroidPermissionsState) -> Unit,
    onRespondIncoming: (String, Boolean, AndroidPermissionsState) -> Unit,
    onUpdatePermissions: (AndroidPermissionsState) -> Unit,
    onEmergencyDisconnect: () -> Unit,
    onAttachSurface: (Surface?) -> Unit,
    onSendInputJson: (String) -> Unit,
    onPushClipboard: () -> Unit,
    onPickAndSendFile: () -> Unit,
    onPauseTransfer: (Long) -> Unit,
    onResumeTransfer: (Long) -> Unit,
    onCancelTransfer: (Long) -> Unit,
    onToggleAudioMuted: () -> Unit,
    onToggleTheme: () -> Unit,
    onOpenAccessibilitySettings: () -> Unit,
    onSaveSettings: (AndroidSettingsState, String?) -> Unit,
    onDismissError: () -> Unit
) {
    var selectedTab by remember { mutableStateOf(AndroidTab.DASHBOARD) }
    val active = state.activeSession
    val effectiveTab = if (active != null && selectedTab == AndroidTab.DASHBOARD) {
        AndroidTab.SESSION
    } else if (active == null && selectedTab == AndroidTab.SESSION) {
        AndroidTab.DASHBOARD
    } else {
        selectedTab
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        OpenRemoteMark(modifier = Modifier.size(30.dp))
                        Spacer(Modifier.width(10.dp))
                        Column {
                            Text("OpenRemote", fontWeight = FontWeight.Bold)
                            Text(
                                state.numericFormatted,
                                style = MaterialTheme.typography.labelSmall,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onToggleTheme) {
                        Icon(
                            if (state.darkTheme) Icons.Default.LightMode else Icons.Default.DarkMode,
                            contentDescription = "Toggle theme"
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = effectiveTab == AndroidTab.DASHBOARD,
                    onClick = { selectedTab = AndroidTab.DASHBOARD },
                    icon = { OpenRemoteMark(modifier = Modifier.size(20.dp)) },
                    label = { Text("Home") }
                )
                if (active != null) {
                    NavigationBarItem(
                        selected = effectiveTab == AndroidTab.SESSION,
                        onClick = { selectedTab = AndroidTab.SESSION },
                        icon = { Icon(Icons.Default.Security, contentDescription = null) },
                        label = { Text("Session") }
                    )
                }
                NavigationBarItem(
                    selected = effectiveTab == AndroidTab.SETTINGS,
                    onClick = { selectedTab = AndroidTab.SETTINGS },
                    icon = { Icon(Icons.Default.Security, contentDescription = null) },
                    label = { Text("Settings") }
                )
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 14.dp, vertical = 8.dp)
        ) {
            if (state.error != null) {
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.error.copy(alpha = 0.16f)
                    ),
                    modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(Icons.Default.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                        Spacer(Modifier.width(8.dp))
                        Text(state.error, modifier = Modifier.weight(1f))
                        TextButton(onClick = onDismissError) { Text("Dismiss") }
                    }
                }
            }

            when (effectiveTab) {
                AndroidTab.DASHBOARD -> DashboardTab(
                    state = state,
                    onStartHostingWithConsent = onStartHostingWithConsent,
                    onStopHosting = onStopHosting,
                    onGeneratePassword = onGeneratePassword,
                    onRotateIdentity = onRotateIdentity,
                    onConnect = onConnect,
                    onOpenAccessibilitySettings = onOpenAccessibilitySettings
                )
                AndroidTab.SESSION -> if (active != null) {
                    SessionTab(
                        state = state,
                        remoteRgbaBitmap = remoteRgbaBitmap,
                        onEmergencyDisconnect = onEmergencyDisconnect,
                        onUpdatePermissions = onUpdatePermissions,
                        onAttachSurface = onAttachSurface,
                        onSendInputJson = onSendInputJson,
                        onPushClipboard = onPushClipboard,
                        onPickAndSendFile = onPickAndSendFile,
                        onPauseTransfer = onPauseTransfer,
                        onResumeTransfer = onResumeTransfer,
                        onCancelTransfer = onCancelTransfer,
                        onToggleAudioMuted = onToggleAudioMuted
                    )
                }
                AndroidTab.SETTINGS -> SettingsTab(
                    state = state,
                    onSave = onSaveSettings,
                    onOpenAccessibilitySettings = onOpenAccessibilitySettings
                )
            }
        }

        if (state.pendingIncoming != null) {
            IncomingApprovalDialog(
                incoming = state.pendingIncoming,
                onRespond = onRespondIncoming
            )
        }
    }
}

@Composable
private fun OpenRemoteMark(modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        val r = size.minDimension * 0.24f
        drawCircle(
            color = Color(0xFF2DD4BF),
            radius = r,
            center = Offset(size.width * 0.40f, size.height * 0.56f),
            style = Stroke(width = size.minDimension * 0.11f)
        )
        drawCircle(
            color = Color(0xFF38BDF8),
            radius = r,
            center = Offset(size.width * 0.62f, size.height * 0.44f),
            style = Stroke(width = size.minDimension * 0.11f)
        )
    }
}

@Composable
private fun DashboardTab(
    state: AndroidUiState,
    onStartHostingWithConsent: () -> Unit,
    onStopHosting: () -> Unit,
    onGeneratePassword: () -> Unit,
    onRotateIdentity: () -> Unit,
    onConnect: (String, String, AndroidPermissionsState) -> Unit,
    onOpenAccessibilitySettings: () -> Unit
) {
    val clipboard = LocalClipboardManager.current
    var partnerId by remember { mutableStateOf("") }
    var partnerPw by remember { mutableStateOf("") }
    var perms by remember { mutableStateOf(AndroidPermissionsState()) }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("My Android Device ID", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        state.numericFormatted,
                        style = MaterialTheme.typography.headlineMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.ExtraBold,
                        modifier = Modifier.weight(1f)
                    )
                    IconButton(onClick = {
                        clipboard.setText(AnnotatedString(state.numericFormatted.replace(" ", "")))
                    }) {
                        Icon(Icons.Default.ContentCopy, contentDescription = "Copy ID")
                    }
                }
                Text("Key Fingerprint: ${state.shortFingerprint} (AndroidKeyStore)", style = MaterialTheme.typography.bodySmall)
                Text("Temp Password: ${state.temporaryPassword ?: "Not generated"}", fontFamily = FontFamily.Monospace)

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (state.hostingActive) {
                        Button(
                            onClick = onStopHosting,
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                        ) { Text("Stop Sharing") }
                    } else {
                        Button(onClick = onStartHostingWithConsent) { Text("Start Screen Host") }
                    }
                    OutlinedButton(onClick = onGeneratePassword) { Text("New Password") }
                    OutlinedButton(onClick = onRotateIdentity) { Text("Rotate Key") }
                }

                if (!state.accessibilityEnabled) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            "Remote touch/input requires explicit Android Accessibility permission.",
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.weight(1f)
                        )
                        TextButton(onClick = onOpenAccessibilitySettings) { Text("Enable") }
                    }
                }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Connect to Remote Device", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                OutlinedTextField(
                    value = partnerId,
                    onValueChange = { partnerId = it },
                    label = { Text("Partner ID (9-digit or or_...)") },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = partnerPw,
                    onValueChange = { partnerPw = it },
                    label = { Text("Temporary or Pairing Password") },
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = perms.remoteInput, onCheckedChange = { perms = perms.copy(remoteInput = it) })
                    Text("Input")
                    Spacer(Modifier.width(8.dp))
                    Checkbox(checked = perms.audioStream, onCheckedChange = { perms = perms.copy(audioStream = it) })
                    Text("Audio")
                    Spacer(Modifier.width(8.dp))
                    Checkbox(checked = perms.fileTransfer, onCheckedChange = { perms = perms.copy(fileTransfer = it) })
                    Text("Files")
                    Spacer(Modifier.width(8.dp))
                    Checkbox(checked = perms.clipboardSync, onCheckedChange = { perms = perms.copy(clipboardSync = it) })
                    Text("Clip")
                }
                Button(
                    onClick = { onConnect(partnerId, partnerPw, perms) },
                    enabled = partnerId.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) { Text("Connect Direct P2P") }
            }
        }

        Card(modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Nearby LAN Devices (${state.nearbyPeers.size})", style = MaterialTheme.typography.titleMedium)
                if (state.nearbyPeers.isEmpty()) {
                    Text("Listening via mDNS for OpenRemote devices on Wi-Fi...", style = MaterialTheme.typography.bodySmall)
                } else {
                    state.nearbyPeers.forEach { p ->
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("${p.displayName} (${p.platform})", fontWeight = FontWeight.SemiBold)
                                Text("${p.numericFormatted} · ${p.addr}", style = MaterialTheme.typography.bodySmall)
                            }
                            OutlinedButton(onClick = { partnerId = p.deviceId }) { Text("Select") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SessionTab(
    state: AndroidUiState,
    remoteRgbaBitmap: Bitmap?,
    onEmergencyDisconnect: () -> Unit,
    onUpdatePermissions: (AndroidPermissionsState) -> Unit,
    onAttachSurface: (Surface?) -> Unit,
    onSendInputJson: (String) -> Unit,
    onPushClipboard: () -> Unit,
    onPickAndSendFile: () -> Unit,
    onPauseTransfer: (Long) -> Unit,
    onResumeTransfer: (Long) -> Unit,
    onCancelTransfer: (Long) -> Unit,
    onToggleAudioMuted: () -> Unit
) {
    val sess = state.activeSession ?: return
    var showTransfers by remember { mutableStateOf(false) }
    var textInputDraft by remember { mutableStateOf("") }
    Column(modifier = Modifier.fillMaxSize(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("${sess.peerName} (${sess.transportLabel})", fontWeight = FontWeight.Bold)
                val lossPct = String.format("%.2f%%", sess.packetLossPpm / 10000.0)
                Text(
                    "SAS: ${sess.sasCode} · RTT: ${sess.rttMs} ms · Loss: $lossPct · ${sess.bitrateKbps} kbps",
                    style = MaterialTheme.typography.bodySmall
                )
            }
            OutlinedButton(onClick = { showTransfers = !showTransfers }) {
                Text("Files (${sess.transfers.size})")
            }
            Spacer(Modifier.width(4.dp))
            OutlinedButton(onClick = onToggleAudioMuted) {
                Text(if (state.audioMuted) "Unmute" else "Mute")
            }
            Spacer(Modifier.width(4.dp))
            Button(
                onClick = onEmergencyDisconnect,
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
            ) { Text("Disconnect") }
        }

        if (sess.relayed) {
            Card(
                colors = CardDefaults.cardColors(
                    containerColor = Color(0xFFF59E0B).copy(alpha = 0.16f)
                ),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    "Relayed Connection: Direct P2P could not traverse NAT, so encrypted traffic is flowing via your configured TURN relay (${sess.transportLabel}).",
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(10.dp)
                )
            }
        }

        if (showTransfers) {
            FileTransferCard(
                fileTransferAllowed = sess.permissions.fileTransfer,
                transfers = sess.transfers,
                onPickAndSendFile = onPickAndSendFile,
                onPauseTransfer = onPauseTransfer,
                onResumeTransfer = onResumeTransfer,
                onCancelTransfer = onCancelTransfer
            )
        }

        if (sess.role == "host") {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Live Android Screen Host Active", fontWeight = FontWeight.Bold)
                    Text("Remote partner: ${sess.peerDeviceId}", style = MaterialTheme.typography.bodySmall)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Allow Remote Touch/Input", modifier = Modifier.weight(1f))
                        Switch(
                            checked = sess.permissions.remoteInput,
                            onCheckedChange = {
                                onUpdatePermissions(sess.permissions.copy(remoteInput = it))
                            }
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Allow File Transfer", modifier = Modifier.weight(1f))
                        Switch(
                            checked = sess.permissions.fileTransfer,
                            onCheckedChange = {
                                onUpdatePermissions(sess.permissions.copy(fileTransfer = it))
                            }
                        )
                    }
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text("Allow Audio Playback Capture", modifier = Modifier.weight(1f))
                        Switch(
                            checked = sess.permissions.audioStream,
                            onCheckedChange = {
                                onUpdatePermissions(sess.permissions.copy(audioStream = it))
                            }
                        )
                    }
                    OutlinedButton(onClick = onPushClipboard) { Text("Send Foreground Clipboard Text") }
                }
            }
        } else {
            if (sess.permissions.remoteInput) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    OutlinedTextField(
                        value = textInputDraft,
                        onValueChange = { textInputDraft = it },
                        label = { Text("Type text to remote device") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        enabled = textInputDraft.isNotEmpty(),
                        onClick = {
                            val json = JSONObject().apply {
                                put("TextInput", JSONObject().apply {
                                    put("utf8_text", textInputDraft)
                                })
                            }.toString()
                            onSendInputJson(json)
                            textInputDraft = ""
                        }
                    ) { Text("Send") }
                }
            }
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .background(Color.Black, RoundedCornerShape(10.dp))
            ) {
                if (remoteRgbaBitmap != null) {
                    Image(
                        bitmap = remoteRgbaBitmap.asImageBitmap(),
                        contentDescription = "Remote desktop",
                        modifier = Modifier.fillMaxSize()
                    )
                } else {
                    AndroidView(
                        factory = { ctx ->
                            SurfaceView(ctx).apply {
                                holder.addCallback(object : SurfaceHolder.Callback {
                                    override fun surfaceCreated(h: SurfaceHolder) = onAttachSurface(h.surface)
                                    override fun surfaceChanged(h: SurfaceHolder, f: Int, w: Int, hh: Int) {}
                                    override fun surfaceDestroyed(h: SurfaceHolder) = onAttachSurface(null)
                                })
                                setOnTouchListener { v, motion ->
                                    if (!sess.permissions.remoteInput) return@setOnTouchListener false
                                    val xn = (motion.x / v.width.coerceAtLeast(1)).coerceIn(0f, 1f)
                                    val yn = (motion.y / v.height.coerceAtLeast(1)).coerceIn(0f, 1f)
                                    val act = when (motion.actionMasked) {
                                        MotionEvent.ACTION_DOWN -> "Down"
                                        MotionEvent.ACTION_MOVE -> "Move"
                                        MotionEvent.ACTION_UP -> "Up"
                                        else -> "Cancel"
                                    }
                                    val json = JSONObject().apply {
                                        put("Touch", JSONObject().apply {
                                            put("pointer_id", 0)
                                            put("action", act)
                                            put("x_norm", xn.toDouble())
                                            put("y_norm", yn.toDouble())
                                        })
                                    }.toString()
                                    onSendInputJson(json)
                                    true
                                }
                            }
                        },
                        modifier = Modifier.fillMaxSize()
                    )
                }
            }
        }
    }
}

@Composable
private fun FileTransferCard(
    fileTransferAllowed: Boolean,
    transfers: List<AndroidTransferItem>,
    onPickAndSendFile: () -> Unit,
    onPauseTransfer: (Long) -> Unit,
    onResumeTransfer: (Long) -> Unit,
    onCancelTransfer: (Long) -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text("Encrypted File Transfer (BLAKE3)", fontWeight = FontWeight.Bold)
                Button(enabled = fileTransferAllowed, onClick = onPickAndSendFile) {
                    Text("Send File")
                }
            }
            if (!fileTransferAllowed) {
                Text("File transfer is disabled by session permissions.", style = MaterialTheme.typography.bodySmall)
            }
            transfers.forEach { t ->
                val pct = if (t.totalBytes > 0L) {
                    (t.bytesTransferred.toFloat() / t.totalBytes.toFloat()).coerceIn(0f, 1f)
                } else if (t.state == "Completed") 1f else 0f
                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text("${t.direction}: ${t.relativePath} (${t.state}${if (t.verified) " · Verified" else ""})", style = MaterialTheme.typography.bodySmall)
                    LinearProgressIndicator(progress = { pct }, modifier = Modifier.fillMaxWidth())
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        if (t.state == "Active") {
                            OutlinedButton(onClick = { onPauseTransfer(t.transferId) }) { Text("Pause") }
                        }
                        if (t.state == "Paused") {
                            OutlinedButton(onClick = { onResumeTransfer(t.transferId) }) { Text("Resume") }
                        }
                        if (t.state == "Active" || t.state == "Paused" || t.state == "PendingOffer") {
                            OutlinedButton(onClick = { onCancelTransfer(t.transferId) }) { Text("Cancel") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun IncomingApprovalDialog(
    incoming: PendingIncomingItem,
    onRespond: (String, Boolean, AndroidPermissionsState) -> Unit
) {
    var perms by remember(incoming.requestId) { mutableStateOf(incoming.requestedPermissions) }
    AlertDialog(
        onDismissRequest = { onRespond(incoming.requestId, false, perms) },
        title = { Text("Incoming Connection: ${incoming.peerName}") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Safety Code: ${incoming.sasCode}", fontWeight = FontWeight.Bold)
                Text("Route: ${incoming.routeHint}")
                Text("ID: ${incoming.peerNumeric}", fontFamily = FontFamily.Monospace)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = perms.remoteInput, onCheckedChange = { perms = perms.copy(remoteInput = it) })
                    Text("Allow Touch/Input Control")
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = perms.audioStream, onCheckedChange = { perms = perms.copy(audioStream = it) })
                    Text("Allow Audio Sharing")
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = perms.clipboardSync, onCheckedChange = { perms = perms.copy(clipboardSync = it) })
                    Text("Allow Clipboard")
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = perms.fileTransfer, onCheckedChange = { perms = perms.copy(fileTransfer = it) })
                    Text("Allow File Transfer")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = { onRespond(incoming.requestId, false, perms) }) {
                Text("Reject")
            }
        },
        confirmButton = {
            Button(onClick = { onRespond(incoming.requestId, true, perms) }) {
                Text("Accept")
            }
        }
    )
}

@Composable
private fun SettingsTab(
    state: AndroidUiState,
    onSave: (AndroidSettingsState, String?) -> Unit,
    onOpenAccessibilitySettings: () -> Unit
) {
    var devName by remember { mutableStateOf(state.settings.deviceName) }
    var sigUrl by remember { mutableStateOf(state.settings.signalingUrl) }
    var discUrl by remember { mutableStateOf(state.settings.discoveryUrl) }
    var stunStr by remember { mutableStateOf(state.settings.stunServers.joinToString(", ")) }
    var turnUrlStr by remember { mutableStateOf(state.settings.turnUrls.joinToString(", ")) }
    var allowRelay by remember { mutableStateOf(state.settings.allowRelayFallback) }
    var enableMdns by remember { mutableStateOf(state.settings.enableMdns) }
    var unattended by remember { mutableStateOf(state.settings.unattendedAccessEnabled) }
    var unattendedPw by remember { mutableStateOf("") }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text("Android Permissions & Security", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        OutlinedButton(onClick = onOpenAccessibilitySettings, modifier = Modifier.fillMaxWidth()) {
            Text(
                if (state.accessibilityEnabled) "Accessibility Input Enabled (Manage)"
                else "Enable Accessibility Service for Remote Touch"
            )
        }

        OutlinedTextField(value = devName, onValueChange = { devName = it }, label = { Text("Device Name") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = sigUrl, onValueChange = { sigUrl = it }, label = { Text("Self-Hosted Signaling URL (wss://...)") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = discUrl, onValueChange = { discUrl = it }, label = { Text("Self-Hosted Discovery URL (https://...)") }, modifier = Modifier.fillMaxWidth())
        OutlinedTextField(value = stunStr, onValueChange = { stunStr = it }, label = { Text("STUN URLs (comma-separated)") }, modifier = Modifier.fillMaxWidth())

        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = enableMdns, onCheckedChange = { enableMdns = it })
            Spacer(Modifier.width(8.dp))
            Text("Enable LAN mDNS Discovery")
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = allowRelay, onCheckedChange = { allowRelay = it })
            Spacer(Modifier.width(8.dp))
            Text("Allow configured TURN relay fallback if direct P2P fails")
        }

        OutlinedTextField(value = turnUrlStr, onValueChange = { turnUrlStr = it }, label = { Text("User-Configured TURN Relay URLs") }, modifier = Modifier.fillMaxWidth())

        Row(verticalAlignment = Alignment.CenterVertically) {
            Switch(checked = unattended, onCheckedChange = { unattended = it })
            Spacer(Modifier.width(8.dp))
            Text("Enable Unattended Access (OFF by default)")
        }
        OutlinedTextField(
            value = unattendedPw,
            onValueChange = { unattendedPw = it },
            label = { Text("Unattended Password (Argon2id hashed)") },
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )

        Button(
            onClick = {
                onSave(
                    state.settings.copy(
                        deviceName = devName,
                        enableMdns = enableMdns,
                        discoveryUrl = discUrl,
                        signalingUrl = sigUrl,
                        stunServers = stunStr.split(",").map { it.trim() }.filter { it.isNotEmpty() },
                        turnUrls = turnUrlStr.split(",").map { it.trim() }.filter { it.isNotEmpty() },
                        allowRelayFallback = allowRelay,
                        unattendedAccessEnabled = unattended
                    ),
                    unattendedPw.ifBlank { null }
                )
                unattendedPw = ""
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Text("Save Settings")
        }
    }
}
