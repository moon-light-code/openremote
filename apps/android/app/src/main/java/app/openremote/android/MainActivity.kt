package app.openremote.android

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.openremote.android.ui.OpenRemoteRoot
import app.openremote.android.ui.OpenRemoteTheme

class MainActivity : ComponentActivity() {

    private lateinit var repo: OpenRemoteRepository

    private val projectionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        if (res.resultCode == RESULT_OK && res.data != null) {
            val svcIntent = Intent(this, ScreenShareService::class.java).apply {
                action = ScreenShareService.ACTION_START
                putExtra(ScreenShareService.EXTRA_RESULT_CODE, res.resultCode)
                putExtra(ScreenShareService.EXTRA_RESULT_DATA, res.data)
            }
            ContextCompat.startForegroundService(this, svcIntent)
        }
    }

    private val permissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { _ ->
        requestScreenCaptureAndHost()
    }

    private val filePickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            repo.sendFileFromUri(uri)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        repo = (application as OpenRemoteApp).repository

        setContent {
            val uiState by repo.uiState.collectAsStateWithLifecycle()
            val remoteBmp by repo.remoteRgbaBitmap.collectAsStateWithLifecycle()

            OpenRemoteTheme(darkTheme = uiState.darkTheme) {
                OpenRemoteRoot(
                    state = uiState,
                    remoteRgbaBitmap = remoteBmp,
                    onStartHostingWithConsent = { requestHostingConsent() },
                    onStopHosting = { repo.stopHosting() },
                    onGeneratePassword = { repo.generateTempPassword() },
                    onRotateIdentity = { repo.rotateIdentity() },
                    onConnect = { id, pw, perms -> repo.connectToPeer(id, pw, perms) },
                    onRespondIncoming = { reqId, accept, perms ->
                        repo.respondIncoming(reqId, accept, perms)
                    },
                    onUpdatePermissions = { perms -> repo.updatePermissions(perms) },
                    onEmergencyDisconnect = { repo.emergencyDisconnect() },
                    onAttachSurface = { surface -> repo.attachDecoderSurface(surface) },
                    onSendInputJson = { json -> repo.sendInputJson(json) },
                    onPushClipboard = { repo.pushForegroundClipboard() },
                    onPickAndSendFile = { filePickerLauncher.launch(arrayOf("*/*")) },
                    onPauseTransfer = { id -> repo.pauseTransfer(id) },
                    onResumeTransfer = { id -> repo.resumeTransfer(id) },
                    onCancelTransfer = { id -> repo.cancelTransfer(id) },
                    onToggleAudioMuted = { repo.toggleAudioMuted() },
                    onToggleTheme = { repo.toggleTheme() },
                    onOpenAccessibilitySettings = {
                        startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
                    },
                    onSaveSettings = { s, pw -> repo.saveSettings(s, pw) },
                    onDismissError = { repo.dismissError() }
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        repo.refreshAccessibilityStatus()
    }

    private fun requestHostingConsent() {
        val needed = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.POST_NOTIFICATIONS
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed += Manifest.permission.RECORD_AUDIO
        }
        if (needed.isNotEmpty()) {
            permissionLauncher.launch(needed.toTypedArray())
        } else {
            requestScreenCaptureAndHost()
        }
    }

    private fun requestScreenCaptureAndHost() {
        repo.startHosting()
        val mgr = getSystemService(MediaProjectionManager::class.java)
        projectionLauncher.launch(mgr.createScreenCaptureIntent())
    }
}
