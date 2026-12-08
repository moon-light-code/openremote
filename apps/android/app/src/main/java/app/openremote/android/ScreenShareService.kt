package app.openremote.android

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.hardware.display.VirtualDisplay
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.media.MediaCodec
import android.media.MediaCodecInfo
import android.media.MediaFormat
import android.media.projection.MediaProjection
import android.media.projection.MediaProjectionManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.view.Surface
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicBoolean

class ScreenShareService : Service() {

    companion object {
        const val ACTION_START = "app.openremote.android.START_SHARE"
        const val ACTION_STOP = "app.openremote.android.STOP_SHARE"
        const val EXTRA_RESULT_CODE = "result_code"
        const val EXTRA_RESULT_DATA = "result_data"
        private const val CHANNEL_ID = "openremote_screen_share"
        private const val NOTIF_ID = 4101
    }

    private val running = AtomicBoolean(false)
    private var projection: MediaProjection? = null
    private var virtualDisplay: VirtualDisplay? = null
    private var encoder: MediaCodec? = null
    private var inputSurface: Surface? = null
    private var audioRecord: AudioRecord? = null

    private var encodeWidth = 720
    private var encodeHeight = 1280

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                (application as? OpenRemoteApp)?.repository?.emergencyDisconnect()
                stopCaptureAndSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val resultCode = intent.getIntExtra(EXTRA_RESULT_CODE, Activity.RESULT_CANCELED)
                val resultData: Intent? = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(EXTRA_RESULT_DATA, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(EXTRA_RESULT_DATA)
                }

                // Foreground notification MUST start BEFORE calling getMediaProjection on Android 14+.
                createChannel()
                startForeground(
                    NOTIF_ID,
                    buildNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
                )

                if (resultCode != Activity.RESULT_OK || resultData == null) {
                    stopSelf()
                    return START_NOT_STICKY
                }

                startCapturePipeline(resultCode, resultData)
            }
        }
        return START_NOT_STICKY
    }

    private fun startCapturePipeline(resultCode: Int, resultData: Intent) {
        if (!running.compareAndSet(false, true)) return

        val dm = resources.displayMetrics
        val rawW = dm.widthPixels.coerceAtLeast(360)
        val rawH = dm.heightPixels.coerceAtLeast(640)
        val scale = if (rawW > 1080) 1080f / rawW else 1f
        encodeWidth = ((rawW * scale).toInt() and 0xFFFE).coerceAtLeast(360)
        encodeHeight = ((rawH * scale).toInt() and 0xFFFE).coerceAtLeast(640)

        val mgr = getSystemService(MediaProjectionManager::class.java)
        val proj = mgr.getMediaProjection(resultCode, resultData)
        projection = proj

        proj.registerCallback(
            object : MediaProjection.Callback() {
                override fun onStop() {
                    stopCaptureAndSelf()
                }
            },
            Handler(Looper.getMainLooper())
        )

        val fmt = MediaFormat.createVideoFormat(
            MediaFormat.MIMETYPE_VIDEO_AVC,
            encodeWidth,
            encodeHeight
        ).apply {
            setInteger(
                MediaFormat.KEY_COLOR_FORMAT,
                MediaCodecInfo.CodecCapabilities.COLOR_FormatSurface
            )
            setInteger(MediaFormat.KEY_BIT_RATE, 2_400_000)
            setInteger(MediaFormat.KEY_FRAME_RATE, 30)
            setInteger(MediaFormat.KEY_I_FRAME_INTERVAL, 2)
        }

        val codec = MediaCodec.createEncoderByType(MediaFormat.MIMETYPE_VIDEO_AVC)
        codec.configure(fmt, null, null, MediaCodec.CONFIGURE_FLAG_ENCODE)
        val surface = codec.createInputSurface()
        codec.start()

        encoder = codec
        inputSurface = surface

        virtualDisplay = proj.createVirtualDisplay(
            "OpenRemoteDisplay",
            encodeWidth,
            encodeHeight,
            dm.densityDpi,
            DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
            surface,
            null,
            null
        )

        val repo = (application as OpenRemoteApp).repository
        val startNs = System.nanoTime()

        Thread {
            drainVideoEncoder(codec, repo, startNs)
        }.start()

        startPlaybackAudioCapture(proj, repo, startNs)
    }

    private fun drainVideoEncoder(
        codec: MediaCodec,
        repo: OpenRemoteRepository,
        startNs: Long
    ) {
        val info = MediaCodec.BufferInfo()
        var spsPpsHeader: ByteArray? = null

        while (running.get()) {
            try {
                val idx = codec.dequeueOutputBuffer(info, 25_000L)
                if (idx >= 0) {
                    val buf = codec.getOutputBuffer(idx)
                    if (buf != null && info.size > 0) {
                        buf.position(info.offset)
                        buf.limit(info.offset + info.size)
                        val chunk = ByteArray(info.size)
                        buf.get(chunk)

                        if ((info.flags and MediaCodec.BUFFER_FLAG_CODEC_CONFIG) != 0) {
                            spsPpsHeader = chunk
                        } else {
                            val isKey = (info.flags and MediaCodec.BUFFER_FLAG_KEY_FRAME) != 0
                            val payload = if (isKey && spsPpsHeader != null) {
                                spsPpsHeader!! + chunk
                            } else {
                                chunk
                            }
                            val tsUs = ((System.nanoTime() - startNs) / 1000L).coerceAtLeast(0L)
                            repo.pushHostH264Frame(
                                encodeWidth,
                                encodeHeight,
                                isKey,
                                tsUs,
                                payload
                            )
                        }
                    }
                    codec.releaseOutputBuffer(idx, false)
                }
            } catch (_: Exception) {
                break
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun startPlaybackAudioCapture(
        proj: MediaProjection,
        repo: OpenRemoteRepository,
        startNs: Long
    ) {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO)
            != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        try {
            val sampleRate = 48_000
            val config = AudioPlaybackCaptureConfiguration.Builder(proj)
                .addMatchingUsage(AudioAttributes.USAGE_MEDIA)
                .addMatchingUsage(AudioAttributes.USAGE_GAME)
                .build()
            val format = AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(AudioFormat.CHANNEL_IN_STEREO)
                .build()
            val minBuf = AudioRecord.getMinBufferSize(
                sampleRate,
                AudioFormat.CHANNEL_IN_STEREO,
                AudioFormat.ENCODING_PCM_16BIT
            ).coerceAtLeast(4096)

            val recorder = AudioRecord.Builder()
                .setAudioFormat(format)
                .setBufferSizeInBytes(minBuf * 2)
                .setAudioPlaybackCaptureConfig(config)
                .build()
            audioRecord = recorder
            recorder.startRecording()

            Thread {
                val pcmBuf = ByteArray(3840) // 20ms stereo 48kHz S16LE
                while (running.get()) {
                    val read = recorder.read(pcmBuf, 0, pcmBuf.size)
                    if (read > 0) {
                        val tsUs = ((System.nanoTime() - startNs) / 1000L).coerceAtLeast(0L)
                        repo.pushHostPcmAudio(sampleRate, 2, tsUs, pcmBuf.copyOf(read))
                    }
                }
            }.start()
        } catch (_: Exception) {
            // Device policy or app opted out via ALLOW_CAPTURE_BY_NONE; continue video-only cleanly.
        }
    }

    private fun stopCaptureAndSelf() {
        running.set(false)
        try {
            audioRecord?.stop()
            audioRecord?.release()
        } catch (_: Exception) {
        }
        audioRecord = null
        try {
            virtualDisplay?.release()
        } catch (_: Exception) {
        }
        virtualDisplay = null
        try {
            encoder?.stop()
            encoder?.release()
        } catch (_: Exception) {
        }
        encoder = null
        try {
            inputSurface?.release()
        } catch (_: Exception) {
        }
        inputSurface = null
        try {
            projection?.stop()
        } catch (_: Exception) {
        }
        projection = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        stopCaptureAndSelf()
        super.onDestroy()
    }

    private fun createChannel() {
        val mgr = getSystemService(NotificationManager::class.java)
        val ch = NotificationChannel(
            CHANNEL_ID,
            "OpenRemote Active Session",
            NotificationManager.IMPORTANCE_HIGH
        )
        ch.description = "Displays when your Android screen is being shared over P2P"
        mgr.createNotificationChannel(ch)
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this,
            1,
            Intent(this, ScreenShareService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.presence_video_online)
            .setContentTitle("OpenRemote Screen Sharing Active")
            .setContentText("Your screen is actively streamed via E2E-encrypted P2P. Tap Disconnect anytime.")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .addAction(
                android.R.drawable.ic_menu_close_clear_cancel,
                "Emergency Disconnect",
                stopIntent
            )
            .build()
    }
}
