package app.openremote.android

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.GestureDescription
import android.graphics.Path
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import org.json.JSONObject
import java.lang.ref.WeakReference

/**
 * Explicit opt-in AccessibilityService used strictly when the user enables it in
 * Android System Settings AND grants input permission in an active remote session.
 *
 * Respects Android OS security boundaries: protected windows (e.g., FLAG_SECURE,
 * biometric prompts, and permission dialogs) cannot be controlled remotely.
 */
class OpenRemoteAccessibilityService : AccessibilityService() {

    companion object {
        @Volatile
        private var instanceRef: WeakReference<OpenRemoteAccessibilityService>? = null

        fun isServiceEnabled(): Boolean = instanceRef?.get() != null

        fun dispatchRemoteInput(inputJson: String): Boolean {
            val service = instanceRef?.get() ?: return false
            return service.handleInputJson(inputJson)
        }
    }

    private var activePath: Path? = null
    private var lastX = 0f
    private var lastY = 0f
    private var gestureStartTimeMs = 0L

    override fun onServiceConnected() {
        super.onServiceConnected()
        instanceRef = WeakReference(this)
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        // Event stream intentionally unused; service activates only for explicit user-approved input.
    }

    override fun onInterrupt() {
        activePath = null
    }

    override fun onDestroy() {
        instanceRef = null
        super.onDestroy()
    }

    private fun handleInputJson(raw: String): Boolean {
        return try {
            val obj = JSONObject(raw)
            val dm = resources.displayMetrics
            val w = dm.widthPixels.toFloat().coerceAtLeast(1f)
            val h = dm.heightPixels.toFloat().coerceAtLeast(1f)

            when {
                obj.has("Touch") -> {
                    val t = obj.getJSONObject("Touch")
                    val x = (t.getDouble("x_norm").toFloat().coerceIn(0f, 1f)) * w
                    val y = (t.getDouble("y_norm").toFloat().coerceIn(0f, 1f)) * h
                    when (t.getString("action")) {
                        "Down" -> {
                            lastX = x
                            lastY = y
                            gestureStartTimeMs = System.currentTimeMillis()
                            activePath = Path().apply { moveTo(x, y) }
                            true
                        }
                        "Move" -> {
                            activePath?.lineTo(x, y)
                            lastX = x
                            lastY = y
                            true
                        }
                        "Up" -> {
                            val p = activePath ?: Path().apply { moveTo(x, y) }
                            p.lineTo(x.coerceAtLeast(0f), y.coerceAtLeast(0f))
                            activePath = null
                            val elapsed = (System.currentTimeMillis() - gestureStartTimeMs).coerceIn(40L, 1200L)
                            dispatchStroke(p, elapsed)
                        }
                        else -> {
                            activePath = null
                            true
                        }
                    }
                }
                obj.has("MouseButton") -> {
                    val mb = obj.getJSONObject("MouseButton")
                    if (!mb.getBoolean("pressed") && mb.getString("button") == "Left") {
                        tapAt(lastX.coerceIn(1f, w - 1f), lastY.coerceIn(1f, h - 1f))
                    } else true
                }
                obj.has("MouseMove") -> {
                    val mm = obj.getJSONObject("MouseMove")
                    lastX = (mm.getDouble("x_norm").toFloat().coerceIn(0f, 1f)) * w
                    lastY = (mm.getDouble("y_norm").toFloat().coerceIn(0f, 1f)) * h
                    true
                }
                obj.has("MouseScroll") -> {
                    val ms = obj.getJSONObject("MouseScroll")
                    val dy = ms.getDouble("delta_y").toFloat()
                    val cx = w * 0.5f
                    val cy = h * 0.5f
                    val endY = (cy + dy * h * 0.2f).coerceIn(40f, h - 40f)
                    val p = Path().apply {
                        moveTo(cx, cy)
                        lineTo(cx, endY)
                    }
                    dispatchStroke(p, 220L)
                }
                obj.has("TextInput") -> {
                    val text = obj.getJSONObject("TextInput").getString("utf8_text")
                    injectText(text)
                }
                obj.has("GlobalAction") -> {
                    when (obj.getString("GlobalAction")) {
                        "Back" -> performGlobalAction(GLOBAL_ACTION_BACK)
                        "Home" -> performGlobalAction(GLOBAL_ACTION_HOME)
                        "Recents" -> performGlobalAction(GLOBAL_ACTION_RECENTS)
                        "Notifications" -> performGlobalAction(GLOBAL_ACTION_NOTIFICATIONS)
                        else -> false
                    }
                }
                else -> false
            }
        } catch (_: Exception) {
            false
        }
    }

    private fun tapAt(x: Float, y: Float): Boolean {
        val path = Path().apply { moveTo(x, y) }
        return dispatchStroke(path, 55L)
    }

    private fun dispatchStroke(path: Path, durationMs: Long): Boolean {
        val gesture = GestureDescription.Builder()
            .addStroke(GestureDescription.StrokeDescription(path, 0L, durationMs))
            .build()
        return dispatchGesture(gesture, null, null)
    }

    private fun injectText(text: String): Boolean {
        val root = rootInActiveWindow ?: return false
        val focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT) ?: return false
        val existing = focused.text?.toString() ?: ""
        val bundle = Bundle().apply {
            putCharSequence(
                AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                existing + text
            )
        }
        return focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, bundle)
    }
}
