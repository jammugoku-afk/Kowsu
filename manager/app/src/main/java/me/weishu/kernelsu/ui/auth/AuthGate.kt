package me.weishu.kernelsu.ui.auth

import android.content.Context
import android.media.MediaDrm
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import java.security.MessageDigest
import java.util.UUID
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.weishu.kernelsu.BuildConfig
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

private const val PREFS = "kowsu_auth"
private const val KEY_LICENSE = "license_key"
private const val KEY_TOKEN = "token"
private const val KEY_EXPIRES = "expires_at"

private fun sha256Hex(text: String): String =
    MessageDigest.getInstance("SHA-256").digest(text.toByteArray())
        .joinToString("") { "%02x".format(it) }

/**
 * Stable per-device fingerprint. Widevine device id survives uninstall and
 * signing-key/package changes; Android ID is the fallback. Only the hash
 * ever leaves the device.
 */
private fun deviceId(context: Context): String {
    val widevine = runCatching {
        val drm = MediaDrm(UUID.fromString("edef8ba9-79d6-4ace-a3c8-27dcd51d21ed"))
        val id = drm.getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID)
        drm.close()
        id.joinToString("") { "%02x".format(it) }
    }.getOrNull()
    val androidId = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
    return sha256Hex("kowsu-device:${widevine ?: androidId ?: "unknown"}")
}

private sealed interface AuthResult {
    data class Ok(val token: String, val expiresAt: Long) : AuthResult
    data class Fail(val message: String) : AuthResult
}

private suspend fun callAuth(context: Context, key: String): AuthResult = withContext(Dispatchers.IO) {
    val base = BuildConfig.KOWSU_AUTH_URL.trimEnd('/')
    if (base.isEmpty()) return@withContext AuthResult.Fail("Authentication server is not configured in this build.")
    val body = JSONObject()
        .put("key", key.trim().uppercase())
        .put("device_id", deviceId(context))
        .toString()
        .toRequestBody("application/json".toMediaType())
    val request = Request.Builder().url("$base/activate").post(body).build()
    runCatching {
        OkHttpClient().newCall(request).execute().use { response ->
            val json = JSONObject(response.body?.string().orEmpty())
            if (json.optBoolean("ok")) {
                AuthResult.Ok(json.getString("token"), json.optLong("expires_at"))
            } else {
                AuthResult.Fail(
                    when (json.optString("error")) {
                        "invalid_key" -> "Invalid key. Check and try again."
                        "device_mismatch" -> "This key is already activated on another device."
                        "key_revoked" -> "This key has been revoked."
                        "key_expired" -> "This key has expired."
                        else -> "Activation failed. Try again."
                    }
                )
            }
        }
    }.getOrElse { AuthResult.Fail("No connection. Internet is required to activate.") }
}

private fun saveAuth(context: Context, key: String, result: AuthResult.Ok) {
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        .putString(KEY_LICENSE, key.trim().uppercase())
        .putString(KEY_TOKEN, result.token)
        .putLong(KEY_EXPIRES, result.expiresAt)
        .apply()
}

/**
 * Shows [content] only after this device is activated with a valid key.
 * Existing app UI/features are untouched — this only gates entry.
 * A stored token gives 7 days of offline use; when online the key is
 * re-verified against the server on launch.
 */
@Composable
fun AuthGate(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences(PREFS, Context.MODE_PRIVATE) }
    var unlocked by remember { mutableStateOf(false) }
    var checking by remember { mutableStateOf(true) }
    var error by remember { mutableStateOf<String?>(null) }
    var keyInput by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        val savedKey = prefs.getString(KEY_LICENSE, null)
        val expiresAt = prefs.getLong(KEY_EXPIRES, 0L)
        if (savedKey != null) {
            when (val result = callAuth(context, savedKey)) {
                is AuthResult.Ok -> {
                    saveAuth(context, savedKey, result)
                    unlocked = true
                }
                is AuthResult.Fail -> {
                    // Offline grace: keep working until the stored token expires.
                    val offline = result.message.startsWith("No connection")
                    if (offline && expiresAt > System.currentTimeMillis() / 1000) {
                        unlocked = true
                    } else {
                        error = result.message
                    }
                }
            }
        }
        checking = false
    }

    when {
        unlocked -> content()
        checking -> Column(
            modifier = Modifier.fillMaxSize(),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) { CircularProgressIndicator() }
        else -> Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            verticalArrangement = Arrangement.Center,
        ) {
            Text("Activation required", style = MaterialTheme.typography.headlineSmall)
            Spacer(Modifier.height(8.dp))
            Text(
                "Enter your key to continue. One key works on one device only.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Spacer(Modifier.height(16.dp))
            OutlinedTextField(
                value = keyInput,
                onValueChange = { keyInput = it; error = null },
                label = { Text("KOWSU-XXXX-XXXX-XXXX-XXXX") },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            error?.let {
                Spacer(Modifier.height(8.dp))
                Text(it, color = MaterialTheme.colorScheme.error)
            }
            Spacer(Modifier.height(16.dp))
            Button(
                enabled = !busy && keyInput.isNotBlank(),
                modifier = Modifier.fillMaxWidth(),
                onClick = {
                    busy = true
                    scope.launch {
                        when (val result = callAuth(context, keyInput)) {
                            is AuthResult.Ok -> {
                                saveAuth(context, keyInput, result)
                                unlocked = true
                            }
                            is AuthResult.Fail -> error = result.message
                        }
                        busy = false
                    }
                },
            ) { Text(if (busy) "Activating…" else "Activate") }
        }
    }
}
