package me.weishu.kernelsu.ui.auth

import android.content.Context
import android.content.pm.PackageManager
import android.media.MediaDrm
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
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
import java.io.File
import java.io.IOException
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.UUID
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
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
private const val APP_ID = "kowsu"

// Legacy plaintext keys (pre-hardening). Migrated to the encrypted keys
// below on first launch, then removed.
private const val KEY_LICENSE = "license_key"
private const val KEY_TOKEN = "token"
private const val KEY_LICENSE_ENC = "license_key_enc"
private const val KEY_TOKEN_ENC = "token_enc"
private const val KEY_EXPIRES = "expires_at"

private const val DEVICE_KEY_ALIAS = "kowsu_auth_device_key"
private const val STORAGE_KEY_ALIAS = "kowsu_auth_storage"
private const val GCM_IV_BYTES = 12
private const val GCM_TAG_BITS = 128

// Generic messages only: never reveal which check failed.
private const val GENERIC_ERROR = "Activation failed. Check key and device, then try again."
private const val NO_CONNECTION_ERROR = "No connection. Internet is required to activate."

private val httpClient: OkHttpClient = OkHttpClient.Builder()
    .connectTimeout(10, TimeUnit.SECONDS)
    .readTimeout(15, TimeUnit.SECONDS)
    .writeTimeout(15, TimeUnit.SECONDS)
    .build()

// BEGIN base-url (differs per app)
private fun baseUrl(): String = BuildConfig.KOWSU_AUTH_URL.trimEnd('/')
// END base-url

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

// ---------------------------------------------------------------------------
// Device signing key (Android Keystore EC P-256)
// ---------------------------------------------------------------------------

private fun loadKeyStore(): KeyStore =
    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

/**
 * Per-install EC P-256 keypair in the Android Keystore. The private key
 * never leaves the Keystore; the server binds the public key to the
 * license on first activation and verifies a fresh signature after that.
 */
private fun deviceKeyPair(): KeyPair {
    val keyStore = loadKeyStore()
    val existing = keyStore.getEntry(DEVICE_KEY_ALIAS, null) as? KeyStore.PrivateKeyEntry
    if (existing != null) {
        return KeyPair(existing.certificate.publicKey, existing.privateKey)
    }
    val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
    generator.initialize(
        KeyGenParameterSpec.Builder(DEVICE_KEY_ALIAS, KeyProperties.PURPOSE_SIGN)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .build()
    )
    return generator.generateKeyPair()
}

/** Converts a DER ECDSA signature (SEQUENCE of two INTEGERs) to raw r||s. */
private fun derToRawSignature(der: ByteArray): ByteArray {
    var offset = 0
    fun readLength(): Int {
        val first = der[offset++].toInt() and 0xFF
        if (first and 0x80 == 0) return first
        var length = 0
        repeat(first and 0x7F) {
            length = (length shl 8) or (der[offset++].toInt() and 0xFF)
        }
        return length
    }
    fun readInteger(): ByteArray {
        require(der[offset++].toInt() and 0xFF == 0x02) { "bad DER integer" }
        val length = readLength()
        val bytes = der.copyOfRange(offset, offset + length)
        offset += length
        return bytes
    }
    require(der.isNotEmpty() && der[offset++].toInt() and 0xFF == 0x30) { "bad DER sequence" }
    readLength() // sequence length, not needed beyond skipping it
    val r = readInteger()
    val s = readInteger()
    val raw = ByteArray(64)
    copyComponent(r, raw, 0)
    copyComponent(s, raw, 32)
    return raw
}

private fun copyComponent(component: ByteArray, raw: ByteArray, destOffset: Int) {
    var start = 0
    while (start < component.size - 1 && component[start] == 0.toByte()) start++
    val length = component.size - start
    require(length <= 32) { "ECDSA component too large" }
    System.arraycopy(component, start, raw, destOffset + 32 - length, length)
}

private data class DeviceSignature(val publicKeyBase64: String, val signatureBase64: String)

/** Signs [message] with the device key; returns SPKI public key + raw r||s signature, both base64. */
private fun signMessage(message: String): DeviceSignature {
    val keyPair = deviceKeyPair()
    val signer = Signature.getInstance("SHA256withECDSA")
    signer.initSign(keyPair.private)
    signer.update(message.toByteArray(Charsets.UTF_8))
    val derSignature = signer.sign()
    val spki = keyPair.public.encoded ?: throw IllegalStateException("no SPKI encoding")
    return DeviceSignature(
        publicKeyBase64 = Base64.encodeToString(spki, Base64.NO_WRAP),
        signatureBase64 = Base64.encodeToString(derToRawSignature(derSignature), Base64.NO_WRAP),
    )
}

// ---------------------------------------------------------------------------
// Encrypted storage (AES-256-GCM, key in Android Keystore)
// ---------------------------------------------------------------------------

private fun storageKey(): SecretKey {
    val keyStore = loadKeyStore()
    val existing = keyStore.getEntry(STORAGE_KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
    if (existing != null) return existing.secretKey
    val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    generator.init(
        KeyGenParameterSpec.Builder(
            STORAGE_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
    )
    return generator.generateKey()
}

/** Returns base64(iv + ciphertext), or null if encryption is unavailable. */
private fun encryptValue(plain: String): String? = runCatching {
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.ENCRYPT_MODE, storageKey())
    val iv = cipher.iv
    val ciphertext = cipher.doFinal(plain.toByteArray(Charsets.UTF_8))
    Base64.encodeToString(iv + ciphertext, Base64.NO_WRAP)
}.getOrNull()

private fun decryptValue(encoded: String): String? = runCatching {
    val raw = Base64.decode(encoded, Base64.NO_WRAP)
    require(raw.size > GCM_IV_BYTES) { "stored value too short" }
    val iv = raw.copyOfRange(0, GCM_IV_BYTES)
    val ciphertext = raw.copyOfRange(GCM_IV_BYTES, raw.size)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, storageKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
    String(cipher.doFinal(ciphertext), Charsets.UTF_8)
}.getOrNull()

private suspend fun saveAuth(context: Context, key: String, result: AuthResult.Ok) {
    withContext(Dispatchers.IO) {
        val editor = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
        // Never write plaintext. If encryption is unavailable the session
        // still unlocks; the user is simply asked for the key next launch.
        encryptValue(key.trim().uppercase())?.let { editor.putString(KEY_LICENSE_ENC, it) }
        encryptValue(result.token)?.let { editor.putString(KEY_TOKEN_ENC, it) }
        editor.remove(KEY_LICENSE)
        editor.remove(KEY_TOKEN)
        editor.putLong(KEY_EXPIRES, result.expiresAt)
        editor.apply()
    }
}

/**
 * Returns the stored license key, migrating any legacy plaintext
 * license/token to encrypted storage (and removing the plaintext) first.
 * Plaintext is only removed once its encrypted copy is stored, so a
 * broken Keystore cannot destroy the only copy of the credential.
 */
private suspend fun loadSavedLicense(context: Context): String? = withContext(Dispatchers.IO) {
    val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    prefs.getString(KEY_LICENSE_ENC, null)?.let { encoded ->
        decryptValue(encoded)?.let { return@withContext it }
        // Undecryptable (e.g. Keystore key lost): fall through to any
        // legacy plaintext, otherwise the user re-enters the key.
    }
    val legacyLicense = prefs.getString(KEY_LICENSE, null)
    val legacyToken = prefs.getString(KEY_TOKEN, null)
    if (legacyLicense != null || legacyToken != null) {
        val editor = prefs.edit()
        if (legacyLicense != null) {
            encryptValue(legacyLicense)?.let { encrypted ->
                editor.putString(KEY_LICENSE_ENC, encrypted)
                editor.remove(KEY_LICENSE)
            }
        }
        if (legacyToken != null) {
            encryptValue(legacyToken)?.let { encrypted ->
                editor.putString(KEY_TOKEN_ENC, encrypted)
                editor.remove(KEY_TOKEN)
            }
        }
        editor.apply()
    }
    legacyLicense
}

// ---------------------------------------------------------------------------
// Signing certificate + best-effort risk signals
// ---------------------------------------------------------------------------

/** Hex SHA-256 of the first signing certificate, or "" if unavailable. */
@Suppress("DEPRECATION")
private fun signingCertSha256(context: Context): String = runCatching {
    val packageManager = context.packageManager
    val certBytes: ByteArray? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageManager
                .getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        } else {
            packageManager
                .getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
                .signatures?.firstOrNull()?.toByteArray()
        }
    certBytes?.let { bytes ->
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
    } ?: ""
}.getOrDefault("")

private val ROOT_PATHS = listOf(
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
    "/system/app/SuperSU.apk", "/data/local/xbin/su", "/data/local/bin/su",
    "/system/sd/xbin/su", "/system/bin/failsafe/su", "/data/local/su",
)

private val HOOK_CLASSES = listOf(
    "de.robv.android.xposed.XposedBridge",
    "de.robv.android.xposed.XposedHelpers",
    "org.lsposed.lspd.core.Main",
    "io.github.libxposed.api.XposedInterface",
)

/** Best-effort signals for the server to weigh; never blocks locally. */
private fun riskSignals(): JSONObject {
    val root = runCatching {
        ROOT_PATHS.any { File(it).exists() } ||
            (Build.TAGS ?: "").contains("test-keys")
    }.getOrDefault(false)
    val hook = runCatching {
        HOOK_CLASSES.any { className ->
            runCatching { Class.forName(className); true }.getOrDefault(false)
        } || runCatching {
            File("/proc/self/maps").readText().contains("frida", ignoreCase = true)
        }.getOrDefault(false)
    }.getOrDefault(false)
    val emulator = runCatching {
        val fingerprint = (Build.FINGERPRINT ?: "").lowercase()
        val model = (Build.MODEL ?: "").lowercase()
        val manufacturer = (Build.MANUFACTURER ?: "").lowercase()
        val brand = (Build.BRAND ?: "").lowercase()
        val device = (Build.DEVICE ?: "").lowercase()
        val product = (Build.PRODUCT ?: "").lowercase()
        val hardware = (Build.HARDWARE ?: "").lowercase()
        fingerprint.startsWith("generic") ||
            fingerprint.contains("emulator") ||
            fingerprint.contains("sdk_gphone") ||
            model.contains("google_sdk") ||
            model.contains("emulator") ||
            model.contains("android sdk built for") ||
            manufacturer.contains("genymotion") ||
            (brand.startsWith("generic") && device.startsWith("generic")) ||
            product.contains("sdk") ||
            hardware.contains("goldfish") ||
            hardware.contains("ranchu")
    }.getOrDefault(false)
    return JSONObject()
        .put("root", root)
        .put("hook", hook)
        .put("emulator", emulator)
}

// ---------------------------------------------------------------------------
// Server protocol
// ---------------------------------------------------------------------------

private sealed interface AuthResult {
    data class Ok(val token: String, val expiresAt: Long) : AuthResult
    data class Fail(val message: String, val networkFailure: Boolean = false) : AuthResult
}

private sealed interface HttpResult {
    data class Json(val json: JSONObject) : HttpResult
    object NetworkError : HttpResult
    object BadResponse : HttpResult
}

private fun postJson(url: String, body: JSONObject): HttpResult {
    return try {
        val request = Request.Builder()
            .url(url)
            .post(body.toString().toRequestBody("application/json".toMediaType()))
            .build()
        httpClient.newCall(request).execute().use { response ->
            val text = response.body?.string().orEmpty()
            try {
                HttpResult.Json(JSONObject(text))
            } catch (e: Exception) {
                HttpResult.BadResponse
            }
        }
    } catch (e: IOException) {
        HttpResult.NetworkError
    } catch (e: Exception) {
        HttpResult.BadResponse
    }
}

private suspend fun callAuth(context: Context, key: String): AuthResult = withContext(Dispatchers.IO) {
    val base = baseUrl()
    if (base.isEmpty()) {
        return@withContext AuthResult.Fail("Authentication server is not configured in this build.")
    }
    val normalizedKey = key.trim().uppercase()
    val devId = deviceId(context)
    val certHash = signingCertSha256(context)
    val risk = riskSignals()

    fun activateBody(): JSONObject = JSONObject()
        .put("key", normalizedKey)
        .put("device_id", devId)
        .put("app", APP_ID)
        .put("signing_cert_sha256", certHash)
        .put("risk", risk)

    // Challenge-response: sign the server nonce with the device key.
    // If the challenge endpoint is missing/failing (older server during
    // rollout), fall back to a direct unsigned activation; the server
    // decides whether that is still acceptable.
    val challenge = postJson(
        "$base/challenge",
        JSONObject().put("device_id", devId).put("app", APP_ID)
    )
    val nonce = (challenge as? HttpResult.Json)?.json
        ?.takeIf { it.optBoolean("ok") }
        ?.optString("nonce")
        ?.takeIf { it.isNotBlank() }

    val body = if (nonce != null) {
        val ts = System.currentTimeMillis() / 1000
        val signed = runCatching { signMessage("$nonce|$devId|$APP_ID|$ts") }.getOrNull()
            ?: return@withContext AuthResult.Fail(GENERIC_ERROR)
        activateBody()
            .put("nonce", nonce)
            .put("ts", ts)
            .put("device_pubkey", signed.publicKeyBase64)
            .put("signature", signed.signatureBase64)
    } else {
        activateBody()
    }

    when (val result = postJson("$base/activate", body)) {
        is HttpResult.NetworkError ->
            AuthResult.Fail(NO_CONNECTION_ERROR, networkFailure = true)
        is HttpResult.BadResponse ->
            AuthResult.Fail(GENERIC_ERROR)
        is HttpResult.Json -> {
            val json = result.json
            when {
                json.optBoolean("ok") -> {
                    val token = json.optString("token")
                    if (token.isBlank()) {
                        AuthResult.Fail(GENERIC_ERROR)
                    } else {
                        AuthResult.Ok(token, json.optLong("expires_at"))
                    }
                }
                json.optString("error") == "rate_limited" -> {
                    val retryAfter = json.optLong("retry_after")
                    AuthResult.Fail(
                        if (retryAfter > 0) {
                            "Too many attempts. Please wait $retryAfter seconds and try again."
                        } else {
                            "Too many attempts. Please wait a bit and try again."
                        }
                    )
                }
                // activation_failed and anything else: one generic message.
                else -> AuthResult.Fail(GENERIC_ERROR)
            }
        }
    }
}

/**
 * Shows [content] only after this device is activated with a valid key.
 * Existing app UI/features are untouched — this only gates entry.
 * When online the key is re-verified against the server on launch; on a
 * network failure a stored token keeps working until its server-issued
 * expiry (48 hours).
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
        val savedKey = loadSavedLicense(context)
        val expiresAt = prefs.getLong(KEY_EXPIRES, 0L)
        if (savedKey != null) {
            when (val result = callAuth(context, savedKey)) {
                is AuthResult.Ok -> {
                    saveAuth(context, savedKey, result)
                    unlocked = true
                }
                is AuthResult.Fail -> {
                    // Offline grace: only on a network failure, and only
                    // until the stored token expires.
                    if (result.networkFailure && expiresAt > System.currentTimeMillis() / 1000) {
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
