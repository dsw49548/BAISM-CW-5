package com.kacper.hybridcrypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.spec.MGF1ParameterSpec
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource
import javax.crypto.spec.SecretKeySpec

const val SERVER_URL = "http://127.0.0.1:8001"
const val KEY_ALIAS = "hybrid_key"

fun getOrCreatePublicKeyBase64(): String {
    val keyStore = KeyStore.getInstance("AndroidKeyStore")
    keyStore.load(null)
    if (!keyStore.containsAlias(KEY_ALIAS)) {
        val builder = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(2048)
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
        if (Build.VERSION.SDK_INT >= 34) {
            builder.setMgf1Digests(KeyProperties.DIGEST_SHA256)
        }
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
        generator.initialize(builder.build())
        generator.generateKeyPair()
    }
    val publicKey = keyStore.getCertificate(KEY_ALIAS).publicKey
    return Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)
}

fun decryptAesKey(encryptedBase64: String): SecretKey {
    val keyStore = KeyStore.getInstance("AndroidKeyStore")
    keyStore.load(null)
    val privateKey = keyStore.getKey(KEY_ALIAS, null) as PrivateKey
    val cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    val spec = OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT)
    cipher.init(Cipher.DECRYPT_MODE, privateKey, spec)
    val keyBytes = cipher.doFinal(Base64.decode(encryptedBase64, Base64.DEFAULT))
    return SecretKeySpec(keyBytes, "AES")
}

fun decryptMessage(aesKey: SecretKey, ciphertextBase64: String): String {
    val data = Base64.decode(ciphertextBase64, Base64.DEFAULT)
    val iv = data.copyOfRange(0, 12)
    val rest = data.copyOfRange(12, data.size)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    cipher.init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
    return String(cipher.doFinal(rest), Charsets.UTF_8)
}

fun httpRequest(path: String, method: String, body: String? = null): JSONObject {
    val conn = URL(SERVER_URL + path).openConnection() as HttpURLConnection
    try {
        conn.requestMethod = method
        conn.connectTimeout = 5000
        conn.readTimeout = 5000
        if (body != null) {
            conn.doOutput = true
            conn.setRequestProperty("Content-Type", "application/json")
            conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
        if (code !in 200..299) {
            throw Exception("HTTP $code: $text")
        }
        return JSONObject(text)
    } finally {
        conn.disconnect()
    }
}
