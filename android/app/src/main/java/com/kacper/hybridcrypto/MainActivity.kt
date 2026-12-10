package com.kacper.hybridcrypto

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.kacper.hybridcrypto.ui.theme.HybridCryptoTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import javax.crypto.SecretKey

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            HybridCryptoTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    CryptoScreen(Modifier.padding(innerPadding))
                }
            }
        }
    }
}

@Composable
fun CryptoScreen(modifier: Modifier = Modifier) {
    val scope = rememberCoroutineScope()
    var status by remember { mutableStateOf("Gotowe") }
    var aesKey by remember { mutableStateOf<SecretKey?>(null) }
    var ciphertext by remember { mutableStateOf("") }
    var plaintext by remember { mutableStateOf("") }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(16.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Button(
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                status = "Generowanie klucza i wysyłanie..."
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            val publicKey = getOrCreatePublicKeyBase64()
                            val body = JSONObject().put("public_key", publicKey).toString()
                            httpRequest("/register-key", "POST", body)
                        }
                        status = "Klucz wysłany, status: ${result.optString("status")}"
                    } catch (e: Exception) {
                        status = "Błąd: ${e.message}"
                    }
                }
            }
        ) {
            Text("Generuj i wyślij klucz publiczny")
        }

        Button(
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                status = "Pobieranie sekretu..."
                scope.launch {
                    try {
                        val key = withContext(Dispatchers.IO) {
                            val result = httpRequest("/get-secret", "GET")
                            decryptAesKey(result.getString("encrypted_secret"))
                        }
                        aesKey = key
                        status = "Otrzymano klucz AES, długość: ${key.encoded.size} bajtów"
                    } catch (e: Exception) {
                        status = "Błąd: ${e.message}"
                    }
                }
            }
        ) {
            Text("Odbierz wspólny sekret AES")
        }

        Button(
            modifier = Modifier.fillMaxWidth(),
            onClick = {
                val key = aesKey
                if (key == null) {
                    status = "Brak klucza AES, najpierw krok 2"
                } else {
                    status = "Pobieranie wiadomości..."
                    scope.launch {
                        try {
                            val ct = withContext(Dispatchers.IO) {
                                httpRequest("/get-message", "GET").getString("ciphertext")
                            }
                            ciphertext = ct
                            plaintext = withContext(Dispatchers.Default) { decryptMessage(key, ct) }
                            status = "Wiadomość odszyfrowana"
                        } catch (e: Exception) {
                            status = "Błąd: ${e.message}"
                        }
                    }
                }
            }
        ) {
            Text("Odbierz i odszyfruj wiadomość")
        }

        Text("Status: $status")

        OutlinedTextField(
            value = ciphertext,
            onValueChange = {},
            readOnly = true,
            label = { Text("Szyfrogram (Base64)") },
            modifier = Modifier.fillMaxWidth()
        )

        OutlinedTextField(
            value = plaintext,
            onValueChange = {},
            readOnly = true,
            label = { Text("Odszyfrowana wiadomość") },
            modifier = Modifier.fillMaxWidth()
        )
    }
}
