package com.example.securestorageapp
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Bundle
import android.os.ParcelFileDescriptor
import android.provider.OpenableColumns
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.Crossfade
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
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Backspace
import androidx.compose.material.icons.automirrored.filled.InsertDriveFile
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CenterAlignedTopAppBar
import androidx.compose.material3.ElevatedButton
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.ViewCompositionStrategy
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.security.InvalidKeyException
import java.security.MessageDigest
import java.util.Arrays
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipException
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.crypto.AEADBadTagException
import javax.crypto.BadPaddingException
import javax.crypto.Cipher
import javax.crypto.CipherInputStream
import javax.crypto.CipherOutputStream
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

data class VaultItem(
    val id: String,
    val encFile: File,
    val metaFile: File,
    val displayName: String,
    val mimeType: String?
)

enum class PendingMode { NONE, RUN, BACKUP, RESTORE }

data class PasswordRule(val label: String, val ok: Boolean)
data class PasswordStrength(
    val label: String,
    val isStrongEnough: Boolean,
    val rules: List<PasswordRule>
)

class MainActivity : FragmentActivity() {

    companion object {
        private const val PIN_LEN = 6

        private const val BK_ITERATIONS = 150_000
        private const val BK_KEY_SIZE = 256
        private const val SALT_SIZE = 16
        private const val IV_SIZE = 12
        private const val GCM_TAG_SIZE = 128
    }

    private val vaultDir by lazy { File(filesDir, "vault").apply { mkdirs() } }

    private val masterKey by lazy {
        MasterKey.Builder(this)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
    }

    private lateinit var securePrefs: SharedPreferences

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        securePrefs = EncryptedSharedPreferences.create(
            this,
            "secure_prefs",
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )

        cacheDir.listFiles()?.forEach { if (it.name.startsWith("dec_")) it.delete() }
        purgeVaultOrphans()

        setContentView(
            ComposeView(this).apply {
                setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnViewTreeLifecycleDestroyed)
                setContent {
                    val colorScheme = lightColorScheme(
                        primary = Color(0xFF6D4AFF),
                        onPrimary = Color.White,
                        secondary = Color(0xFF03DAC6),
                        onSecondary = Color.Black,
                        background = Color(0xFFF6F5FF),
                        onBackground = Color(0xFF1C1B1F),
                        surface = Color.White,
                        onSurface = Color(0xFF1C1B1F)
                    )

                    MaterialTheme(colorScheme = colorScheme) {
                        Surface(
                            modifier = Modifier.fillMaxSize(),
                            color = MaterialTheme.colorScheme.background
                        ) {
                            var unlocked by remember { mutableStateOf(false) }
                            var pinSet by remember { mutableStateOf(isPinSet()) }

                            when {
                                !pinSet -> {
                                    PinSetupScreen(
                                        onPinSet = { pin ->
                                            val err = validatePin(pin)
                                            if (err != null) {
                                                Toast.makeText(this@MainActivity, err, Toast.LENGTH_SHORT).show()
                                            } else {
                                                savePin(pin)
                                                pinSet = true
                                                Toast.makeText(this@MainActivity, "PIN salvat", Toast.LENGTH_SHORT).show()
                                            }
                                        }
                                    )
                                }

                                !unlocked -> {
                                    PinAuthScreen(
                                        onPinOk = { pin ->
                                            if (verifyPin(pin)) unlocked = true
                                            else Toast.makeText(this@MainActivity, "PIN gresit", Toast.LENGTH_SHORT).show()
                                        },
                                        onBiometric = {
                                            authBiometric(
                                                onSuccess = { unlocked = true },
                                                onFail = { msg ->
                                                    Toast.makeText(this@MainActivity, msg, Toast.LENGTH_SHORT).show()
                                                }
                                            )
                                        }
                                    )
                                }

                                else -> AppScreen()
                            }
                        }
                    }
                }
            }
        )
    }

    private fun java.io.InputStream.readExact(len: Int): ByteArray {
        val buf = ByteArray(len)
        var off = 0
        while (off < len) {
            val r = read(buf, off, len - off)
            if (r == -1) break
            off += r
        }
        if (off != len) throw IllegalStateException("Backup invalid: nu pot citi $len bytes (am citit $off).")
        return buf
    }


    @Composable
    private fun PinSetupScreen(onPinSet: (String) -> Unit) {
        val context = LocalContext.current
        var step by remember { mutableStateOf(0) }
        var pin by remember { mutableStateOf("") }
        var confirm by remember { mutableStateOf("") }

        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text("Seteaza PIN", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(10.dp))
            Text("PIN-ul trebuie sa aiba 6 cifre.", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(28.dp))

            if (step == 0) {
                PinDots(pin, "Introdu PIN")
                Spacer(Modifier.height(18.dp))

                PinPad(
                    pin = pin,
                    onPinChange = { v ->
                        pin = v
                        if (v.length == PIN_LEN) {
                            val err = validatePin(v)
                            if (err != null) {
                                Toast.makeText(context, err, Toast.LENGTH_SHORT).show()
                                pin = ""
                            } else {
                                step = 1
                            }
                        }
                    },
                    showBiometric = false,
                    onBiometricClick = {}
                )
            } else {
                Text("Confirma PIN", style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(16.dp))

                PinDots(confirm, "Reintrodu PIN")
                Spacer(Modifier.height(18.dp))

                PinPad(
                    pin = confirm,
                    onPinChange = { v ->
                        confirm = v
                        if (v.length == PIN_LEN) {
                            if (pin != v) {
                                Toast.makeText(context, "PIN-urile nu coincid", Toast.LENGTH_SHORT).show()
                                confirm = ""
                            } else {
                                onPinSet(pin)
                            }
                        }
                    },
                    showBiometric = false,
                    onBiometricClick = {}
                )

                Spacer(Modifier.height(10.dp))
                TextButton(onClick = { step = 0; pin = ""; confirm = "" }) { Text("Inapoi") }
            }
        }
    }

    @Composable
    private fun PinAuthScreen(onPinOk: (String) -> Unit, onBiometric: () -> Unit) {
        val context = LocalContext.current
        val biometricAvailable = remember { isBiometricAvailable() }
        var pin by remember { mutableStateOf("") }

        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text("Autentificare", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(28.dp))

            PinDots(pin, "Introdu PIN")
            Spacer(Modifier.height(18.dp))

            PinPad(
                pin = pin,
                onPinChange = { v ->
                    pin = v
                    if (v.length == PIN_LEN) {
                        if (verifyPin(v)) onPinOk(v)
                        else {
                            Toast.makeText(context, "PIN gresit", Toast.LENGTH_SHORT).show()
                            pin = ""
                        }
                    }
                },
                showBiometric = biometricAvailable,
                onBiometricClick = onBiometric
            )
        }
    }

    @Composable
    private fun PinDots(pin: String, label: String) {
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(label, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                repeat(PIN_LEN) { i ->
                    val filled = i < pin.length
                    Box(
                        modifier = Modifier.size(14.dp)
                            .clip(RoundedCornerShape(50))
                            .background(
                                if (filled) MaterialTheme.colorScheme.primary
                                else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.15f)
                            )
                    )
                }
            }
        }
    }

    @Composable
    private fun PinGateDialog(
        title: String,
        subtitle: String,
        pin: String,
        onPinChange: (String) -> Unit,
        onCancel: () -> Unit,
        onOk: () -> Unit
    ) {
        androidx.compose.ui.window.Dialog(onDismissRequest = onCancel) {
            Surface(shape = RoundedCornerShape(24.dp), tonalElevation = 6.dp) {
                Column(
                    modifier = Modifier.padding(20.dp).widthIn(min = 280.dp, max = 420.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Text(title, style = MaterialTheme.typography.titleLarge)
                    Spacer(Modifier.height(6.dp))
                    Text(subtitle, style = MaterialTheme.typography.bodyMedium)

                    Spacer(Modifier.height(18.dp))
                    PinDots(pin, "PIN")
                    Spacer(Modifier.height(16.dp))

                    PinPad(
                        pin = pin,
                        onPinChange = { v ->
                            onPinChange(v)
                            if (v.length == PIN_LEN) onOk()
                        },
                        showBiometric = false,
                        onBiometricClick = {}
                    )

                    Spacer(Modifier.height(14.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        TextButton(onClick = onCancel) { Text("Anuleaza") }
                    }
                }
            }
        }
    }

    @Composable
    private fun PinPad(
        pin: String,
        onPinChange: (String) -> Unit,
        showBiometric: Boolean,
        onBiometricClick: () -> Unit,
        enabled: Boolean = true
    ) {
        fun addDigit(d: Char) { if (enabled && pin.length < PIN_LEN) onPinChange(pin + d) }
        fun backspace() { if (enabled && pin.isNotEmpty()) onPinChange(pin.dropLast(1)) }

        val rows = listOf(
            listOf("1", "2", "3"),
            listOf("4", "5", "6"),
            listOf("7", "8", "9")
        )

        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            rows.forEach { r ->
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    r.forEach { key ->
                        ElevatedButton(
                            onClick = { addDigit(key[0]) },
                            enabled = enabled,
                            modifier = Modifier.weight(1f).height(64.dp),
                            shape = RoundedCornerShape(40.dp)
                        ) { Text(key, style = MaterialTheme.typography.headlineMedium) }
                    }
                }
            }

            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ElevatedButton(
                    onClick = onBiometricClick,
                    enabled = enabled && showBiometric,
                    modifier = Modifier.weight(1f).height(64.dp),
                    shape = RoundedCornerShape(40.dp)
                ) { Icon(Icons.Filled.Fingerprint, contentDescription = "Biometrie", modifier = Modifier.size(28.dp)) }

                ElevatedButton(
                    onClick = { addDigit('0') },
                    enabled = enabled,
                    modifier = Modifier.weight(1f).height(64.dp),
                    shape = RoundedCornerShape(40.dp)
                ) { Text("0", style = MaterialTheme.typography.headlineMedium) }

                ElevatedButton(
                    onClick = { backspace() },
                    enabled = enabled,
                    modifier = Modifier.weight(1f).height(64.dp),
                    shape = RoundedCornerShape(40.dp)
                ) { Icon(Icons.AutoMirrored.Filled.Backspace, contentDescription = "Sterge", modifier = Modifier.size(28.dp)) }
            }
        }
    }

    @Composable
    private fun BackupPasswordDialog(
        title: String,
        subtitle: String,
        passwordLabel: String,
        value: String,
        onValueChange: (String) -> Unit,
        confirmValue: String,
        onConfirmChange: (String) -> Unit,
        showConfirm: Boolean,
        showStrength: Boolean,
        strength: PasswordStrength,
        errorText: String?,
        onCancel: () -> Unit,
        onOk: () -> Unit
    ) {
        var showPw by remember { mutableStateOf(false) }

        val okColor = Color(0xFF1B5E20)
        val badColor = Color(0xFFB71C1C)

        androidx.compose.ui.window.Dialog(onDismissRequest = onCancel) {
            Surface(shape = RoundedCornerShape(24.dp), tonalElevation = 6.dp) {
                Column(Modifier.padding(20.dp).widthIn(min = 280.dp, max = 420.dp)) {
                    Text(title, style = MaterialTheme.typography.titleLarge)
                    Spacer(Modifier.height(6.dp))
                    Text(
                        subtitle,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
                    )
                    Spacer(Modifier.height(14.dp))

                    OutlinedTextField(
                        value = value,
                        onValueChange = onValueChange,
                        label = { Text(passwordLabel) },
                        singleLine = true,
                        isError = errorText != null,
                        visualTransformation = if (showPw) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { showPw = !showPw }) {
                                Icon(
                                    imageVector = if (showPw) Icons.Filled.Visibility else Icons.Filled.VisibilityOff,
                                    contentDescription = if (showPw) "Afiseaza" else "Ascunde"
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (showConfirm) {
                        Spacer(Modifier.height(10.dp))
                        OutlinedTextField(
                            value = confirmValue,
                            onValueChange = onConfirmChange,
                            label = { Text("Confirma parola") },
                            singleLine = true,
                            visualTransformation = if (showPw) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { showPw = !showPw }) {
                                    Icon(
                                        imageVector = if (showPw) Icons.Filled.Visibility else Icons.Filled.VisibilityOff,
                                        contentDescription = if (showPw) "Afiseaza" else "Ascunde"
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    if (showStrength) {
                        Spacer(Modifier.height(12.dp))
                        Text(
                            "Complexitate: ${strength.label}",
                            color = if (strength.isStrongEnough) okColor else badColor
                        )

                        Spacer(Modifier.height(8.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                            strength.rules.forEach { rule ->
                                Text(
                                    text = rule.label,
                                    color = if (rule.ok) okColor else badColor
                                )
                            }
                        }
                    }

                    if (errorText != null) {
                        Spacer(Modifier.height(10.dp))
                        Text(errorText, color = MaterialTheme.colorScheme.error)
                    }

                    Spacer(Modifier.height(14.dp))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                        TextButton(onClick = onCancel) { Text("Anuleaza") }
                        Spacer(Modifier.width(8.dp))
                        Button(onClick = onOk) { Text("OK") }
                    }
                }
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun AppScreen() {
        val context = LocalContext.current
        var vaultItems by remember { mutableStateOf(listVault()) }
        var selectedTab by remember { mutableStateOf(0) }

        var showPinDialog by remember { mutableStateOf(false) }
        var pinValue by remember { mutableStateOf("") }
        var pendingMode by remember { mutableStateOf(PendingMode.NONE) }
        var pendingRun by remember { mutableStateOf<(() -> Unit)?>(null) }

        var showBackupPassDialog by remember { mutableStateOf(false) }
        var backupPass by remember { mutableStateOf("") }
        var backupConfirm by remember { mutableStateOf("") }
        var backupPassError by remember { mutableStateOf<String?>(null) }
        var pendingBackupMode by remember { mutableStateOf(PendingMode.NONE) }
        var pendingRestoreUri by remember { mutableStateOf<Uri?>(null) }
        var backupPasswordForCrypto by remember { mutableStateOf<String?>(null) }

        fun resetBackupDialogState() {
            showBackupPassDialog = false
            backupPass = ""
            backupConfirm = ""
            backupPassError = null
            pendingBackupMode = PendingMode.NONE
            pendingRestoreUri = null
            backupPasswordForCrypto = null
        }

        val importLauncher = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.OpenDocument()
        ) { uri: Uri? ->
            if (uri != null) {
                lifecycleScope.launch {
                    runCatching {
                        try {
                            contentResolver.takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        } catch (_: SecurityException) {}

                        val ok = importAndEncrypt(uri)
                        if (ok) {
                            Toast.makeText(context, "Fisier criptat", Toast.LENGTH_LONG).show()
                            vaultItems = listVault()
                        } else {
                            Toast.makeText(context, "Eroare la import", Toast.LENGTH_LONG).show()
                        }
                    }.onFailure { e ->
                        android.util.Log.e("Import", "Esec la import", e)
                        Toast.makeText(context, "Eroare la import: ${e.message}", Toast.LENGTH_LONG).show()
                    }
                }
            }
        }

        val finalBackupLauncher = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.CreateDocument("application/octet-stream")
        ) { uri: Uri? ->
            val pw = backupPasswordForCrypto
            backupPasswordForCrypto = null

            if (uri != null && pw != null) {
                lifecycleScope.launch {
                    val result = runCatching { createBackupWithPassword(uri, pw.toCharArray()) }
                    val ok = result.getOrDefault(false)
                    val ex = result.exceptionOrNull()

                    Toast.makeText(
                        context,
                        if (ok) "Backup creat"
                        else "Backup esuat: ${ex?.message ?: "vezi Logcat"}",
                        Toast.LENGTH_LONG
                    ).show()
                }
            } else if (uri == null) {
                Toast.makeText(context, "Backup anulat", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(context, "Eroare: parola de backup lipseste", Toast.LENGTH_LONG).show()
            }
        }

        val finalRestoreLauncher = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.OpenDocument()
        ) { uri: Uri? ->
            if (uri != null) {
                pendingRestoreUri = uri
                pendingBackupMode = PendingMode.RESTORE
                showBackupPassDialog = true
            }
        }

        if (showPinDialog) {
            PinGateDialog(
                title = "Confirma accesul",
                subtitle = "Introdu PIN-ul aplicatiei",
                pin = pinValue,
                onPinChange = { pinValue = it },
                onCancel = {
                    showPinDialog = false
                    pinValue = ""
                    pendingRun = null
                    pendingMode = PendingMode.NONE
                },
                onOk = {
                    if (verifyPin(pinValue)) {
                        showPinDialog = false
                        pinValue = ""

                        if (pendingMode == PendingMode.RUN) {
                            pendingRun?.invoke()
                            pendingRun = null
                        }
                        pendingMode = PendingMode.NONE
                    } else {
                        Toast.makeText(context, "PIN gresit", Toast.LENGTH_SHORT).show()
                        pinValue = ""
                    }
                }
            )
        }

        if (showBackupPassDialog) {
            val isBackup = pendingBackupMode == PendingMode.BACKUP
            val strength = if (isBackup) evaluateBackupPassword(backupPass)
            else PasswordStrength("", true, emptyList())

            BackupPasswordDialog(
                title = if (isBackup) "Parola backup" else "Parola restore",
                subtitle = "Aceasta NU este PIN-ul aplicatiei",
                passwordLabel = if (isBackup) "Parola backup" else "Parola restore",
                value = backupPass,
                onValueChange = { backupPass = it; backupPassError = null },
                confirmValue = backupConfirm,
                onConfirmChange = { backupConfirm = it; backupPassError = null },
                showConfirm = isBackup,
                showStrength = isBackup,
                strength = strength,
                errorText = backupPassError,
                onCancel = { resetBackupDialogState() },
                onOk = {
                    val mode = pendingBackupMode
                    val pw = backupPass

                    if (mode == PendingMode.BACKUP) {
                        if (pw.isBlank()) {
                            backupPassError = "Introdu o parola"
                            return@BackupPasswordDialog
                        }
                        if (backupConfirm != pw) {
                            backupPassError = "Parolele nu coincid"
                            return@BackupPasswordDialog
                        }
                        if (!strength.isStrongEnough) {
                            backupPassError = "Parola este prea slaba"
                            return@BackupPasswordDialog
                        }

                        backupPasswordForCrypto = pw
                        showBackupPassDialog = false
                        backupPass = ""; backupConfirm = ""; backupPassError = null
                        pendingBackupMode = PendingMode.NONE

                        finalBackupLauncher.launch("vault_backup.enc")
                        return@BackupPasswordDialog
                    }

                    if (mode == PendingMode.RESTORE) {
                        val uri = pendingRestoreUri
                        if (uri == null) {
                            backupPassError = "Nu a fost selectat fisierul de backup."
                            return@BackupPasswordDialog
                        }
                        if (pw.isBlank()) {
                            backupPassError = "Introdu parola."
                            return@BackupPasswordDialog
                        }

                        showBackupPassDialog = false
                        pendingBackupMode = PendingMode.NONE
                        pendingRestoreUri = null
                        backupPass = ""; backupConfirm = ""; backupPassError = null

                        lifecycleScope.launch {
                            val result = runCatching { restoreBackupWithPassword(uri, pw.toCharArray()) }
                            val ok = result.getOrDefault(false)

                            if (result.isSuccess && ok) {
                                Toast.makeText(context, "Backup restaurat", Toast.LENGTH_LONG).show()
                                vaultItems = listVault()
                            } else {
                                val ex = result.exceptionOrNull()
                                val msg = when (ex) {
                                    is AEADBadTagException,
                                    is BadPaddingException,
                                    is InvalidKeyException -> "Parola gresita (sau backup corupt)."
                                    is ZipException -> "Backup corupt (ZIP invalid)."
                                    is IllegalStateException -> ex.message ?: "Backup invalid."
                                    else -> "Restore esuat: ${ex?.message ?: "eroare necunoscuta"}"
                                }
                                android.util.Log.e("RestorePBE", "Restore failed", ex)
                                Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                            }
                        }
                    }
                }
            )
        }

        Scaffold(
            topBar = {
                CenterAlignedTopAppBar(
                    title = { Text("Secure Vault") },
                    navigationIcon = { Icon(Icons.Filled.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary) }
                )
            },
            bottomBar = {
                NavigationBar {
                    NavigationBarItem(selectedTab == 0, { selectedTab = 0 }, icon = { Icon(Icons.Filled.Folder, null) }, label = { Text("Fisiere") })
                    NavigationBarItem(selectedTab == 1, { selectedTab = 1 }, icon = { Icon(Icons.Filled.UploadFile, null) }, label = { Text("Incarca") })
                    NavigationBarItem(selectedTab == 2, { selectedTab = 2 }, icon = { Icon(Icons.Filled.Sync, null) }, label = { Text("Backup") })
                    NavigationBarItem(selectedTab == 3, { selectedTab = 3 }, icon = { Icon(Icons.Filled.Lock, null) }, label = { Text("PIN") })
                }
            },
            floatingActionButton = {
                if (selectedTab == 0) {
                    FloatingActionButton(onClick = {
                        importLauncher.launch(arrayOf("image/*", "application/pdf", "text/*", "*/*"))
                    }) { Icon(Icons.Filled.Add, contentDescription = "Adauga fisier") }
                }
            }
        ) { pad ->
            Crossfade(
                targetState = selectedTab,
                modifier = Modifier.fillMaxSize().padding(pad)
            ) { tab ->
                when (tab) {
                    0 -> FilesTab(
                        vaultItems = vaultItems,
                        onRefresh = { vaultItems = listVault() },
                        onOpenItem = { item ->
                            requireVaultAuth(
                                onAuthorized = { lifecycleScope.launch { openDecrypted(item) } },
                                showPin = {
                                    pendingMode = PendingMode.RUN
                                    pendingRun = { lifecycleScope.launch { openDecrypted(item) } }
                                    showPinDialog = true
                                }
                            )
                        },
                        onExportItem = { item ->
                            requireVaultAuth(
                                onAuthorized = { lifecycleScope.launch { shareDecrypted(item) } },
                                showPin = {
                                    pendingMode = PendingMode.RUN
                                    pendingRun = { lifecycleScope.launch { shareDecrypted(item) } }
                                    showPinDialog = true
                                }
                            )
                        }
                    )

                    1 -> UploadTab(onPick = {
                        importLauncher.launch(arrayOf("image/*", "application/pdf", "text/*", "*/*"))
                    })

                    2 -> BackupTab(
                        onBackup = {
                            pendingBackupMode = PendingMode.BACKUP
                            showBackupPassDialog = true
                        },
                        onRestore = {
                            finalRestoreLauncher.launch(arrayOf("*/*"))
                        }
                    )

                    else -> ChangePinScreen(onChanged = {
                        Toast.makeText(context, "PIN schimbat", Toast.LENGTH_SHORT).show()
                    })
                }
            }
        }
    }



    @Composable
    private fun FilesTab(
        vaultItems: List<VaultItem>,
        onRefresh: () -> Unit,
        onOpenItem: (VaultItem) -> Unit,
        onExportItem: (VaultItem) -> Unit
    ) {
        val context = LocalContext.current

        Column(modifier = Modifier.fillMaxSize().padding(horizontal = 16.dp, vertical = 8.dp)) {
            if (vaultItems.isEmpty()) {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        Text(
                            "Nu exista fisiere disponibile",
                            style = MaterialTheme.typography.bodyLarge,
                            color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.7f)
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "Foloseste butonul + pentru a importa un fisier",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onBackground.copy(alpha = 0.5f)
                        )
                    }
                }
            } else {
                Text("Fisiere criptate", style = MaterialTheme.typography.titleLarge, modifier = Modifier.padding(bottom = 8.dp))
                LazyColumn(Modifier.fillMaxSize()) {
                    items(vaultItems, key = { it.id }) { item ->
                        VaultRow(
                            item = item,
                            onOpen = { onOpenItem(item) },
                            onDelete = {
                                lifecycleScope.launch(Dispatchers.IO) {
                                    runCatching {
                                        System.gc(); Thread.sleep(100)
                                        item.encFile.delete()
                                        item.metaFile.delete()
                                        withContext(Dispatchers.Main) {
                                            Toast.makeText(context, "Fisier sters", Toast.LENGTH_SHORT).show()
                                            onRefresh()
                                        }
                                    }.onFailure { e ->
                                        withContext(Dispatchers.Main) {
                                            Toast.makeText(context, "Eroare la stergere: ${e.message}", Toast.LENGTH_LONG).show()
                                        }
                                    }
                                }
                            },
                            onExport = { onExportItem(item) }
                        )
                    }
                }
            }
        }
    }

    @Composable
    private fun UploadTab(onPick: () -> Unit) {
        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text("Incarca un fisier", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(12.dp))
            Text(
                "Alege un fisier pentru a fi stocat in siguranta",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
            )
            Spacer(Modifier.height(24.dp))
            Button(onClick = onPick) {
                Icon(Icons.Filled.UploadFile, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Selecteaza fisier")
            }
        }
    }

    @Composable
    private fun BackupTab(onBackup: () -> Unit, onRestore: () -> Unit) {
        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Icon(Icons.Filled.Sync, contentDescription = null, modifier = Modifier.size(64.dp), tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.height(16.dp))
            Text("Backup", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(8.dp))
            Text(
                "Backup-ul este arhivat si criptat",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
            )
            Spacer(Modifier.height(24.dp))
            Button(onClick = onBackup) {
                Icon(Icons.Filled.Sync, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Creeaza backup")
            }
            Spacer(Modifier.height(16.dp))
            OutlinedButton(onClick = onRestore) {
                Icon(Icons.Filled.Restore, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text("Restaureaza backup")
            }
        }
    }

    @Composable
    private fun VaultRow(item: VaultItem, onOpen: () -> Unit, onDelete: () -> Unit, onExport: () -> Unit) {
        Card(
            modifier = Modifier.fillMaxWidth().padding(vertical = 6.dp),
            shape = RoundedCornerShape(18.dp),
            elevation = CardDefaults.cardElevation(defaultElevation = 3.dp)
        ) {
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier.size(40.dp).clip(RoundedCornerShape(12.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.08f)),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(Icons.AutoMirrored.Filled.InsertDriveFile, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                }

                Spacer(Modifier.width(12.dp))

                Column(Modifier.weight(1f)) {
                    Text(item.displayName, style = MaterialTheme.typography.titleMedium)
                    Text(
                        item.encFile.name,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.6f)
                    )
                }

                TextButton(onClick = onOpen) { Text("Deschide") }
                Spacer(Modifier.width(4.dp))
                TextButton(onClick = onDelete) { Text("Sterge") }
                Spacer(Modifier.width(4.dp))
                TextButton(onClick = onExport) { Text("Exporta") }
            }
        }
    }


    @Composable
    private fun ChangePinScreen(onChanged: () -> Unit) {
        val context = LocalContext.current
        val biometricAvailable = remember { isBiometricAvailable() }

        var step by remember { mutableStateOf(0) }
        var current by remember { mutableStateOf("") }
        var newPin by remember { mutableStateOf("") }
        var confirm by remember { mutableStateOf("") }

        Column(
            modifier = Modifier.fillMaxSize().padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.Center
        ) {
            Text("Schimba PIN", style = MaterialTheme.typography.titleLarge)
            Spacer(Modifier.height(10.dp))
            Text(
                "PIN-ul trebuie sa aiba 6 cifre.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.7f)
            )

            Spacer(Modifier.height(28.dp))

            when (step) {
                0 -> {
                    PinDots(current, "PIN curent")
                    Spacer(Modifier.height(18.dp))

                    PinPad(
                        pin = current,
                        onPinChange = { v ->
                            current = v
                            if (v.length == PIN_LEN) {
                                if (!verifyPin(v)) {
                                    Toast.makeText(context, "PIN curent gresit", Toast.LENGTH_SHORT).show()
                                    current = ""
                                } else step = 1
                            }
                        },
                        showBiometric = false,
                        onBiometricClick = {}
                    )
                }

                1 -> {
                    PinDots(newPin, "PIN nou")
                    Spacer(Modifier.height(18.dp))

                    PinPad(
                        pin = newPin,
                        onPinChange = { v ->
                            newPin = v
                            if (v.length == PIN_LEN) {
                                val err = validatePin(v)
                                if (err != null) {
                                    Toast.makeText(context, err, Toast.LENGTH_SHORT).show()
                                    newPin = ""
                                } else step = 2
                            }
                        },
                        showBiometric = false,
                        onBiometricClick = {}
                    )

                    Spacer(Modifier.height(10.dp))
                    TextButton(onClick = { step = 0; current = ""; newPin = ""; confirm = "" }) { Text("Inapoi") }
                }

                else -> {
                    PinDots(confirm, "Confirma PIN nou")
                    Spacer(Modifier.height(18.dp))

                    PinPad(
                        pin = confirm,
                        onPinChange = { v ->
                            confirm = v
                            if (v.length == PIN_LEN) {
                                if (v != newPin) {
                                    Toast.makeText(context, "PIN-urile nu coincid", Toast.LENGTH_SHORT).show()
                                    confirm = ""
                                } else {
                                    if (biometricAvailable) {
                                        authBiometric(
                                            onSuccess = {
                                                savePin(newPin)
                                                current = ""; newPin = ""; confirm = ""
                                                step = 0
                                                onChanged()
                                            },
                                            onFail = { msg -> Toast.makeText(context, msg, Toast.LENGTH_SHORT).show() }
                                        )
                                    } else {
                                        savePin(newPin)
                                        current = ""; newPin = ""; confirm = ""
                                        step = 0
                                        onChanged()
                                    }
                                }
                            }
                        },
                        showBiometric = false,
                        onBiometricClick = {}
                    )

                    Spacer(Modifier.height(10.dp))
                    TextButton(onClick = { step = 1; confirm = "" }) { Text("Inapoi") }
                }
            }
        }
    }


    private fun listVault(): List<VaultItem> {
        val encs = vaultDir.listFiles { f -> f.extension == "enc" }?.toList().orEmpty()
        return encs.mapNotNull { enc ->
            val id = enc.nameWithoutExtension
            val meta = File(vaultDir, "$id.meta")
            if (!meta.exists()) return@mapNotNull null
            val json = runCatching { JSONObject(meta.readText()) }.getOrNull() ?: return@mapNotNull null
            VaultItem(
                id = id,
                encFile = enc,
                metaFile = meta,
                displayName = json.optString("displayName", enc.name),
                mimeType = json.optString("mimeType", null)
            )
        }.sortedByDescending { it.encFile.lastModified() }
    }

    private suspend fun importAndEncrypt(src: Uri): Boolean = withContext(Dispatchers.IO) {
        try {
            val id = UUID.randomUUID().toString()
            val encFile = File(vaultDir, "$id.enc")
            val metaFile = File(vaultDir, "$id.meta")

            val cr = contentResolver
            val name = runCatching {
                cr.query(src, null, null, null, null)?.use { c ->
                    val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (c.moveToFirst() && idx >= 0) c.getString(idx) else "file"
                }
            }.getOrNull() ?: "file"
            val mime = cr.getType(src)

            val encrypted = EncryptedFile.Builder(
                this@MainActivity,
                encFile,
                masterKey,
                EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
            ).build()

            cr.openInputStream(src)?.use { input ->
                encrypted.openFileOutput().use { output -> input.copyTo(output) }
            } ?: return@withContext false

            val metaJson = JSONObject().put("displayName", name).put("mimeType", mime)
            metaFile.writeText(metaJson.toString())
            true
        } catch (e: Exception) {
            android.util.Log.e("Import", "importAndEncrypt failed", e)
            false
        }
    }

    private suspend fun openDecrypted(item: VaultItem) = withContext(Dispatchers.IO) {
        try {
            val enc = EncryptedFile.Builder(
                this@MainActivity,
                item.encFile,
                masterKey,
                EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
            ).build()

            val safeName = (item.displayName.ifBlank { "file" })
                .replace(Regex("""[^A-Za-z0-9._-]"""), "_")
            val tempOut = File(cacheDir, "dec_$safeName")

            enc.openFileInput().use { inp ->
                tempOut.outputStream().use { out -> inp.copyTo(out) }
            }

            val uri = FileProvider.getUriForFile(this@MainActivity, "${packageName}.provider", tempOut)
            val mime = item.mimeType ?: "*/*"

            val openIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, mime)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                clipData = android.content.ClipData.newRawUri("decrypted", uri)
            }

            packageManager.queryIntentActivities(openIntent, 0).forEach { res ->
                grantUriPermission(res.activityInfo.packageName, uri, Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }

            withContext(Dispatchers.Main) {
                runCatching { startActivity(Intent.createChooser(openIntent, "Deschide cu")) }
                    .onFailure {
                        Toast.makeText(this@MainActivity, "Nu exista aplicatie pentru acest tip de fisier.", Toast.LENGTH_LONG).show()
                    }
            }
        } catch (e: Exception) {
            withContext(Dispatchers.Main) {
                Toast.makeText(this@MainActivity, "Eroare la decriptare: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }

    private suspend fun shareDecrypted(item: VaultItem) = withContext(Dispatchers.IO) {
        try {
            val enc = EncryptedFile.Builder(
                this@MainActivity,
                item.encFile,
                masterKey,
                EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
            ).build()

            val safeName = (item.displayName.ifBlank { "file" })
                .replace(Regex("""[^A-Za-z0-9._-]"""), "_")
            val tempOut = File(cacheDir, "dec_$safeName")

            enc.openFileInput().use { inp ->
                tempOut.outputStream().use { out -> inp.copyTo(out) }
            }

            val uri = FileProvider.getUriForFile(this@MainActivity, "${packageName}.provider", tempOut)
            val mime = item.mimeType ?: "*/*"

            val send = Intent(Intent.ACTION_SEND).apply {
                type = mime
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                clipData = android.content.ClipData.newRawUri("decrypted", uri)
            }

            withContext(Dispatchers.Main) {
                startActivity(Intent.createChooser(send, "Exporta fisierul"))
            }
        } catch (e: Exception) {
            withContext(Dispatchers.Main) {
                Toast.makeText(this@MainActivity, "Eroare la export: ${e.message}", Toast.LENGTH_LONG).show()
            }
        }
    }


    private suspend fun createBackupWithPassword(dest: Uri, backupPassword: CharArray): Boolean =
        withContext(Dispatchers.IO) {
            var pfd: ParcelFileDescriptor? = null
            try {
                val items = listVault()
                if (items.isEmpty()) throw IllegalStateException("Vault gol. Nu exista fisiere de backup.")

                val salt = generateSalt()
                val bk = deriveBackupKey(backupPassword, salt)
                val secretKey = SecretKeySpec(bk, "AES")

                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, secretKey)
                val iv = cipher.iv
                if (iv.size != IV_SIZE) throw IllegalStateException("IV invalid: ${iv.size} bytes")

                pfd = contentResolver.openFileDescriptor(dest, "w")
                    ?: throw IllegalStateException("Nu se poate deschide destinatia de backup (PFD null).")

                FileOutputStream(pfd.fileDescriptor).use { fos ->
                    BufferedOutputStream(fos).use { rawOut ->
                        rawOut.write(salt)
                        rawOut.write(iv)

                        CipherOutputStream(rawOut, cipher).use { cipherOut ->
                            ZipOutputStream(cipherOut).use { zos ->
                                zos.putNextEntry(ZipEntry("manifest.json"))
                                val manifest = JSONObject()
                                    .put("v", 1)
                                    .put("createdAt", System.currentTimeMillis())
                                    .put("files", items.size)
                                zos.write(manifest.toString().toByteArray())
                                zos.closeEntry()

                                items.forEach { item ->
                                    zos.putNextEntry(ZipEntry("${item.id}.meta"))
                                    zos.write(item.metaFile.readBytes())
                                    zos.closeEntry()

                                    val enc = EncryptedFile.Builder(
                                        this@MainActivity,
                                        item.encFile,
                                        masterKey,
                                        EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
                                    ).build()

                                    zos.putNextEntry(ZipEntry("${item.id}.bin"))
                                    enc.openFileInput().use { inp -> inp.copyTo(zos) }
                                    zos.closeEntry()
                                }

                                zos.finish()
                            }
                        }

                        rawOut.flush()
                        fos.fd.sync()
                    }
                }

                true
            } catch (e: Exception) {
                android.util.Log.e("BackupPBE", "Backup creation failed", e)
                false
            } finally {
                Arrays.fill(backupPassword, '\u0000')
                try { pfd?.close() } catch (_: Exception) {}
            }
        }

    private suspend fun restoreBackupWithPassword(src: Uri, backupPassword: CharArray): Boolean =
        withContext(Dispatchers.IO) {
            var restored = 0
            var skipped = 0
            var metaWritten = 0

            try {
                contentResolver.openInputStream(src)?.use { rawIn ->
                    val salt = rawIn.readExact(SALT_SIZE)
                    val iv = rawIn.readExact(IV_SIZE)

                    val bk = deriveBackupKey(backupPassword, salt)
                    val secretKey = SecretKeySpec(bk, "AES")

                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_SIZE, iv))

                    CipherInputStream(rawIn, cipher).use { cipherIn ->
                        ZipInputStream(cipherIn).use { zis ->
                            val vaultCanonical = vaultDir.canonicalPath + File.separator

                            var entry = zis.nextEntry
                            while (entry != null) {
                                if (!entry.isDirectory) {
                                    val name = entry.name

                                    val probe = File(vaultDir, name)
                                    if (!probe.canonicalPath.startsWith(vaultCanonical)) {
                                        throw SecurityException("Entry invalid in ZIP: $name")
                                    }

                                    when {
                                        name.endsWith(".meta") -> {
                                            val id = name.removeSuffix(".meta")
                                            val metaFile = File(vaultDir, "$id.meta")
                                            val encFile = File(vaultDir, "$id.enc")

                                            if (metaFile.exists() && encFile.exists()) {
                                                skipped++
                                            } else {
                                                metaFile.outputStream().use { out -> zis.copyTo(out) }
                                                metaWritten++
                                            }
                                        }

                                        name.endsWith(".bin") -> {
                                            val id = name.removeSuffix(".bin")
                                            val encFile = File(vaultDir, "$id.enc")
                                            val metaFile = File(vaultDir, "$id.meta")

                                            if (encFile.exists() && metaFile.exists()) {
                                                skipped++
                                            } else if (encFile.exists()) {
                                                skipped++
                                            } else {
                                                val encrypted = EncryptedFile.Builder(
                                                    this@MainActivity,
                                                    encFile,
                                                    masterKey,
                                                    EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
                                                ).build()

                                                encrypted.openFileOutput().use { out ->
                                                    zis.copyTo(out)
                                                }
                                                restored++
                                            }
                                        }

                                        else -> {}
                                    }
                                }
                                entry = zis.nextEntry
                            }
                        }
                    }
                } ?: throw IllegalStateException("fisierul de backup selectat nu poate fi citit")

                purgeVaultOrphans()

                android.util.Log.i(
                    "RestorePBE",
                    "Restore OK. restored=$restored metaWritten=$metaWritten skipped=$skipped"
                )
                true
            } catch (e: Exception) {
                android.util.Log.e("RestorePBE", "Restore failed", e)
                throw e
            } finally {
                Arrays.fill(backupPassword, '\u0000')
            }
        }


    private fun isBiometricAvailable(): Boolean {
        val bm = BiometricManager.from(this)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun authBiometric(onSuccess: () -> Unit, onFail: (String) -> Unit = {}) {
        val biometricManager = BiometricManager.from(this)
        val can = biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

        if (can != BiometricManager.BIOMETRIC_SUCCESS) {
            val msg = when (can) {
                BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE -> "Dispozitivul nu are senzor biometric."
                BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE -> "Senzorul biometric nu este disponibil."
                BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> "Nu exista biometrie inrolata."
                else -> "Biometria nu este disponibila."
            }
            onFail(msg)
            return
        }

        val executor = ContextCompat.getMainExecutor(this)

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Confirma identitatea")
            .setSubtitle("Autentificare biometrica")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Anuleaza")
            .build()

        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onSuccess()
                }

                override fun onAuthenticationError(code: Int, errString: CharSequence) {
                    onFail(errString.toString())
                }

                override fun onAuthenticationFailed() {
                    onFail("Autentificare esuata")
                }
            }
        )

        prompt.authenticate(promptInfo)
    }

    private fun requireVaultAuth(onAuthorized: () -> Unit, showPin: () -> Unit) {
        val biometricManager = BiometricManager.from(this)
        val canBio = biometricManager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)

        if (canBio != BiometricManager.BIOMETRIC_SUCCESS) {
            showPin()
            return
        }

        val executor = ContextCompat.getMainExecutor(this)

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Confirma identitatea")
            .setSubtitle("Biometrie sau PIN")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Foloseste PIN")
            .build()

        val prompt = BiometricPrompt(
            this,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    onAuthorized()
                }

                override fun onAuthenticationError(code: Int, msg: CharSequence) {
                    showPin()
                }

                override fun onAuthenticationFailed() {
                    showPin()
                }
            }
        )

        prompt.authenticate(promptInfo)
    }

    private fun isPinSet(): Boolean = securePrefs.contains("pin_hash")

    private fun savePin(pin: String) {
        securePrefs.edit().putString("pin_hash", hashPin(pin)).apply()
    }

    private fun verifyPin(pin: String): Boolean {
        val stored = securePrefs.getString("pin_hash", null) ?: return false
        return stored == hashPin(pin)
    }

    private fun hashPin(pin: String): String {
        val md = MessageDigest.getInstance("SHA-256")
        val bytes = md.digest(pin.toByteArray())
        return bytes.joinToString("") { "%02x".format(it) }
    }

    private fun validatePin(pin: String): String? {
        if (pin.length != PIN_LEN) return "PIN-ul trebuie sa aiba exact $PIN_LEN cifre."
        if (!pin.all { it.isDigit() }) return "PIN-ul trebuie sa contina doar cifre."
        if (pin.toSet().size == 1) return "PIN prea simplu (toate cifrele sunt identice)."

        val asc = "0123456789"
        val desc = "9876543210"
        if (asc.contains(pin) || desc.contains(pin)) return "PIN prea simplu (secventa)."

        val common = setOf("000000", "111111", "222222", "333333", "444444", "555555", "666666", "777777", "888888", "999999" )
        if (pin in common) return "PIN prea comun. Alege altul."

        return null
    }

    private fun evaluateBackupPassword(pw: String): PasswordStrength {
        val isPinLike = pw.length == PIN_LEN && pw.all { it.isDigit() }
        if (isPinLike) {
            return PasswordStrength(
                label = "OK (PIN vechi)",
                isStrongEnough = true,
                rules = listOf(PasswordRule("6 cifre (PIN)", true))
            )
        }

        val rules = listOf(
            PasswordRule("Minim 10 caractere", pw.length >= 10),
            PasswordRule("Fara spatii", pw.none { it.isWhitespace() }),
            PasswordRule("Cel putin o litera", pw.any { it.isLetter() }),
            PasswordRule("Cel putin o cifra", pw.any { it.isDigit() }),
            PasswordRule("Cel putin un simbol", pw.any { !it.isLetterOrDigit() }),
            PasswordRule("Litera mare", pw.any { it.isUpperCase() }),
            PasswordRule("Litera mica", pw.any { it.isLowerCase() })
        )

        val okCount = rules.count { it.ok }
        val (label, strongEnough) = when {
            okCount >= 7 -> "Puternica" to true
            okCount >= 5 -> "Medie" to false
            else -> "Slaba" to false
        }

        return PasswordStrength(label = label, isStrongEnough = strongEnough, rules = rules)
    }

    private fun generateSalt(): ByteArray {
        val salt = ByteArray(SALT_SIZE)
        java.security.SecureRandom().nextBytes(salt)
        return salt
    }

    private fun deriveBackupKey(password: CharArray, salt: ByteArray): ByteArray {
        val spec = javax.crypto.spec.PBEKeySpec(password, salt, BK_ITERATIONS, BK_KEY_SIZE)
        val factory = javax.crypto.SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(spec).encoded
    }

    private fun purgeVaultOrphans(): Int {
        val files = vaultDir.listFiles()?.toList().orEmpty()
        val encs = files.filter { it.extension == "enc" }
        val metas = files.filter { it.extension == "meta" }

        val idsEnc = encs.map { it.nameWithoutExtension }.toSet()
        val idsMeta = metas.map { it.nameWithoutExtension }.toSet()

        var removed = 0
        for (id in (idsMeta - idsEnc)) if (File(vaultDir, "$id.meta").delete()) removed++
        for (id in (idsEnc - idsMeta)) if (File(vaultDir, "$id.enc").delete()) removed++
        return removed
    }
}
