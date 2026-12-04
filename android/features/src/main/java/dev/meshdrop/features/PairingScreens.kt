package dev.meshdrop.features

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import dev.meshdrop.core.Format
import dev.meshdrop.core.userMessage
import dev.meshdrop.data.AppGraph
import dev.meshdrop.engine.InviteInfo
import dev.meshdrop.engine.PairingSession
import dev.meshdrop.engine.PeerInfo
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.concurrent.Executors

// ----- host: show QR ----------------------------------------------------------------------

sealed interface HostState {
    data object Starting : HostState
    data class Showing(val uri: String, val expiresAtMs: Long) : HostState
    data class Paired(val peer: PeerInfo) : HostState
    data class Failed(val message: String) : HostState
}

class PairHostViewModel(private val graph: AppGraph) : ViewModel() {
    private val _state = MutableStateFlow<HostState>(HostState.Starting)
    val state = _state.asStateFlow()
    private var session: PairingSession? = null
    private var job: Job? = null

    init { restart() }

    fun restart() {
        job?.cancel()
        closeSession()
        _state.value = HostState.Starting
        job = viewModelScope.launch {
            try {
                // Pairing tells the joiner our receive port; make sure we are actually listening.
                graph.receiveController.startReceiving()
                val s = graph.engine.startPairing(ttlSecs = 120)
                session = s
                _state.value = HostState.Showing(s.inviteUri(), s.expiresAtMs().toLong())
                _state.value = HostState.Paired(graph.engine.awaitPairing(s))
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                _state.value = HostState.Failed(e.userMessage())
            } finally {
                closeSession()
            }
        }
    }

    private fun closeSession() {
        session?.let { runCatching { it.cancel() }; it.close() }
        session = null
    }

    override fun onCleared() {
        job?.cancel()
        closeSession()
    }
}

@Composable
fun PairShowScreen(onBack: () -> Unit) {
    val vm = graphViewModel { PairHostViewModel(it) }
    val state by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val engine = LocalAppGraph.current.engine

    Column(Modifier.fillMaxSize()) {
        BackTopBar("Pair: show QR", onBack)
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val s = state) {
                HostState.Starting -> CircularProgressIndicator()
                is HostState.Showing -> {
                    val bitmap = remember(s.uri) { Qr.encode(s.uri).asImageBitmap() }
                    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
                    LaunchedEffect(s) { while (true) { now = System.currentTimeMillis(); delay(1_000) } }
                    val left = ((s.expiresAtMs - now) / 1000).coerceAtLeast(0)
                    Text("Scan this code with MeshDrop on the other device", textAlign = TextAlign.Center)
                    Box(Modifier.fillMaxWidth().aspectRatio(1f).background(Color.White).padding(8.dp)) {
                        Image(bitmap, contentDescription = "Pairing QR code", modifier = Modifier.fillMaxSize())
                    }
                    Text(if (left > 0) "Expires in ${left}s · single use" else "Expired", style = MaterialTheme.typography.bodyMedium)
                    Text("This device: ${Format.fingerprint(engine.deviceId)}", style = MaterialTheme.typography.bodySmall)
                    Text(
                        "Both devices must be on the same network. Only show this code to devices you own or trust: " +
                            "anyone who scans it before it expires can pair.",
                        style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center,
                    )
                    TextButton(onClick = { copy(context, s.uri) }) { Text("Copy pairing link") }
                    if (left == 0L) Button(onClick = vm::restart) { Text("New code") }
                }
                is HostState.Paired -> {
                    Text("Paired with ${s.peer.label}", style = MaterialTheme.typography.headlineSmall)
                    Text("Fingerprint ${Format.fingerprint(s.peer.deviceId)}", style = MaterialTheme.typography.bodyMedium)
                    Button(onClick = onBack) { Text("Done") }
                }
                is HostState.Failed -> {
                    Text(s.message, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
                    Button(onClick = vm::restart) { Text("Try again") }
                }
            }
        }
    }
}

private fun copy(context: Context, text: String) {
    val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cm.setPrimaryClip(ClipData.newPlainText("MeshDrop pairing link", text))
}

// ----- joiner: scan QR --------------------------------------------------------------------

sealed interface JoinState {
    data object Scanning : JoinState
    data class Confirm(val uri: String, val invite: InviteInfo) : JoinState
    data object Joining : JoinState
    data class Paired(val peer: PeerInfo) : JoinState
    data class Failed(val message: String) : JoinState
}

class PairJoinViewModel(private val graph: AppGraph) : ViewModel() {
    private val _state = MutableStateFlow<JoinState>(JoinState.Scanning)
    val state = _state.asStateFlow()

    fun onScanned(text: String) {
        if (_state.value !is JoinState.Scanning) return
        val uri = text.trim()
        if (!uri.startsWith("meshdrop://pair")) return
        _state.value = JoinState.Joining
        viewModelScope.launch {
            _state.value = try {
                JoinState.Confirm(uri, graph.engine.parseInvite(uri))
            } catch (e: Exception) {
                JoinState.Failed(e.userMessage())
            }
        }
    }

    fun join() {
        val confirm = _state.value as? JoinState.Confirm ?: return
        _state.value = JoinState.Joining
        viewModelScope.launch {
            _state.value = try {
                JoinState.Paired(graph.engine.joinPairing(confirm.uri))
            } catch (e: Exception) {
                JoinState.Failed(e.userMessage())
            }
        }
    }

    fun reset() { _state.value = JoinState.Scanning }
}

@Composable
fun PairScanScreen(onBack: () -> Unit) {
    val vm = graphViewModel { PairJoinViewModel(it) }
    val state by vm.state.collectAsStateWithLifecycle()
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted = it }
    LaunchedEffect(Unit) { if (!granted) launcher.launch(Manifest.permission.CAMERA) }
    var manual by rememberSaveable { mutableStateOf("") }

    Column(Modifier.fillMaxSize()) {
        BackTopBar("Pair: scan QR", onBack)
        Column(
            Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            when (val s = state) {
                JoinState.Scanning -> {
                    if (granted) {
                        QrScanner(onResult = vm::onScanned, modifier = Modifier.fillMaxWidth().aspectRatio(1f))
                        Text("Point the camera at the QR code shown on the other device", textAlign = TextAlign.Center)
                    } else {
                        Text("Camera permission is needed to scan. You can also paste the pairing link.", textAlign = TextAlign.Center)
                        OutlinedButton(onClick = { launcher.launch(Manifest.permission.CAMERA) }) { Text("Allow camera") }
                    }
                    OutlinedTextField(
                        value = manual, onValueChange = { manual = it }, label = { Text("Pairing link") },
                        singleLine = true, modifier = Modifier.fillMaxWidth(),
                    )
                    Button(onClick = { vm.onScanned(manual) }, enabled = manual.startsWith("meshdrop://pair")) { Text("Use link") }
                }
                is JoinState.Confirm -> {
                    Text("Pair with ${s.invite.hostName}?", style = MaterialTheme.typography.headlineSmall)
                    Text("Fingerprint ${Format.fingerprint(s.invite.hostDeviceId)}", style = MaterialTheme.typography.bodyMedium)
                    Text("Check that the other screen shows the same fingerprint.", style = MaterialTheme.typography.bodySmall)
                    if (s.invite.alreadyPaired) Text("Already paired. Pairing again refreshes trust.", style = MaterialTheme.typography.bodySmall)
                    Button(onClick = vm::join) { Text("Pair") }
                    OutlinedButton(onClick = vm::reset) { Text("Cancel") }
                }
                JoinState.Joining -> CircularProgressIndicator()
                is JoinState.Paired -> {
                    Text("Paired with ${s.peer.label}", style = MaterialTheme.typography.headlineSmall)
                    Button(onClick = onBack) { Text("Done") }
                }
                is JoinState.Failed -> {
                    Text(s.message, color = MaterialTheme.colorScheme.error, textAlign = TextAlign.Center)
                    Button(onClick = vm::reset) { Text("Scan again") }
                }
            }
        }
    }
}

@Composable
private fun QrScanner(onResult: (String) -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    val executor = remember { Executors.newSingleThreadExecutor() }
    val previewView = remember { PreviewView(context) }
    DisposableEffect(owner) {
        val future = ProcessCameraProvider.getInstance(context)
        future.addListener({
            val provider = future.get()
            val preview = Preview.Builder().build().also { it.surfaceProvider = previewView.surfaceProvider }
            val analysis = ImageAnalysis.Builder()
                .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                .build()
                .also { it.setAnalyzer(executor, QrAnalyzer { text -> ContextCompat.getMainExecutor(context).execute { onResult(text) } }) }
            runCatching {
                provider.unbindAll()
                provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
            }
        }, ContextCompat.getMainExecutor(context))
        onDispose {
            runCatching { future.get().unbindAll() }
            executor.shutdown()
        }
    }
    AndroidView(factory = { previewView }, modifier = modifier)
}
