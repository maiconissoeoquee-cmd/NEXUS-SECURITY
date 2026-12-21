package com.nexus.security

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Ink = Color(0xFF090E17)
private val Panel = Color(0xFF141E2B)
private val Cyan = Color(0xFF52D6E8)
private val Muted = Color(0xFF9AAABD)

class MainActivity : ComponentActivity() {
    private var latestReport by mutableStateOf<AuditReport?>(null)
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(
                background = Ink, surface = Panel, primary = Cyan,
                onBackground = Color.White, onSurface = Color.White
            )) {
                var url by remember { mutableStateOf("") }
                var authorized by remember { mutableStateOf(false) }
                var busy by remember { mutableStateOf(false) }
                var message by remember { mutableStateOf("Pronto para auditar um domínio autorizado.") }
                var report by remember { mutableStateOf<AuditReport?>(null) }
                val exportLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("text/plain")) { uri: Uri? ->
                    if (uri != null && report != null) {
                        contentResolver.openOutputStream(uri)?.use { it.write(report!!.toText().toByteArray()) }
                        message = "Relatório TXT exportado."
                    }
                }
                Surface(Modifier.fillMaxSize(), color = Ink) {
                    LazyColumn(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        item {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Surface(shape = RoundedCornerShape(16.dp), color = Panel) {
                                    Text("⬡", Modifier.padding(14.dp), color = Cyan, fontSize = 30.sp)
                                }
                                Spacer(Modifier.width(12.dp))
                                Column {
                                    Text("NEXUS SECURITY", fontSize = 22.sp, fontWeight = FontWeight.Black)
                                    Text("ETHICAL WEB AUDIT LAB", color = Muted, fontSize = 11.sp, letterSpacing = 2.sp)
                                }
                            }
                        }
                        item {
                            Card(colors = CardDefaults.cardColors(containerColor = Panel)) {
                                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                    Text("Nova auditoria", fontSize = 19.sp, fontWeight = FontWeight.Bold)
                                    OutlinedTextField(value = url, onValueChange = { url = it }, modifier = Modifier.fillMaxWidth(),
                                        label = { Text("URL HTTPS do site") }, placeholder = { Text("https://exemplo.com") },
                                        singleLine = true, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri))
                                    Row(verticalAlignment = Alignment.CenterVertically) {
                                        Checkbox(checked = authorized, onCheckedChange = { authorized = it })
                                        Text("Tenho autorização escrita para testar este domínio.", fontSize = 12.sp, color = Muted)
                                    }
                                    Button(onClick = {
                                        busy = true; message = "Executando verificações não destrutivas…"
                                        lifecycleScope.launch {
                                            try {
                                                val result = withContext(Dispatchers.IO) { SafeWebAuditor.scan(url, authorized) }
                                                report = result; latestReport = result
                                                message = "Auditoria concluída: ${result.findings.size} achados."
                                            } catch (e: Exception) { message = e.message ?: "Falha na auditoria." }
                                            busy = false
                                        }
                                    }, enabled = !busy, modifier = Modifier.fillMaxWidth()) {
                                        Text(if (busy) "ANALISANDO…" else "INICIAR AUDITORIA")
                                    }
                                    Text(message, color = Muted, fontSize = 12.sp)
                                }
                            }
                        }
                        item { Text("Módulos de auditoria", fontSize = 18.sp, fontWeight = FontWeight.Bold) }
                        item { ModuleGrid() }
                        if (report != null) {
                            item {
                                Card(colors = CardDefaults.cardColors(containerColor = Panel)) {
                                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                        Text("Relatório: ${report!!.host}", fontWeight = FontWeight.Bold, fontSize = 18.sp)
                                        Text("Nota indicativa: ${report!!.score}/100", color = Cyan, fontSize = 24.sp, fontWeight = FontWeight.Black)
                                        Text("Verificações: ${report!!.checked} • Achados: ${report!!.findings.size}", color = Muted)
                                        Button(onClick = { exportLauncher.launch("NEXUS_${report!!.host}_AUDIT.txt") }, modifier = Modifier.fillMaxWidth()) {
                                            Text("EXPORTAR RELATÓRIO TXT")
                                        }
                                    }
                                }
                            }
                            items(report!!.findings) { finding ->
                                Card(colors = CardDefaults.cardColors(containerColor = Panel)) {
                                    Column(Modifier.padding(14.dp)) {
                                        Text(finding.title, fontWeight = FontWeight.Bold)
                                        Text("${finding.severity} • ${finding.location}", color = Cyan, fontSize = 12.sp)
                                        Text(finding.detail, color = Muted, fontSize = 13.sp)
                                        Text("Correção: ${finding.fix}", fontSize = 12.sp)
                                    }
                                }
                            }
                        }
                        item { Text("Os testes usam apenas requisições HEAD, sem exploração, autenticação, força bruta ou coleta de conteúdo/segredos.", color = Muted, fontSize = 11.sp) }
                    }
                }
            }
        }
    }
}

@Composable private fun ModuleGrid() {
    val modules = listOf("TLS / HTTPS", "Security Headers", "Exposição de caminhos", "Redirecionamentos", "Configuração web", "Relatórios locais")
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        modules.chunked(2).forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                row.forEach { name ->
                    Card(Modifier.weight(1f), colors = CardDefaults.cardColors(containerColor = Panel)) {
                        Text("◈  $name", Modifier.padding(12.dp), fontSize = 12.sp)
                    }
                }
                if (row.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}
