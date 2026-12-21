package com.nexus.security

import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.util.Locale

data class Finding(val title: String, val severity: String, val location: String, val detail: String, val fix: String)
data class AuditReport(val host: String, val checked: Int, val score: Int, val findings: List<Finding>, val generatedAt: String) {
    fun toText(): String = buildString {
        appendLine("NEXUS SECURITY - RELATORIO DE AUDITORIA")
        appendLine("Alvo: $host")
        appendLine("Gerado em: $generatedAt")
        appendLine("Nota indicativa: $score/100")
        appendLine("Verificacoes: $checked")
        appendLine()
        findings.forEachIndexed { i, f ->
            appendLine("[${i + 1}] ${f.severity}: ${f.title}")
            appendLine("Local: ${f.location}")
            appendLine("Evidencia: ${f.detail}")
            appendLine("Correcao: ${f.fix}")
            appendLine()
        }
        appendLine("Limites: verificacoes HEAD nao destrutivas; nenhum corpo de resposta, senha, token ou segredo foi coletado.")
        appendLine("Este resultado nao substitui pentest manual autorizado.")
    }
}

object SafeWebAuditor {
    private val paths = listOf("/.env", "/.git/HEAD", "/debug", "/server-status", "/logs/", "/backup.zip")
    private val headers = listOf(
        "Strict-Transport-Security" to "HSTS ausente",
        "Content-Security-Policy" to "Content Security Policy ausente",
        "X-Content-Type-Options" to "X-Content-Type-Options ausente",
        "Referrer-Policy" to "Referrer Policy ausente",
        "Permissions-Policy" to "Permissions Policy ausente"
    )

    fun scan(input: String, authorized: Boolean): AuditReport {
        require(authorized) { "Confirme que possui autorização escrita para este domínio." }
        val normalized = if (input.startsWith("https://", true)) input else "https://$input"
        val uri = URL(normalized)
        require(uri.protocol.equals("https", true)) { "Somente HTTPS é permitido." }
        require(uri.userInfo == null && uri.port in listOf(-1, 443)) { "URL com credenciais ou porta personalizada não permitida." }
        val host = uri.host.lowercase(Locale.ROOT)
        require(host.isNotBlank() && !host.endsWith(".local") && host != "localhost") { "Host inválido ou local." }
        val addresses = InetAddress.getAllByName(host)
        require(addresses.isNotEmpty() && addresses.all { !it.isAnyLocalAddress && !it.isLoopbackAddress && !it.isSiteLocalAddress && !it.isLinkLocalAddress }) {
            "O domínio resolve para endereço privado/local; auditoria bloqueada."
        }
        val findings = mutableListOf<Finding>()
        var checked = 0
        val root = request(uri)
        checked++
        headers.forEach { (header, title) ->
            if (root.second[header].isNullOrBlank()) findings += Finding(title, "MÉDIO", "/", "O cabeçalho $header não foi observado na resposta HTTPS.", "Configure o cabeçalho conforme as necessidades da aplicação.")
        }
        if (root.first in 200..299 && root.second["Strict-Transport-Security"].isNullOrBlank()) {
            findings += Finding("Política HSTS ausente", "MÉDIO", "/", "A resposta HTTPS não apresentou HSTS.", "Configure Strict-Transport-Security após validar todos os subdomínios.")
        }
        paths.forEach { path ->
            try {
                val result = request(URL("https://$host$path"))
                checked++
                if (result.first in 200..299) findings += Finding(
                    "Caminho sensível possivelmente acessível", if (path == "/.env" || path == "/.git/HEAD" || path.endsWith(".zip")) "ALTO" else "MÉDIO",
                    path, "O servidor respondeu HTTP ${result.first} a uma requisição HEAD. Conteúdo não foi baixado nem armazenado.",
                    "Bloqueie o acesso público, mova arquivos para fora da raiz web e valide as regras do servidor."
                )
            } catch (_: Exception) { checked++ }
        }
        val penalty = findings.sumOf { when (it.severity) { "ALTO" -> 20; "MÉDIO" -> 8; else -> 3 } }
        return AuditReport(host, checked, (100 - penalty).coerceAtLeast(0), findings, java.time.Instant.now().toString())
    }

    private fun request(url: URL): Pair<Int, Map<String, String>> {
        val c = (url.openConnection() as HttpURLConnection)
        c.requestMethod = "HEAD"
        c.connectTimeout = 7000
        c.readTimeout = 7000
        c.instanceFollowRedirects = false
        c.setRequestProperty("User-Agent", "NexusSecurity-Audit/1.0 (authorized non-invasive checks)")
        return try {
            val code = c.responseCode
            val map = c.headerFields.filterKeys { it != null }.mapKeys { it.key!! }
                .mapValues { it.value.joinToString("; ") }
            code to map
        } finally { c.disconnect() }
    }
}
