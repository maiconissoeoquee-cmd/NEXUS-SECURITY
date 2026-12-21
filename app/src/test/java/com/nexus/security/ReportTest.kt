package com.nexus.security

import org.junit.Assert.assertTrue
import org.junit.Test

class ReportTest {
    @Test fun reportContainsSafetyLimitations() {
        val report = AuditReport("example.com", 1, 100, emptyList(), "2026-01-01T00:00:00Z")
        assertTrue(report.toText().contains("nenhum corpo de resposta"))
    }
}
