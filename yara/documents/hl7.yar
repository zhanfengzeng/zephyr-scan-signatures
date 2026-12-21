/*
 * HL7 v2 Detection Rules
 *
 * Detects malicious patterns in HL7 v2 messages including SQL injection,
 * command injection, and script injection.
 */

rule hl7_sql_injection {
    meta:
        description = "SQL injection pattern in HL7 message"
        severity = "critical"
        category = "injection"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $sql1 = "' OR '1'='1" nocase
        $sql2 = "'; DROP TABLE" nocase
        $sql3 = "1=1--" nocase
        $sql4 = "UNION SELECT" nocase
    condition:
        any of ($sql*)
}

rule hl7_command_injection {
    meta:
        description = "Command injection pattern in HL7 message"
        severity = "critical"
        category = "injection"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $cmd1 = "$(" nocase
        $cmd2 = "`" nocase
        $cmd3 = "| bash" nocase
        $cmd4 = "| cmd" nocase
    condition:
        any of ($cmd*)
}

rule hl7_script_injection {
    meta:
        description = "Script injection pattern in HL7 message"
        severity = "critical"
        category = "xss"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $script1 = "<script" nocase
        $script2 = "javascript:" nocase
        $script3 = "onerror=" nocase
        $script4 = "onload=" nocase
    condition:
        any of ($script*)
}
