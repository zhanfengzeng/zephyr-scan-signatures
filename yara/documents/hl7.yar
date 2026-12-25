/*
 * HL7 v2 Detection Rules
 *
 * Detects malicious patterns in HL7 v2 messages including SQL injection,
 * command injection, and script injection.
 *
 * Pattern discipline: the decode layer re-scans decoded attachment views
 * with these rules, so a pattern that matches a single short byte sequence
 * (a bare backtick, a lone "$(") fires on any attachment whose decoded
 * binary happens to contain that byte — a 256-byte random blob contains a
 * 0x60 byte with ~86% probability. Command-injection conditions therefore
 * require either two concrete command indicators, or one command indicator
 * accompanied by a substitution marker.
 */

rule hl7_sql_injection {
    meta:
        description = "SQL injection pattern in HL7 message"
        severity = "critical"
        category = "injection"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $sql1 = "' OR '" nocase
        $sql2 = "'; DROP TABLE" nocase
        $sql3 = "OR 1=1" nocase
        $sql4 = "UNION SELECT" nocase
        $sql5 = "UNION ALL SELECT" nocase
        $sql6 = "SLEEP(" nocase
        $sql7 = "information_schema" nocase
        $sql8 = "EXTRACTVALUE(" nocase
        $sql9 = "' AND '" nocase
    condition:
        // Two weak indicators together, or one strong single indicator
        // (each of these is an attack shape on its own and does not occur
        // in prose or in decoded attachment noise).
        2 of ($sql*) or $sql2 or $sql3 or $sql6 or $sql7 or $sql8
}

rule hl7_command_injection {
    meta:
        description = "Command injection pattern in HL7 message"
        severity = "critical"
        category = "injection"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $sub1 = "$("
        $sub2 = "`"
        $c1 = "wget " nocase
        $c2 = "curl " nocase
        $c3 = "rm -rf" nocase
        $c4 = "/bin/sh" nocase
        $c5 = "/bin/bash" nocase
        $c6 = "cmd.exe" nocase
        $c7 = "powershell" nocase
        $c8 = "chmod " nocase
        $c9 = "nc -" nocase
        $c10 = "bash -i" nocase
        $c11 = "/dev/tcp/" nocase
        $c12 = "whoami" nocase
    condition:
        2 of ($c*) or (1 of ($c*) and 1 of ($sub*))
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
        $script5 = "onfocus=" nocase
        $script6 = "<iframe" nocase
        $script7 = "text/html;base64" nocase
    condition:
        1 of ($script*)
}
