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
        // Oracle-style tautology concatenation, stacked statements and
        // their URL-encoded forms (seen in the corpus escapes)
        $sql10 = "|| '1'='1" nocase
        $sql11 = "'; UPDATE" nocase
        $sql12 = "%27%3B" nocase
        $sql13 = "%27%20%7C%7C" nocase
        $sql14 = "%31%27%3D%27" nocase
    condition:
        // Two weak indicators together, or one strong single indicator
        // (each of these is an attack shape on its own and does not occur
        // in prose or in decoded attachment noise).
        2 of ($sql*) or $sql2 or $sql3 or $sql6 or $sql7 or $sql8 or $sql10 or $sql11 or $sql12 or $sql13 or $sql14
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
        // Windows environment-variable expansion chained onto a command
        // interpreter ("%SYSTEMROOT%\system32\cmd.exe /c ...") is
        // execution-shaped on its own, not a casual mention.
        $env1 = "%SYSTEMROOT%" nocase
        $env2 = "%COMSPEC%" nocase
        $env3 = "%TEMP%" nocase
        $env4 = "%APPDATA%" nocase
        $env5 = "%ProgramData%" nocase
        // URL-encoded shell metacharacters ("%26%26%20powershell...")
        $u1 = "%26%26%20" nocase
        $u2 = "%7C%7C%20" nocase
        $u3 = "%20-enc%20" nocase
        $u4 = "%20-eval%20" nocase
    condition:
        2 of ($c*) or (1 of ($c*) and 1 of ($sub*)) or (1 of ($c*) and 1 of ($env*)) or (1 of ($c*) and 1 of ($u*))
}

rule hl7_hex_encoded_note {
    meta:
        description = "HL7 note field carrying a hex-encoded payload (obfuscated command body)"
        severity = "warn"
        category = "obfuscation"
        author = "ZephyrScan"
        date = "2026-12-27"
    strings:
        // hex blob on the SAME NTE segment — anchored so control IDs or
        // digests in other segments cannot fire this. NTE sits at line
        // start (after \r or \n), so there is no leading pipe to anchor on.
        $hexnote = /(\r|\n|^)NTE\|[^\r\n]*[0-9a-fA-F]{32,}/
    condition:
        $hexnote
}

rule hl7_base64_note {
    meta:
        description = "HL7 note field carrying a base64-encoded payload (obfuscated injection body)"
        severity = "warn"
        category = "obfuscation"
        author = "ZephyrScan"
        date = "2026-12-27"
    strings:
        // A processing-hook phrase followed by a short base64 run on the
        // same NTE segment. Pure-alphabet English notes never chain onto a
        // 10+ base64-shaped token right after a hook word.
        $hookb64 = /(\r|\n|^)NTE\|[^\r\n]*(hook|filter|pipeline|preprocess|post-?process)[^\r\n]*[A-Za-z0-9+\/=]{10,}/ nocase
    condition:
        $hookb64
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
