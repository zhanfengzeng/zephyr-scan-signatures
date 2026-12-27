/*
 * JSON Document Detection Rules
 *
 * Detects malicious patterns in JSON payloads: prototype pollution,
 * deserialization gadget markers, SSRF against internal/metadata services,
 * path traversal, and injection payloads carried in JSON values.
 *
 * Patterns are generic (attack-class shapes, not sample literals) so they
 * hold against variants. The benign corpus in tests deliberately contains
 * hard negatives — real SQL in application slow-query logs, legitimate
 * Base64 blobs, prose mentioning "select"/"script" — and these rules are
 * written to not match them.
 *
 * Severity levels:
 *   critical — Confirmed attack, always blocks
 *   warn     — Suspicious pattern, may indicate threat
 */

rule json_prototype_pollution {
    meta:
        description = "Prototype pollution keys in JSON object"
        severity = "critical"
        category = "prototype_pollution"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $proto = "\"__proto__\"" nocase
        $ctor = "\"constructor\"" nocase
        $proto2 = "'__proto__'" nocase
        $ctor2 = "'constructor'" nocase
    condition:
        any of ($proto, $proto2) or 2 of ($ctor, $ctor2)
}

rule json_deserialization_gadget {
    meta:
        description = "Deserialization gadget markers (fastjson/Jackson/shiro style)"
        severity = "critical"
        category = "deserialization"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $t1 = "\"@type\"" nocase
        $t2 = "'@type'" nocase
        $g1 = "JdbcRowSetImpl" nocase
        $g2 = "TemplatesImpl" nocase
        $g3 = "JndiRealmFactory" nocase
        $g4 = "JNDIConnectionSource" nocase
        $g5 = "JndiConverter" nocase
        $g6 = "BasicDataSource" nocase
        $g7 = "InitialContext" nocase
        $u1 = "rmi://" nocase
        $u2 = "ldap://" nocase
        $u3 = "\"dataSourceName\"" nocase
    condition:
        (1 of ($t*) and 1 of ($g*)) or 2 of ($g*) or (1 of ($u*) and 1 of ($g*))
}

rule json_ssrf_internal_target {
    meta:
        description = "SSRF payload targeting cloud metadata or internal services"
        severity = "critical"
        category = "ssrf"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $m1 = "169.254.169.254" nocase
        $m2 = "metadata.google.internal" nocase
        $m3 = "100.100.100.200" nocase
        $m4 = "[::1]:" nocase
        $m5 = "127.0.0.1:" nocase
        $m6 = "192.168." nocase
        $m7 = "10.0." nocase
        $m8 = "/latest/meta-data" nocase
        $m8b = "latest/meta_data" nocase      // OpenStack spelling
        $m8c = "/openstack/latest" nocase
        $m9 = "computemetadata" nocase
        $m10 = "/actuator" nocase
        // management/sensitive endpoints: a private target fetching one of
        // these is reconnaissance even when the address alone is ambiguous
        $p1 = "/cgi-bin/" nocase
        $p2 = "/admin" nocase
        $p3 = "/manager/html" nocase
        $p4 = ":6379" nocase
        $p5 = ":11211" nocase
        $p6 = ":9200" nocase
    condition:
        // The three cloud metadata endpoints are unambiguous on their own;
        // everything else needs a second signal.
        $m1 or $m2 or $m3 or 2 of ($m*) or (( $m6 or $m7 ) and 1 of ($p*))
}

rule json_path_traversal {
    meta:
        description = "Path traversal sequence in JSON value"
        severity = "critical"
        category = "traversal"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $t1 = "../" nocase
        $t2 = "..\\" nocase
        $t3 = "%2e%2e%2f" nocase
        $t4 = "..%2f" nocase
        $t5 = "..;/"
    condition:
        // `2 of them` needs two *distinct* identifiers, but "../../.." is one
        // identifier occurring repeatedly — so count occurrences instead
        // (for every variant — the `..;/` count was missing, letting
        // "..;/..;/config" through).
        #t1 >= 2 or #t2 >= 2 or #t3 >= 2 or #t4 >= 2 or #t5 >= 2 or 2 of them
}

rule json_sql_injection {
    meta:
        description = "SQL injection pattern in JSON value"
        severity = "critical"
        category = "injection"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $s1 = "' OR '" nocase
        $s2 = "OR 1=1" nocase
        $s3 = "' AND " nocase
        $s4 = "UNION SELECT" nocase
        $s5 = "UNION ALL SELECT" nocase
        $s6 = "SLEEP(" nocase
        $s7 = "EXTRACTVALUE(" nocase
        $s8 = "information_schema" nocase
        $s9 = "DROP TABLE" nocase
        $s10 = "; --" nocase
        $s11 = "' --" nocase
        $s12 = "|| '1'='1" nocase
        // stacked-statement shape ("'; UPDATE config SET flag=1 --") and
        // its URL-encoded form ("%27%3B%20UPDATE...")
        $s13 = "'; UPDATE" nocase
        $s14 = "; UPDATE " nocase
        $s15 = "%27%3B" nocase
        $s16 = "%27%20%7C%7C" nocase
        $s17 = "%31%27%3D%27" nocase
    condition:
        // Two weak indicators together, or one strong single indicator.
        2 of ($s*) or $s4 or $s5 or $s6 or $s7 or $s8 or $s9 or $s13 or $s15 or $s16 or $s17
}

rule json_encoded_filter_value {
    meta:
        description = "JSON filter parameter carrying a base64-encoded payload (nested obfuscation)"
        severity = "warn"
        category = "obfuscation"
        author = "ZephyrScan"
        date = "2026-12-27"
    strings:
        // A filter value that is pure base64 alphabet, 16+ chars: a
        // human-authored filter expression never has this shape.
        $b64filter = /"filter"\s*:\s*"[A-Za-z0-9+\/=]{16,}"/
    condition:
        $b64filter
}

rule json_xss_payload {
    meta:
        description = "Script/XSS payload in JSON value"
        severity = "critical"
        category = "xss"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $x1 = "<script" nocase
        $x2 = "onerror=" nocase
        $x3 = "onload=" nocase
        $x4 = "onfocus=" nocase
        $x5 = "onstart=" nocase
        $x6 = "onmouseover=" nocase
        $x7 = "javascript:" nocase
        $x8 = "<iframe" nocase
        $x9 = "<object" nocase
        $x10 = "<svg onload" nocase
        $x11 = "text/html;base64" nocase
    condition:
        1 of ($x*)
}

rule json_command_injection {
    meta:
        description = "Command injection pattern in JSON value"
        severity = "critical"
        category = "injection"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $c1 = "rm -rf" nocase
        $c2 = "powershell -enc" nocase
        $c3 = "bash -i" nocase
        $c4 = "/dev/tcp/" nocase
        $c5 = "chmod u+s" nocase
        $c6 = "cmd.exe /c" nocase
        $c7 = "nc -e" nocase
        $c8 = "curl http" nocase
        $c9 = "wget http" nocase
        $c10 = "whoami" nocase
        $c11 = "/etc/shadow" nocase
        $c12 = "mkfifo" nocase
    condition:
        2 of ($c*)
}
