/*
 * XML Document Detection Rules
 *
 * Detects malicious patterns in XML documents including XXE attacks,
 * entity expansion bombs, and XSLT-based attacks.
 *
 * Severity levels:
 *   critical — Confirmed attack, always blocks
 *   warn     — Suspicious pattern, may indicate threat
 *   info     — Informational, no action required
 */

rule xml_xxe_external_entity {
    meta:
        description = "XML external entity declaration (possible XXE attack)"
        severity = "critical"
        category = "xxe"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $doctype = "<!DOCTYPE" nocase
        $entity = "<!ENTITY" nocase
    condition:
        $doctype and $entity
}

rule xml_xinclude_remote {
    meta:
        description = "XInclude directive may fetch external content"
        severity = "warn"
        category = "xinclude"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $xi = "xi:include" nocase
    condition:
        $xi
}

rule xml_xslt_script {
    meta:
        description = "Embedded XSLT stylesheet (potential for code execution)"
        severity = "critical"
        category = "xslt"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $xsl = "xsl:stylesheet" nocase
        $xslt = "xsl:transform" nocase
    condition:
        $xsl or $xslt
}

rule xml_script_tag {
    meta:
        description = "Script element in XML payload"
        severity = "critical"
        category = "xss"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $script = "<script" nocase
    condition:
        $script
}

rule xml_active_content {
    meta:
        description = "Active content element (object/embed/iframe)"
        severity = "warn"
        category = "active_content"
        author = "ZephyrScan"
        date = "2026-01-01"
    strings:
        $object = "<object" nocase
        $embed = "<embed" nocase
        $iframe = "<iframe" nocase
    condition:
        any of ($object, $embed, $iframe)
}

rule xml_soap_command_execution {
    meta:
        description = "Command interpreter execution passed as a SOAP body parameter"
        severity = "critical"
        category = "exploit"
        author = "ZephyrScan"
        date = "2026-12-27"
    strings:
        $soap1 = "soapenv:Envelope" nocase
        $soap2 = "soap:Envelope" nocase
        $soap3 = ":Body" nocase
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "%SYSTEMROOT%" nocase
        $cmd3 = "/bin/sh" nocase
        $cmd4 = "powershell" nocase
        $cmd5 = "cscript" nocase
        $cmd6 = "mshta" nocase
        $cmd7 = "telnet " nocase
        $cmd8 = "nc -" nocase
    condition:
        // The SOAP envelope itself is the gate: inside a Body parameter,
        // ONE execution-shaped word is already an attack — benign service
        // calls never carry interpreters.
        1 of ($soap*) and 1 of ($cmd*)
}

rule xml_soap_hex_encoded_command {
    meta:
        description = "SOAP parameter carrying a hex- or base64-encoded payload (obfuscated command body)"
        severity = "warn"
        category = "obfuscation"
        author = "ZephyrScan"
        date = "2026-12-27"
    strings:
        $soap1 = "soapenv:Envelope" nocase
        $soap2 = "soap:Envelope" nocase
        // encoded blob INSIDE the command parameter element — anchored so
        // a digest or assertion elsewhere in the envelope cannot fire this
        $cmdhex = /:command>[^<]*[0-9a-fA-F]{32,}/
        $cmdb64 = /:command>[A-Za-z0-9+\/=]{20,}/
    condition:
        1 of ($soap*) and 1 of ($cmd*)
}

rule xml_remote_stylesheet {
    meta:
        description = "Stylesheet processing instruction pointing at a remote host"
        severity = "warn"
        category = "xslt"
        author = "ZephyrScan"
        date = "2026-12-25"
    strings:
        $pi = "<?xml-stylesheet" nocase
        $r1 = "href=\"http" nocase
        $r2 = "href='http" nocase
        $r3 = "href=\"ftp" nocase
    condition:
        $pi and 1 of ($r*)
}
