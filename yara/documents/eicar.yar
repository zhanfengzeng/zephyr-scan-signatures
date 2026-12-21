/*
 * EICAR Test File Detection
 *
 * Detects the EICAR standard antivirus test file. This is a safe test
 * file that all antivirus products should detect.
 *
 * Reference: https://www.eicar.org/download-anti-malware-testfile/
 */

rule eicar_test_file {
    meta:
        description = "EICAR standard antivirus test file"
        severity = "critical"
        category = "test"
        author = "ZephyrScan"
        date = "2026-01-01"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
