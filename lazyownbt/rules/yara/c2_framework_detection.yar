rule C2_HTTP_Beacon_Pattern
{
    meta:
        description = "HTTP C2 beacon communication patterns"
        author = "LazyOwnBT"
        severity = "high"
        category = "c2"
    strings:
        $uri_login = "/login/process.php" ascii
        $uri_submit = "/submit.php?id=" ascii
        $sleep = "sleep" ascii nocase
        $jitter = "jitter" ascii nocase
        $cobalt_a = "/ca" ascii
        $cobalt_b = "/submit" ascii
        $cobalt_c = "/pixel" ascii
        $sleeptime = "sleeptime" ascii nocase
    condition:
        ($cobalt_a and $cobalt_b and $cobalt_c) or
        ($uri_submit and $sleep and $jitter) or
        ($sleeptime and $sleep)
}

rule C2_Reverse_Shell_Pattern
{
    meta:
        description = "Reverse shell command fragments"
        author = "LazyOwnBT"
        severity = "critical"
        category = "execution"
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i" ascii
        $nc_exec = " -e /bin/" ascii nocase
        $socat_exec = "socat" ascii nocase
        $exec_pty = "exec:" ascii nocase
    condition:
        ($bash_tcp and $bash_i) or
        ($nc_exec) or
        ($socat_exec and $exec_pty)
}

rule C2_Sliver_Meterpreter
{
    meta:
        description = "Sliver and Meterpreter framework indicators"
        author = "LazyOwnBT"
        severity = "high"
        category = "c2"
    strings:
        $sliver = "sliver" ascii nocase
        $bishopfox = "BishopFox" ascii nocase
        $meterpreter = "meterpreter" ascii nocase
        $msf_reverse = "windows/meterpreter/reverse" ascii nocase
        $mtls = "mtls://" ascii nocase
    condition:
        $sliver or $bishopfox or
        ($meterpreter and ($msf_reverse or $mtls))
}

rule Agentic_Scanner_Markers
{
    meta:
        description = "Autonomous agent and scanner markers seen in honeypot traffic"
        author = "LazyOwnBT"
        severity = "low"
        category = "discovery"
    strings:
        $artex = "artex" ascii nocase
        $agent = "autonomous agent" ascii nocase
        $llm = "llm" ascii nocase
        $gpt = "gpt-" ascii nocase
        $claude = "claude" ascii nocase
        $scanner_a = "sqlmap" ascii nocase
        $scanner_b = "nikto" ascii nocase
        $scanner_c = "nuclei" ascii nocase
        $scanner_d = "zgrab" ascii nocase
    condition:
        $artex or $agent or
        (any of ($scanner_*)) or
        (2 of ($llm, $gpt, $claude))
}
