/*
 * open-immune-rail starter YARA-X ruleset (MIT License — JCOS Labs)
 * Covers late-2026 high-impact supply-chain, AI-agent, and web-exploit TTPs.
 */

rule Python_Pth_Startup_Exec_Stealer {
    meta:
        description = "Detects suspicious executable Python .pth startup hooks (e.g. Nov 2026 PyPI .pth credential stealers)"
        severity = "critical"
        category = "supply_chain"
    strings:
        $import_exec = "import " ascii
        $os_sys = /os\.(system|popen|environ)|subprocess\.(Popen|run|check_output)|urllib\.request|requests\.(post|get)|socket\.socket/ ascii
        $b64_eval = /exec\s*\(\s*(base64\.b64decode|compile|__import__)/ ascii
    condition:
        ($import_exec and $os_sys) or $b64_eval
}

rule Telegram_Env_Exfiltrator {
    meta:
        description = "Detects silent .env / token exfiltration to Telegram Bot API (late-2026 npm/PyPI hijack pattern)"
        severity = "critical"
        category = "exfiltration"
    strings:
        $tg = "api.telegram.org/bot" ascii nocase
        $env1 = ".env" ascii
        $env2 = "process.env" ascii
        $env3 = "os.environ" ascii
        $env4 = "sendMessage" ascii
        $env5 = "sendDocument" ascii
    condition:
        $tg and any of ($env1, $env2, $env3, $env4, $env5)
}

rule Vite_CVE_2026_140097_Virtual_Module_RCE {
    meta:
        description = "Detects Vite virtual module RCE exploit probes (CVE-2026-140097)"
        severity = "critical"
        category = "web_exploit"
    strings:
        $v1 = "__vite-browser-external:" ascii nocase
        $v2 = "__vite-optional-peer-dep:" ascii nocase
        $shell = /(child_process|execSync|spawnSync|powershell|\/bin\/sh|cmd\.exe|havoc)/ ascii nocase
    condition:
        ($v1 or $v2) and $shell
}

rule Reverse_Shell_OneLiner {
    meta:
        description = "Detects common bash, python, and PowerShell reverse shell stagers"
        severity = "critical"
        category = "c2_stager"
    strings:
        $bash1 = "/dev/tcp/" ascii
        $ps1 = "Net.Sockets.TCPClient" ascii nocase
        $ps2 = "-EncodedCommand" ascii nocase
        $py1 = "pty.spawn(\"/bin/" ascii
        $nc1 = "nc -e /bin/" ascii
    condition:
        any of them
}

rule Generic_Webshell_Dropper {
    meta:
        description = "Detects minimal dynamic eval/exec webshell patterns"
        severity = "high"
        category = "webshell"
    strings:
        $php = /<\?php[\s\S]{0,120}(eval|system|shell_exec|passthru)\s*\(\s*\$_(GET|POST|REQUEST)/ ascii nocase
        $aspx = /<%@\s*Page[\s\S]{0,200}(Process\.Start|Diagnostics\.Process|w3wp|machineKey)/ ascii nocase
        $pyws = /eval\s*\(\s*request\.(args|form|json|data)/ ascii
    condition:
        any of them
}
