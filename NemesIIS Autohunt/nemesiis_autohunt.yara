rule win_nemesiis_autohunt_worm_122026 {
  meta:
    author          = "0x0d4y"
    description     = "Detects the NemesIIS Autohunt"
    referente       = "Internal Research.. soon on 0x0d4y's blog"
    date            = "2026-12-16"
    score           = 100
    malware_family  = "win.nemesiis_autohunt"
    sample_sha256   = "02c28d2dc4913434607a15947b93dc7c6185f7009f190bac8fc648e2d681fd41"
    license         = "CC BY 4.0"

  strings:
    $exploit_I        = "aspnet_webadmin" ascii wide nocase
    $exploit_II 	    = "UseShellExecute" ascii wide nocase
    $exploit_III	    = "Process.Start" ascii wide nocase
    $exploit_IV		    = "/default.aspx" ascii wide nocase
    $exploit_V		    = "/.../.../.../.../.../.../.../..." ascii wide nocase
    $debug_msg_I	    = "payload sent" ascii wide nocase
    $debug_msg_II	    = "scan" ascii wide nocase
    $debug_msg_III	  = "NemesIIS Autohunt" ascii wide nocase
    $debug_msg_IV 	  = "random country loop" ascii wide nocase
    $persistence_I	  = "WinDefUpd" ascii wide nocase
    $persistence_II	  = "/c schtasks /run /tn " ascii wide nocase
    $log_file		      = ".log" ascii wide nocase
    $cmd_exec_I		    = "/c start /b powershell -nop -w hidden -enc" ascii wide nocase
    $cmd_exec_II	    = "/c start /b certutil -urlcache -split -f" ascii wide nocase
    $cmd_exec_III	    = "/c wmic process call create" ascii wide nocase
    $cmd_exec_IV	    = "/c start /b cmd /c ping -n" ascii wide nocase

  condition:
    3 of ($exploit_*) and
    2 of ($debug_msg_*) and
    1 of ($persistence_*) and
    $log_file and
    2 of ($cmd_exec_*)
}
