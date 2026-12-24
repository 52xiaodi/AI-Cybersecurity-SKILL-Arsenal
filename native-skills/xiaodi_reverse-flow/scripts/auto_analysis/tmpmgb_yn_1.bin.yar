rule AutoGen_tmpmgb_yn_1_bin {
    meta:
        description = "Auto-generated for tmpmgb_yn_1.bin"
        date = "2026-07-09"
        sha256 = "a06dab0d510be621c1cbbd5422cb855d45f9c8d225fd1f9fb420b27d16a15d1c"
        file_type = "unknown"

    strings:
        $magic = { 4e4f545f }
        $s0 = "NOT_A_VALID_BINARY_XXXX" ascii wide

    condition:
        $magic at 0 and any of ($s*)
}
