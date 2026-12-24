rule AutoGen_tmp0lw0n9k8 {
    meta:
        description = "Auto-generated rule for tmp0lw0n9k8.bin"
        date = "2026-07-09"
        sha256 = "a06dab0d510be621c1cbbd5422cb855d45f9c8d225fd1f9fb420b27d16a15d1c"
        md5 = "1f9e4524c938ee488cca3e1542104e3e"
        file_size = 23
        file_type = "unknown"
        generated_by = "yara_gen.py"

    strings:
        $s0 = "NOT_A_VALID_BINARY_XXXX" ascii wide
        $magic = { 4e4f545f } at 0

    condition:
        $magic and 1 of ($s*)
}
