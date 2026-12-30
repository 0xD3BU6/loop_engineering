# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-30

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 634 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

## What The Agent Did

1. Queried the MalwareBazaar Community API for recent submissions.
2. Walked every returned sample individually.
3. Normalized per-sample hashes, family labels, file names, file types, tags, and timestamps.
4. Produced per-sample IOC tables and exact SHA-256 YARA rules.
5. Wrote this Markdown report for GitHub publication and defender review.

## Run Outcome

| Metric | Value |
|---|---:|
| Samples analyzed | 100 |
| Total IOCs | 634 |
| Unique family labels | 5 |
| Unique file types | 9 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 52 |
| Mirai | 33 |
| Snowlight | 9 |
| Prometei | 4 |
| Gafgyt | 2 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 55 |
| sh | 18 |
| apk | 14 |
| exe | 7 |
| macho | 2 |
| zip | 1 |
| gz | 1 |
| py | 1 |
| bat | 1 |

## Per-Sample Analysis

### Sample 1: `8b34e8c8d24c3be2`

| Field | Value |
|---|---|
| SHA-256 | `8b34e8c8d24c3be268fb5e7a7397018068fa027fa0aff824d193f82a67edf536` |
| Family label | `unknown` |
| File name | `z` |
| File type | `elf` |
| First seen | `2026-12-30 06:43:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `08cc24a176bd8d8eac2a79e2d9371515` |
| SHA-1 | `38c5c599f9e376f3b2e2eb39ebf9c32e5f0e0512` |
| SHA-256 | `8b34e8c8d24c3be268fb5e7a7397018068fa027fa0aff824d193f82a67edf536` |
| SHA3-384 | `c204c56a450b576968cbbd026f6818da069ea6eab5130e2837c6e558410723c71adfe56a090d1f6bbd15c1e2468fbe9a` |
| TLSH | `T11213F9C5BC898B2152D42AB6FE2E608D33128FB4E2F97013CE185B2F578AC9B0577751` |
| SSDEEP | `768:BTnYsTYmessVh+YWzRAql2uROusltycNigYsfEaBhF6rTewfIq9zrODTDFCNvrUj:BTnT3ecRA3MycTnkqZYlezEnto5wAn0d` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_8b34e8c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b34e8c8d24c3be268fb5e7a7397018068fa027fa0aff824d193f82a67edf536"
    family = "unknown"
    file_name = "z"
    file_type = "elf"
    first_seen = "2026-12-30 06:43:04"
  condition:
    hash.sha256(0, filesize) == "8b34e8c8d24c3be268fb5e7a7397018068fa027fa0aff824d193f82a67edf536"
}
```

### Sample 2: `f8aaac5f0fa970e9`

| Field | Value |
|---|---|
| SHA-256 | `f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416` |
| Family label | `unknown` |
| File name | `f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416.apk` |
| File type | `apk` |
| First seen | `2026-12-30 06:42:17` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4141f8801a341b83fef6bbed4d832597` |
| SHA-1 | `6264b4aae36ff8738c101912fb344cde1d786a5c` |
| SHA-256 | `f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416` |
| SHA3-384 | `8bb86441fccf59b247029c1cc2afa5cf8a6ad54674ff7b5926c048bc0d1509ba36ea3d3a7011b9995d9f0d92218c3834` |
| TLSH | `T16F67235BFF84AABAF4F2833008359715EA0B5C208B57A2975914323C68F76D41F99EDC` |
| SSDEEP | `786432:WwOH0j9Mrd4+/1GZmoIkXPU2dvYwAZzInEQbhgvd14:W05UroIkXPZfAZuDbhcS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_f8aaac5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416"
    family = "unknown"
    file_name = "f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416.apk"
    file_type = "apk"
    first_seen = "2026-12-30 06:42:17"
  condition:
    hash.sha256(0, filesize) == "f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416"
}
```

### Sample 3: `9774e71561bdebc5`

| Field | Value |
|---|---|
| SHA-256 | `9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e` |
| Family label | `unknown` |
| File name | `9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e.apk` |
| File type | `apk` |
| First seen | `2026-12-30 06:41:43` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fc7f64d7b38aea2f08b610da4b33739a` |
| SHA-1 | `41a3a16acbfa733ac04ce31b467ced00efed1362` |
| SHA-256 | `9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e` |
| SHA3-384 | `36d56cb3c9d3707450a3c92a4d72f0b2fc7ee7a4cacfdff030719faf79d0532d12b6887cf30aeeeb8bd12a25a797ff83` |
| TLSH | `T14F67239BFF899976F4F383315432A631D90B5C308B6392979D55363928B72E02F86DC8` |
| SSDEEP | `393216:p507uJz5twF4343+EJSH1/CJ97HC7PydpTIy8A0aNrA/ZpR0/M/F9r80M:8uJz5gp/m0J97QKcFCof6/M/rO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_9774e715
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e"
    family = "unknown"
    file_name = "9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e.apk"
    file_type = "apk"
    first_seen = "2026-12-30 06:41:43"
  condition:
    hash.sha256(0, filesize) == "9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e"
}
```

### Sample 4: `b2504ec7ca416448`

| Field | Value |
|---|---|
| SHA-256 | `b2504ec7ca416448a9d03ac0d971b1a9960501b248947fdd6c42068812d38fc0` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-30 06:41:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b8d81021549607080774f9a372d062e` |
| SHA-1 | `30610a1f7ae4e99c2ca2eae0b3d8cac4cc2d0272` |
| SHA-256 | `b2504ec7ca416448a9d03ac0d971b1a9960501b248947fdd6c42068812d38fc0` |
| SHA3-384 | `c68e0bcac18fcc0fad74ea107db4f723bc01bbff0ce62d79c6a5930f8f6b0d88e4ee884d20f4b8b536bc551ce1e808d1` |
| TLSH | `T11FB34C32BD7A0D1BC4C4A47761F34261F2F6578510BC8A1E7EA20E8DEF1465032A77B9` |
| SSDEEP | `1536:Ab9orYvwtGCcKF2QurBS1KQSf/ajLnJlxLCHMtbX1PNW55otuD:q9oMoG6iIKQSnvstlPNwBD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_b2504ec7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2504ec7ca416448a9d03ac0d971b1a9960501b248947fdd6c42068812d38fc0"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-30 06:41:05"
  condition:
    hash.sha256(0, filesize) == "b2504ec7ca416448a9d03ac0d971b1a9960501b248947fdd6c42068812d38fc0"
}
```

### Sample 5: `d2749901f30ab256`

| Field | Value |
|---|---|
| SHA-256 | `d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb` |
| Family label | `unknown` |
| File name | `cakeminer-alpine.sh` |
| File type | `sh` |
| First seen | `2026-12-30 06:34:56` |
| Reporter | `MrLuigi` |
| Tags | `dockerapi, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9cbb3b6080a23f828621343a12354f6c` |
| SHA-1 | `e5f04462e8162ead94a979c3141014704e0db8e5` |
| SHA-256 | `d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb` |
| SHA3-384 | `e31b457cbb77e1f306baceaba4eece167b1b6c8b19ce8a09455f0d35a12b0c9cf5560e36cae582036b6d68dd0d85acef` |
| TLSH | `T18C0252B1F4944E363BAC8968B85B554E6582073F09B63E61708FF83872FC7366428735` |
| SSDEEP | `192:e6eZ680DR66RDzfzEixc5SGSJedJKYcQsX2PTL2Snrd:e6eZCx1GYenKLQsAxnrd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_d2749901
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb"
    family = "unknown"
    file_name = "cakeminer-alpine.sh"
    file_type = "sh"
    first_seen = "2026-12-30 06:34:56"
  condition:
    hash.sha256(0, filesize) == "d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb"
}
```

### Sample 6: `2e70a59c82e5c8cf`

| Field | Value |
|---|---|
| SHA-256 | `2e70a59c82e5c8cf738708b4e675f2a8768224916fc51e932f4c4339d25a0e07` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-30 06:32:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eca51ce1158af7c6f6177de574a79349` |
| SHA-1 | `63413f1239ef45ef945930a21127121d67882bc8` |
| SHA-256 | `2e70a59c82e5c8cf738708b4e675f2a8768224916fc51e932f4c4339d25a0e07` |
| SHA3-384 | `4789a8733f4bf9af5474fb4bbe102556cb93fc99c23ade08021a9d78a806fe290d2cdca8dac11d06866e46db77cbd9cb` |
| TLSH | `T164939E63D56A2E44D058A5FCB0708FBC4B13A9A5425B1EBA54B7C67C8083EFCB54A3F4` |
| SSDEEP | `1536:oYBIawruSZfJ2b+FmDFDln1TonWE9On5shYzjtLviAyBZa0itJwCageZ1jKd3qgF:oYBm8n1TonWEg5shYzjtLviAyBZa0it5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_2e70a59c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e70a59c82e5c8cf738708b4e675f2a8768224916fc51e932f4c4339d25a0e07"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-30 06:32:14"
  condition:
    hash.sha256(0, filesize) == "2e70a59c82e5c8cf738708b4e675f2a8768224916fc51e932f4c4339d25a0e07"
}
```

### Sample 7: `652eb0a46d8849c6`

| Field | Value |
|---|---|
| SHA-256 | `652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec` |
| Family label | `unknown` |
| File name | `652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec` |
| File type | `sh` |
| First seen | `2026-12-30 06:25:48` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87ce0d38efa7b387c4353a015972604a` |
| SHA-1 | `be89098007f7c5ac55707fbe05c87a6391e0234e` |
| SHA-256 | `652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec` |
| SHA3-384 | `8f9ec3c40a686be529956b1f205e4c3ba9ea9cd642e9f558071a0024de6764cc081d3ac488b5ec94c34b69f7ccd2abab` |
| TLSH | `T1C253C5E1FABAC8B1374E817C698A51413687053F051D3C28765F9A187F2C36CA2B9B76` |
| SSDEEP | `1536:4ehsEuqbyTXcyFYM16JMH0Mr/0DZI861mWvtQ:4ysEuqbyTXcyFvHvTaf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_652eb0a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec"
    family = "unknown"
    file_name = "652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec"
    file_type = "sh"
    first_seen = "2026-12-30 06:25:48"
  condition:
    hash.sha256(0, filesize) == "652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec"
}
```

### Sample 8: `982444415baa9ff8`

| Field | Value |
|---|---|
| SHA-256 | `982444415baa9ff85ff8cc0b30fde24135a82335207b3e42f7f94952ef88d938` |
| Family label | `Snowlight` |
| File name | `982444415baa9ff8.bin` |
| File type | `elf` |
| First seen | `2026-12-30 06:24:33` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `223519645485d378f493a9db15cbeca5` |
| SHA-1 | `49006dff0ce87bf77c4a448305f5443384ed5dae` |
| SHA-256 | `982444415baa9ff85ff8cc0b30fde24135a82335207b3e42f7f94952ef88d938` |
| SHA3-384 | `8a9f9cb4d9886f2791b37633dd52b3cbd0a010543746f3e01d96b4560839f20f4ae724a0b662e8298b586eb9b0b27473` |
| TLSH | `T108123047A2D0CE3FC8D953384467122472B794BEDF629723064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ym1+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmohrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_008_98244441
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "982444415baa9ff85ff8cc0b30fde24135a82335207b3e42f7f94952ef88d938"
    family = "Snowlight"
    file_name = "982444415baa9ff8.bin"
    file_type = "elf"
    first_seen = "2026-12-30 06:24:33"
  condition:
    hash.sha256(0, filesize) == "982444415baa9ff85ff8cc0b30fde24135a82335207b3e42f7f94952ef88d938"
}
```

### Sample 9: `d67b6a6ec285c8f9`

| Field | Value |
|---|---|
| SHA-256 | `d67b6a6ec285c8f9972d84af3749a6212d1b18aee794fbae53c328c0eb7350da` |
| Family label | `Snowlight` |
| File name | `d67b6a6ec285c8f9.bin` |
| File type | `elf` |
| First seen | `2026-12-30 06:24:25` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3bda20cfc8b9e35a1bec52c36ab12195` |
| SHA-1 | `721d337691a041e96ff4984f2bb55e894521cc8c` |
| SHA-256 | `d67b6a6ec285c8f9972d84af3749a6212d1b18aee794fbae53c328c0eb7350da` |
| SHA3-384 | `20675e3b8c14cbe239f0c730e4ce557bdca3e8d2568f9d31df0a0f934feb14b0d400b7c04e52efbc8af8070938b76af3` |
| TLSH | `T194123047A2D0CE3FC8D9533844A7122472B394BEDF629713064815B53F423E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ymeo+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmghrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_009_d67b6a6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d67b6a6ec285c8f9972d84af3749a6212d1b18aee794fbae53c328c0eb7350da"
    family = "Snowlight"
    file_name = "d67b6a6ec285c8f9.bin"
    file_type = "elf"
    first_seen = "2026-12-30 06:24:25"
  condition:
    hash.sha256(0, filesize) == "d67b6a6ec285c8f9972d84af3749a6212d1b18aee794fbae53c328c0eb7350da"
}
```

### Sample 10: `f565700844386de3`

| Field | Value |
|---|---|
| SHA-256 | `f565700844386de3f131386e8853620b74dbec0f7a89f02c0216c709b9f44620` |
| Family label | `Snowlight` |
| File name | `f565700844386de3.bin` |
| File type | `elf` |
| First seen | `2026-12-30 06:24:17` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36ae770670442703c47658ee1ea6b686` |
| SHA-1 | `9f9f224deeb21a65ec159ae9f72d9bc0a974075b` |
| SHA-256 | `f565700844386de3f131386e8853620b74dbec0f7a89f02c0216c709b9f44620` |
| SHA3-384 | `639d1ba884b56317b3a7e12c5b1d95893f747844828de6d08d949bb4f22b97408f82533cc97a316b00b3a1d84d7f71d4` |
| TLSH | `T1BEE18217E2E2CD32D8D0177E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3oVJheuhizA5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbqJhAyZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_010_f5657008
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f565700844386de3f131386e8853620b74dbec0f7a89f02c0216c709b9f44620"
    family = "Snowlight"
    file_name = "f565700844386de3.bin"
    file_type = "elf"
    first_seen = "2026-12-30 06:24:17"
  condition:
    hash.sha256(0, filesize) == "f565700844386de3f131386e8853620b74dbec0f7a89f02c0216c709b9f44620"
}
```

### Sample 11: `4d97476e5264b1aa`

| Field | Value |
|---|---|
| SHA-256 | `4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630` |
| Family label | `unknown` |
| File name | `4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630.apk` |
| File type | `apk` |
| First seen | `2026-12-30 06:21:16` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c83414627918d291aebf256907b9b437` |
| SHA-1 | `782a7e97b9d99fa53297e530fa4c0d25578a833f` |
| SHA-256 | `4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630` |
| SHA3-384 | `51105285d47f5911c1361421d56ee69fe3d660ba1424f7063d1cc5ebf42c6aed16db0d8ae910f400f86f1aa76099566d` |
| TLSH | `T149E6125BFB88A97AC4F393314936A32128479C359F5396C7A904327C68F76D01E89ECD` |
| SSDEEP | `393216:46HsdUwp6NmooWWn5hOJHbCretd89LSZBBxdlMO:46MdUPmRWKhOJHbkeT8OP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_4d97476e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630"
    family = "unknown"
    file_name = "4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630.apk"
    file_type = "apk"
    first_seen = "2026-12-30 06:21:16"
  condition:
    hash.sha256(0, filesize) == "4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630"
}
```

### Sample 12: `94c6ed63e4039faf`

| Field | Value |
|---|---|
| SHA-256 | `94c6ed63e4039faf675100a1dd8a0a3e83ffc5d31c7d6e64b2d2bb383364d0a2` |
| Family label | `Mirai` |
| File name | `zermpsl` |
| File type | `elf` |
| First seen | `2026-12-30 06:19:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e8ae573ac4d66b0ba6ff4f13ebba3b7` |
| SHA-1 | `ced081fb0527ffb7e77c4d34969d0bd06f78a938` |
| SHA-256 | `94c6ed63e4039faf675100a1dd8a0a3e83ffc5d31c7d6e64b2d2bb383364d0a2` |
| SHA3-384 | `c538e55ed5a8e5cae5fbb99b4ca73dbf3ebf3478535898b10daf683bff0b9e4c879eba013d89480e153f9cf2a177f4c4` |
| TLSH | `T129C3080ABF610FFBD86FDD3746A80A1631CD555722A43B367974D91CF60A20B4AE3CA4` |
| SSDEEP | `1536:hngQl0gPmRzwruzVg5QX0V016BCyo/kaF7RXjdawv5Am7ygkgIhPqvUlmpO:hWgPmQuzlkVAdawvO8ygEIpO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_94c6ed63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94c6ed63e4039faf675100a1dd8a0a3e83ffc5d31c7d6e64b2d2bb383364d0a2"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-30 06:19:06"
  condition:
    hash.sha256(0, filesize) == "94c6ed63e4039faf675100a1dd8a0a3e83ffc5d31c7d6e64b2d2bb383364d0a2"
}
```

### Sample 13: `72e46a236a746303`

| Field | Value |
|---|---|
| SHA-256 | `72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b` |
| Family label | `unknown` |
| File name | `72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b` |
| File type | `sh` |
| First seen | `2026-12-30 06:18:53` |
| Reporter | `zam89` |
| Tags | `honeypot, sh, VC2` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92aa020cabb531613e695717372f80fa` |
| SHA-1 | `7414382de492a18fa907a6baaf680c702fed07ed` |
| SHA-256 | `72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b` |
| SHA3-384 | `2c6e6104e696a0d17e64f90a91cdb805f3bc29a5080f993c8657d3ee95f52ea97f0c3ec684cab61efa72546a9dff5084` |
| TLSH | `T146D27591E99D84BA2214E06AED4979097ECB05BF3A7E2616309C7D7D3FF5014E13C32A` |
| SSDEEP | `768:co3fx14n48N86uS0WCKZA9Z20gX21l476srUZ:co34n440WCKZA9Z20gX2U76srUZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_72e46a23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b"
    family = "unknown"
    file_name = "72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b"
    file_type = "sh"
    first_seen = "2026-12-30 06:18:53"
  condition:
    hash.sha256(0, filesize) == "72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b"
}
```

### Sample 14: `bdb719d9e3e0797b`

| Field | Value |
|---|---|
| SHA-256 | `bdb719d9e3e0797b627049f1dc2a4099ec1eb2981e19b2f5608b5ed8d2befb44` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-30 06:18:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f9bdc899f9861605438b5f196cf4f20f` |
| SHA-1 | `2fdde1a2cc928c711df7cc3cb715b92edba52b65` |
| SHA-256 | `bdb719d9e3e0797b627049f1dc2a4099ec1eb2981e19b2f5608b5ed8d2befb44` |
| SHA3-384 | `f7ce5f0a5267b80ac1d15265a6c23dc74ebd625ecff02c0bb7dbc05899e79536d0a929d54e6a4801d71f9a5e1a6d9f1a` |
| TLSH | `T199556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSP:SDjxB4m5n8XlaPWi+d+a4TjxQP45` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_014_bdb719d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdb719d9e3e0797b627049f1dc2a4099ec1eb2981e19b2f5608b5ed8d2befb44"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 06:18:05"
  condition:
    hash.sha256(0, filesize) == "bdb719d9e3e0797b627049f1dc2a4099ec1eb2981e19b2f5608b5ed8d2befb44"
}
```

### Sample 15: `1eb1585d970aa19c`

| Field | Value |
|---|---|
| SHA-256 | `1eb1585d970aa19c2bb0febd104425e961fd64a395ef2925fba9e5df671d91c3` |
| Family label | `unknown` |
| File name | `n3881.sh` |
| File type | `sh` |
| First seen | `2026-12-30 06:17:15` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e67e9728322cad6155fc99054a9ab053` |
| SHA-1 | `6d2d6c8eca63f1e1ece5c2e8771ceef012e36ba8` |
| SHA-256 | `1eb1585d970aa19c2bb0febd104425e961fd64a395ef2925fba9e5df671d91c3` |
| SHA3-384 | `472ebc7aea9902de83365f9a9d891f9be9e15dd00a36f6aeed1774145e0f5ad61b9e61ea38ea7c52c0d7094c31cd606b` |
| TLSH | `T135D0A7CD001335C1D6089E763692A33EEB80C3C922670B8A5DCD1525BB8C794F9A4F11` |
| SSDEEP | `3:L2UiMwWcqRzMWh3HGPNBzSa+ANja4qM4oq8Ui9WFKV2UiMwWcqRzMWh3HGYNBzSA:LFwE3mVPj5Zq7FgFwE3moyvsZqC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_1eb1585d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1eb1585d970aa19c2bb0febd104425e961fd64a395ef2925fba9e5df671d91c3"
    family = "unknown"
    file_name = "n3881.sh"
    file_type = "sh"
    first_seen = "2026-12-30 06:17:15"
  condition:
    hash.sha256(0, filesize) == "1eb1585d970aa19c2bb0febd104425e961fd64a395ef2925fba9e5df671d91c3"
}
```

### Sample 16: `c8d093b5706f3e69`

| Field | Value |
|---|---|
| SHA-256 | `c8d093b5706f3e69a2127a1dee0003bab01e4596e56739f67676625d699a3434` |
| Family label | `unknown` |
| File name | `d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb.zip` |
| File type | `zip` |
| First seen | `2026-12-30 06:16:21` |
| Reporter | `kistensteinabuse` |
| Tags | `miner, monero, persistence, script, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `edcb6e3f6a1e79c54c85be93d10cdf4b` |
| SHA-1 | `f5c9c690c257f130e1a5b85ba40f9a6896c52a4a` |
| SHA-256 | `c8d093b5706f3e69a2127a1dee0003bab01e4596e56739f67676625d699a3434` |
| SHA3-384 | `ba9aac424f6b664390d101d428fe5b6645e5d55af24df31a8620db132e241dde2546727db1f5d0b08f821d8679132770` |
| TLSH | `T11A616D7C4B0449F8EE581C34EB4FEB92CABD152E81027E8F08B22C77C96A75037829C4` |
| SSDEEP | `48:atV5z2y+xyrqCHyVV5enqAcFVB6vlnHCHj1+yIrHsYddUra3k/P3I906dH8hlUms:aB5OymCHPFcrsvpR3k/PI906dcVosyNN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_c8d093b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8d093b5706f3e69a2127a1dee0003bab01e4596e56739f67676625d699a3434"
    family = "unknown"
    file_name = "d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb.zip"
    file_type = "zip"
    first_seen = "2026-12-30 06:16:21"
  condition:
    hash.sha256(0, filesize) == "c8d093b5706f3e69a2127a1dee0003bab01e4596e56739f67676625d699a3434"
}
```

### Sample 17: `5f98589ba3c59c39`

| Field | Value |
|---|---|
| SHA-256 | `5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0` |
| Family label | `unknown` |
| File name | `5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0.exe` |
| File type | `exe` |
| First seen | `2026-12-30 06:13:12` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `da68670f69bbc15b40feff4e708a5501` |
| SHA-1 | `66026fd8b1dff7d8b18a28301167176c14c4826e` |
| SHA-256 | `5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0` |
| SHA3-384 | `9555671ec178420633d0b9fa7544b7163cc06e87db53f46e6665e6ace6a97218096941e5c10afd4ebdddbfbb3829f7dc` |
| IMPHASH | `421e7eaf2334a4e565cefc2fca8c1083` |
| TLSH | `T187654A6DAA451174D4B6D2B8CE936423FB733856833A8EFB16D1D9650F132E0DE3AE10` |
| SSDEEP | `24576:U4ZEfBsoUY6Uxp2J1afyqSncjwFZDPqqXyx+Q81:UffBJUY6UxIJ10y1cQZDPqqXyxN8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_5f98589b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0"
    family = "unknown"
    file_name = "5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0.exe"
    file_type = "exe"
    first_seen = "2026-12-30 06:13:12"
  condition:
    hash.sha256(0, filesize) == "5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0"
}
```

### Sample 18: `32e84dec98e492cd`

| Field | Value |
|---|---|
| SHA-256 | `32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479` |
| Family label | `unknown` |
| File name | `32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479` |
| File type | `sh` |
| First seen | `2026-12-30 06:08:39` |
| Reporter | `zam89` |
| Tags | `honeypot, sh, VC2` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42de72eea184640691ef108887120fa4` |
| SHA-1 | `9955f1cd1ad23b19e002c044e833e78932ea85fd` |
| SHA-256 | `32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479` |
| SHA3-384 | `0b5fdd944254d3ada26164f9488251bb36270131d20260f9cf25e0b13f0af553a0a5c5f33d0bbc99391e95e3004e2e13` |
| TLSH | `T1FDD27591E99D84BA2214E066ED4979097ECB05BF3A7E2616309C7D7D3FF5014E13C32A` |
| SSDEEP | `768:co3fx14n48qb86uS0WCKZA9Z20gX21l476srUZ:co34n4TL0WCKZA9Z20gX2U76srUZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_32e84dec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479"
    family = "unknown"
    file_name = "32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479"
    file_type = "sh"
    first_seen = "2026-12-30 06:08:39"
  condition:
    hash.sha256(0, filesize) == "32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479"
}
```

### Sample 19: `18d51f52e125fdd9`

| Field | Value |
|---|---|
| SHA-256 | `18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8` |
| Family label | `unknown` |
| File name | `18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8` |
| File type | `exe` |
| First seen | `2026-12-30 06:06:13` |
| Reporter | `singulariti` |
| Tags | `exe, LBG1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `050255130c0eae564aaf4e8d29ac5cda` |
| SHA-1 | `4942e31c724003c50aa48d4099a3554d180778d2` |
| SHA-256 | `18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8` |
| SHA3-384 | `0393be5446c5d49b4275fb09028be1720eafb9fc4de552417a2113c0e43c49bac7c6f203055ef5f8422adaa0186c1249` |
| TLSH | `T128E48F88CE2F419DDC38A3B426061DFB4D0DC6C80AC8646F52A1A837DBD8F5668F55F9` |
| SSDEEP | `12288:QcbGwYOqNnFpq4pkLrubyl+wSWmf5jKCCoT:QcKLjRHqbpl+wSz5jKCC8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_18d51f52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8"
    family = "unknown"
    file_name = "18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8"
    file_type = "exe"
    first_seen = "2026-12-30 06:06:13"
  condition:
    hash.sha256(0, filesize) == "18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8"
}
```

### Sample 20: `05c0c2fee32b2cfb`

| Field | Value |
|---|---|
| SHA-256 | `05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99` |
| Family label | `unknown` |
| File name | `05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99` |
| File type | `elf` |
| First seen | `2026-12-30 06:06:09` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `53c3fbe8e55d39606b8be6e527734a1d` |
| SHA-1 | `f1a27522533b72fc704f63e5f343a6c8acbee31d` |
| SHA-256 | `05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99` |
| SHA3-384 | `21c347b8569d714a382026a2f87693c22b0eaa0e408eaf4d5556b7bbba4bfd417b1995748fbe1dd89bcd22e8b7fd0ff6` |
| TLSH | `T1CA865B47B6E318FDC19AC470472FD663BD70B8984221797B7698AA302F67E205B1DF21` |
| TELFHASH | `t16a22313189ed38b9a6e6c585f362f4b1aa7318f22af835f051267d81dfe1d410c27c1a` |
| SSDEEP | `98304:YSKSi/FM70AF/Auk3zX0H6aguAcFZqKjjMRPEkLqm7XyGkNA4xT0+x2gGYwZsVZE:ssQLqmjsxymsONkEZ/IyolQdo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_05c0c2fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99"
    family = "unknown"
    file_name = "05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99"
    file_type = "elf"
    first_seen = "2026-12-30 06:06:09"
  condition:
    hash.sha256(0, filesize) == "05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99"
}
```

### Sample 21: `80d322e7be6cbcd7`

| Field | Value |
|---|---|
| SHA-256 | `80d322e7be6cbcd7506e8efc55e8f433eeb1444ed2c5cd8b83558047d8104453` |
| Family label | `Mirai` |
| File name | `nerv.arm4` |
| File type | `elf` |
| First seen | `2026-12-30 06:03:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3564dcdaacec6b1aa03c4561eb32523` |
| SHA-1 | `9d3446e4ad7b7df6e89004806ef1e35323350676` |
| SHA-256 | `80d322e7be6cbcd7506e8efc55e8f433eeb1444ed2c5cd8b83558047d8104453` |
| SHA3-384 | `91ad8755b8a48187114ae5dcbc8c7950a28f276f859f41a872a6df6ff5d57f7809f676fc39bead6fa52e81bdf430691c` |
| TLSH | `T1CCB31851BC825612C6D612BBFA6E418E375623A8D3EF3213CD255F203BC7A1B0E77652` |
| SSDEEP | `1536:7jcuL8lzTm/NWSGmQAf3ilNUsdnS3qF4h7Fo1YW/avLKX4zZ5thK1rKcLl6DUtaz:7jcKamISANUsdnS3qWJnWALw4zZlfj9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_80d322e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80d322e7be6cbcd7506e8efc55e8f433eeb1444ed2c5cd8b83558047d8104453"
    family = "Mirai"
    file_name = "nerv.arm4"
    file_type = "elf"
    first_seen = "2026-12-30 06:03:21"
  condition:
    hash.sha256(0, filesize) == "80d322e7be6cbcd7506e8efc55e8f433eeb1444ed2c5cd8b83558047d8104453"
}
```

### Sample 22: `137086ffc617c986`

| Field | Value |
|---|---|
| SHA-256 | `137086ffc617c986fb4ef7884d4fabe01b264646911fafca034b81b84512fb2a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-30 05:58:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5bac1d7ea7998f36d2b8f830d5fdccac` |
| SHA-1 | `e3dda2a94dd486b6c51cec806a745adea9fc54e1` |
| SHA-256 | `137086ffc617c986fb4ef7884d4fabe01b264646911fafca034b81b84512fb2a` |
| SHA3-384 | `0cc7dbbc4650846bdc6f273e415cf8a6220d3d68977748f08966b1a883e9492b2ddf4dc3c269d596e2df393369053350` |
| TLSH | `T108556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS1:SDjxB4m5n8XlaPWi+d+a4TjxQP4j` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_022_137086ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "137086ffc617c986fb4ef7884d4fabe01b264646911fafca034b81b84512fb2a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 05:58:26"
  condition:
    hash.sha256(0, filesize) == "137086ffc617c986fb4ef7884d4fabe01b264646911fafca034b81b84512fb2a"
}
```

### Sample 23: `c5dc12dbb9bb51ea`

| Field | Value |
|---|---|
| SHA-256 | `c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685` |
| Family label | `unknown` |
| File name | `c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685` |
| File type | `gz` |
| First seen | `2026-12-30 05:58:25` |
| Reporter | `zam89` |
| Tags | `gz, honeypot, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38b897d843d1fad5c3a6884f1863bbce` |
| SHA-1 | `56e9dedc32b67c06c1333176634b303fac206aca` |
| SHA-256 | `c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685` |
| SHA3-384 | `e1b1ab8a0268949cabc87e6b38da611fcda695f99f7e02b72c61f80a49d8291efa442815b8f127d52b8d8f3e3c1a7442` |
| TLSH | `T1D5D533390B1362C7F3176EA9983A7C5D4025FA968B42F337DCC49C995C29219E8F12F6` |
| SSDEEP | `49152:Pqj+o/K88ZhwH2khGGO39nL+y8th5jNmniF3IltKkjKQwPP6uLwp71Bvz7szjmNL:Cj+oywzK3Zay8nyyIltKkAPYR1Bvz7sI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_c5dc12db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685"
    family = "unknown"
    file_name = "c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685"
    file_type = "gz"
    first_seen = "2026-12-30 05:58:25"
  condition:
    hash.sha256(0, filesize) == "c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685"
}
```

### Sample 24: `ba18c81c873f9471`

| Field | Value |
|---|---|
| SHA-256 | `ba18c81c873f9471cdea7b7e1d4740363b294b1000c8bd9a6c6993713a7f240c` |
| Family label | `unknown` |
| File name | `rin.py` |
| File type | `py` |
| First seen | `2026-12-30 05:55:42` |
| Reporter | `KodaDr` |
| Tags | `ObfuscatedLoader, py, Python` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17595980c45983bf7311d02c993ee953` |
| SHA-1 | `068cf5976c45c8b6ab1bcd08501baabc6b04ec38` |
| SHA-256 | `ba18c81c873f9471cdea7b7e1d4740363b294b1000c8bd9a6c6993713a7f240c` |
| SHA3-384 | `33d456671fe081a14f407802255990e6a762eea3fae8477179267321efcf537da3a9afe11bfe68744322331b7bba1fc8` |
| TLSH | `T1D196F181EF363BEE6E28558C465D2F4D888E6E312D31C8F5D9EB2547842C69B06E311F` |
| SSDEEP | `49152:2JVqBtfJVqBtfJVqBtfJVqBtfJVqBtfJVqBtfJVqBtfJVqBtfJVqBtfJVqBtfJVa:e7fvkX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `py`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_ba18c81c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba18c81c873f9471cdea7b7e1d4740363b294b1000c8bd9a6c6993713a7f240c"
    family = "unknown"
    file_name = "rin.py"
    file_type = "py"
    first_seen = "2026-12-30 05:55:42"
  condition:
    hash.sha256(0, filesize) == "ba18c81c873f9471cdea7b7e1d4740363b294b1000c8bd9a6c6993713a7f240c"
}
```

### Sample 25: `93feb4ad853cd2c2`

| Field | Value |
|---|---|
| SHA-256 | `93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651` |
| Family label | `unknown` |
| File name | `93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651.bin` |
| File type | `elf` |
| First seen | `2026-12-30 05:55:37` |
| Reporter | `ccups101` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16a69ff7b79c360c6ddaf49150bf907b` |
| SHA-1 | `a79eba8da6356b415835e2e5d316b050ce6a7cbd` |
| SHA-256 | `93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651` |
| SHA3-384 | `9ea7cb3985d3c61446498ec253b1620090b615f31e2c17db4efd4d2716c43da3cbd8ca701f30751f7a1dbb9e2cd79ed5` |
| TLSH | `T1BE729316F320C97EC4EC83B8009B4674A1B6A870BF721317091452B23D927D86F6BA8B` |
| TELFHASH | `t127b01280d62b0c8011f71c1148821db540476909ecf82b101fd4ccd5510811b734186c` |
| SSDEEP | `96:Rg05BWB1bl962qOPIxX6VF+nic6DOsUw7/3BkABv+ionaRkv:Rt8blce0XgF+nl6J1zmAYiW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_93feb4ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651"
    family = "unknown"
    file_name = "93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:55:37"
  condition:
    hash.sha256(0, filesize) == "93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651"
}
```

### Sample 26: `1de46e7d6f8f1efa`

| Field | Value |
|---|---|
| SHA-256 | `1de46e7d6f8f1efa77f8ed1e2bed2ccf6353c20341a399f133f436d4ed897b35` |
| Family label | `unknown` |
| File name | `i.sh` |
| File type | `sh` |
| First seen | `2026-12-30 05:55:15` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b81086084e2ffc81bfb81863bf72664` |
| SHA-1 | `f7657ebd3f6dd4e4102120c98fc9f827c004b6a2` |
| SHA-256 | `1de46e7d6f8f1efa77f8ed1e2bed2ccf6353c20341a399f133f436d4ed897b35` |
| SHA3-384 | `c4bee52b709860acf58c12a0c72d15ce7efbc7661deb308a583ddc1f9c764b888f8cb4359be4c94ffdeb19372ee889fc` |
| TLSH | `T123D0A7E9709000B134D4CC0E28B94C8CB30B5188E0890EC7B7ED3519B672C51F05CA40` |
| SSDEEP | `6:Q6ZCK9AJyRALCrydK6ydKa3BxDCHD2JM2XXXIyK:Q6VAJyC22dwdfBECXXn1K` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_1de46e7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1de46e7d6f8f1efa77f8ed1e2bed2ccf6353c20341a399f133f436d4ed897b35"
    family = "unknown"
    file_name = "i.sh"
    file_type = "sh"
    first_seen = "2026-12-30 05:55:15"
  condition:
    hash.sha256(0, filesize) == "1de46e7d6f8f1efa77f8ed1e2bed2ccf6353c20341a399f133f436d4ed897b35"
}
```

### Sample 27: `51363b3059d891f5`

| Field | Value |
|---|---|
| SHA-256 | `51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12` |
| Family label | `unknown` |
| File name | `51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12` |
| File type | `sh` |
| First seen | `2026-12-30 05:53:13` |
| Reporter | `zam89` |
| Tags | `DoSNet, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bfacae01fbf00b2b44cda7b6372c5655` |
| SHA-1 | `8f10d9ff9a70aa7c08fc1042e2e8eefc59b44ee6` |
| SHA-256 | `51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12` |
| SHA3-384 | `ee7031a6bf9a3c76697a8006c6f8536a3249d30a9a392b1b3aea84af855bd2dbfcbb8bac153a64f04440c8eb12b39bf7` |
| TLSH | `T1CE4143E5FA365D7036AD86657A97F990084347378A34388DB0973C583BBD316F244726` |
| SSDEEP | `48:B3NfiNP5G+8Hk3Gppk9u9ksvMe//olqK/oCQfYDC83Xua9/8l2G7K:B3NfiNn8E2ppkczvPw8QN3Xb9kRK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_51363b30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12"
    family = "unknown"
    file_name = "51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12"
    file_type = "sh"
    first_seen = "2026-12-30 05:53:13"
  condition:
    hash.sha256(0, filesize) == "51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12"
}
```

### Sample 28: `a42bd4bbca76ac85`

| Field | Value |
|---|---|
| SHA-256 | `a42bd4bbca76ac85fc73d952692d964ab6caddf3a12615b4128b446646f2f9a2` |
| Family label | `Prometei` |
| File name | `k.phpamips` |
| File type | `elf` |
| First seen | `2026-12-30 05:51:15` |
| Reporter | `adliwahid` |
| Tags | `Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc54c54cd9edfd70ffc77e7888434507` |
| SHA-1 | `216ddb31f2c3a53bce7f374b4e5dbf8531861f1c` |
| SHA-256 | `a42bd4bbca76ac85fc73d952692d964ab6caddf3a12615b4128b446646f2f9a2` |
| SHA3-384 | `a5afea9b3ba5fcb5dc6eeb6b2e8c19d786431258a93b01dcee0647cc2449b81bceb837e9038c3532499b0080c2b4d696` |
| TLSH | `T144155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8MplD:qmShf4OTjMgXSJhBXEsVrmz9MOup1Khk` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_028_a42bd4bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a42bd4bbca76ac85fc73d952692d964ab6caddf3a12615b4128b446646f2f9a2"
    family = "Prometei"
    file_name = "k.phpamips"
    file_type = "elf"
    first_seen = "2026-12-30 05:51:15"
  condition:
    hash.sha256(0, filesize) == "a42bd4bbca76ac85fc73d952692d964ab6caddf3a12615b4128b446646f2f9a2"
}
```

### Sample 29: `bf18947489047325`

| Field | Value |
|---|---|
| SHA-256 | `bf18947489047325635864806472acd18582af2510b7285faae6b62010ee7a7b` |
| Family label | `unknown` |
| File name | `telnet.sh` |
| File type | `sh` |
| First seen | `2026-12-30 05:50:43` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a86bd3c15c1af2e6b38ed5fbc4833d1c` |
| SHA-1 | `89b26e7ac280e5475b5cac68e76ab4ff9e80f9e6` |
| SHA-256 | `bf18947489047325635864806472acd18582af2510b7285faae6b62010ee7a7b` |
| SHA3-384 | `862f48ca2b836f225502a8ce67ec3e9731071d1e8eb19cf382a983c925445ef509175264e3823600d3f5b72910ef23c0` |
| TLSH | `T1B051BDD4F0301A02FE89995974F57BC44B9315FACA882672FC87ACA1B50CD257A77B32` |
| SSDEEP | `48:Py65uSi2GiX7iLHiwFNizBNibeRdi31diMgqiuOiBxi91iaviXTiT4i4Mim8diQP:PyqkG2jKXy3HYyShWNsiwD+w8W4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_bf189474
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf18947489047325635864806472acd18582af2510b7285faae6b62010ee7a7b"
    family = "unknown"
    file_name = "telnet.sh"
    file_type = "sh"
    first_seen = "2026-12-30 05:50:43"
  condition:
    hash.sha256(0, filesize) == "bf18947489047325635864806472acd18582af2510b7285faae6b62010ee7a7b"
}
```

### Sample 30: `3afc7d1e781452f9`

| Field | Value |
|---|---|
| SHA-256 | `3afc7d1e781452f9ff652a3aff9505e7e58180f778b3cefa68e56aaf519561ba` |
| Family label | `Gafgyt` |
| File name | `nerv.arm6` |
| File type | `elf` |
| First seen | `2026-12-30 05:50:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87d8dc0b8544efb6aeedc7df54b26e84` |
| SHA-1 | `bb372f2c378eeeeb4671cf128751a9578d81b9c5` |
| SHA-256 | `3afc7d1e781452f9ff652a3aff9505e7e58180f778b3cefa68e56aaf519561ba` |
| SHA3-384 | `7205be96387401771af29d1f304daf42945f7d270130e94812f2d07d2dbaa52db23934f5c3f86b988d1c2e12f3ea8382` |
| TLSH | `T1AFB32A86AC814A11C5D613BFF92E118D3313277CE3DE72129D205F2477CA96B0E7BA56` |
| TELFHASH | `t1bdf08bd4a085318cabd51a95d5adb69114e638f83f4a1cc2ab8e5a4e13484f1b834c3f` |
| SSDEEP | `3072:BfxGIfE1qVXbO4bnOfGZKKajrfjIbVva4qWXCfuaM1kfxGS:iIfvlDDOeZKKa/jIbtancCgk5X` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_030_3afc7d1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3afc7d1e781452f9ff652a3aff9505e7e58180f778b3cefa68e56aaf519561ba"
    family = "Gafgyt"
    file_name = "nerv.arm6"
    file_type = "elf"
    first_seen = "2026-12-30 05:50:05"
  condition:
    hash.sha256(0, filesize) == "3afc7d1e781452f9ff652a3aff9505e7e58180f778b3cefa68e56aaf519561ba"
}
```

### Sample 31: `bcd282449eb55343`

| Field | Value |
|---|---|
| SHA-256 | `bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434` |
| Family label | `unknown` |
| File name | `bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434` |
| File type | `sh` |
| First seen | `2026-12-30 05:48:08` |
| Reporter | `zam89` |
| Tags | `DoSNet, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b88ee2afe638c23aac4f5d4d0b16f59` |
| SHA-1 | `a2fab4a7f3c4ae5faae3c9f804b3950f075bf326` |
| SHA-256 | `bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434` |
| SHA3-384 | `880460063cf4c119911150db7a627bc33c713fad9a172f6cd7da130de2dfd672810236617782e18f01eab74204f86102` |
| TLSH | `T1C64144F5FA365D70369D86297A97F99009834B378A34388DB0977C583B7C31AF244726` |
| SSDEEP | `48:B3NfiNP5G+8Hk3Gppk9u9k9fvDvMe//olqK/oCQfYDC83Xua9/8l2G7K:B3NfiNn8E2ppkcSLvPw8QN3Xb9kRK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_bcd28244
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434"
    family = "unknown"
    file_name = "bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434"
    file_type = "sh"
    first_seen = "2026-12-30 05:48:08"
  condition:
    hash.sha256(0, filesize) == "bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434"
}
```

### Sample 32: `6a7b8b9411ba1370`

| Field | Value |
|---|---|
| SHA-256 | `6a7b8b9411ba13705d09ca5b2b6d05e7992927b05fce14067d30bcf8378554a0` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-30 05:46:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35cd611460c1cf865a5f34c12f4b79b3` |
| SHA-1 | `fff4f94647cd63a23a686ed7f55e743e72aecc43` |
| SHA-256 | `6a7b8b9411ba13705d09ca5b2b6d05e7992927b05fce14067d30bcf8378554a0` |
| SHA3-384 | `1051cfc0c5819677fadb17286f2bbf3b7516e46634348fe937d3a93b9c4efb2a2c5df92ab7492faf10108c02305d9b24` |
| TLSH | `T1CD860711FECB54F6E9031D3001AFA27F26316D058B29DBE7EB407F29E97B6911836249` |
| TELFHASH | `t151f2c5b3059ca4ec77e08407936f7124cfe6e0b716e038f169e67cd19672d83a626978` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:0N/cIHNjffTj3HwLnms8aU9yk71+lgTEzRpBZrDTNIwl2EE+o6Kha0MtjPlWS0Mx:U5jff3ALms87Fq9zoth3J/Q5PE6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_6a7b8b94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a7b8b9411ba13705d09ca5b2b6d05e7992927b05fce14067d30bcf8378554a0"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 05:46:06"
  condition:
    hash.sha256(0, filesize) == "6a7b8b9411ba13705d09ca5b2b6d05e7992927b05fce14067d30bcf8378554a0"
}
```

### Sample 33: `a1ede6c7645dc84b`

| Field | Value |
|---|---|
| SHA-256 | `a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f` |
| Family label | `unknown` |
| File name | `a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f` |
| File type | `sh` |
| First seen | `2026-12-30 05:43:00` |
| Reporter | `zam89` |
| Tags | `DoSNet, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dad04925fc4ce0f5f4fd59a0af4d13e3` |
| SHA-1 | `e326053f244d76b783c92e71b64c0697ef357621` |
| SHA-256 | `a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f` |
| SHA3-384 | `7967dd69d01bed547cbb7fc3d12abfe8bceef2186e47208e81aeb66c1793371f841fd5f4ddc83dcaa249af798d776090` |
| TLSH | `T1385153B2FA350A70369E85297E97B49009C31A374928399EB0977C583B7C72AF351723` |
| SSDEEP | `48:B3NfiNP5G+8Hk3Gppk9uefvCk7v8vM9Rp/oLqgeK/ouCQfYDC83Xua9/8l2G7K:B3NfiNn8E2ppkcK50vuQvQN3Xb9kRK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_a1ede6c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f"
    family = "unknown"
    file_name = "a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f"
    file_type = "sh"
    first_seen = "2026-12-30 05:43:00"
  condition:
    hash.sha256(0, filesize) == "a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f"
}
```

### Sample 34: `5c257c6f7d5dee80`

| Field | Value |
|---|---|
| SHA-256 | `5c257c6f7d5dee8016e3ed6cb36b812a42a5a4537ec2f3f4ff44e1fbbc75b476` |
| Family label | `Mirai` |
| File name | `nklsh4` |
| File type | `elf` |
| First seen | `2026-12-30 05:42:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62d11b75a458d54fa94dbf15146569bb` |
| SHA-1 | `48f3650d8fa2806d502ba8e4efd73d060af87dc4` |
| SHA-256 | `5c257c6f7d5dee8016e3ed6cb36b812a42a5a4537ec2f3f4ff44e1fbbc75b476` |
| SHA3-384 | `85570b877ec539e3c00dbeda0d479f8b5ae242fdba4fbbc2c8b590c41141f6d9a448a134f3b449376498486d8fcec70b` |
| TLSH | `T1CA83AFA3D4692E94D0099AF4F0319F7C0713A5A882571EF9A8A6C638C183FD9F50A7F4` |
| SSDEEP | `1536:nCP0+MBeJlwiEySU5qOzBicwQr/KrvCV7XThACpIYfO:nCP7MX1OzBiczrirWvhAQfO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_5c257c6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c257c6f7d5dee8016e3ed6cb36b812a42a5a4537ec2f3f4ff44e1fbbc75b476"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-30 05:42:36"
  condition:
    hash.sha256(0, filesize) == "5c257c6f7d5dee8016e3ed6cb36b812a42a5a4537ec2f3f4ff44e1fbbc75b476"
}
```

### Sample 35: `dd08b2de0994f6c6`

| Field | Value |
|---|---|
| SHA-256 | `dd08b2de0994f6c606c9f967fde19bf149f361d945634aca720c50559f8ea8a5` |
| Family label | `Mirai` |
| File name | `splmips` |
| File type | `elf` |
| First seen | `2026-12-30 05:42:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d588baed95bed73ad489e9ee3dfdbfd` |
| SHA-1 | `03cb2b52337e378967165b35a6e7fb91a58f5c8b` |
| SHA-256 | `dd08b2de0994f6c606c9f967fde19bf149f361d945634aca720c50559f8ea8a5` |
| SHA3-384 | `8ecd3d63295393282a57b04f14c113c01533b9c4aacdcb44f7de77e912c9b30c164898e9a3466e0e6cdd680872907981` |
| TLSH | `T1CCD3C85E7E219F6DF368C23547B38F21A79923D627E1C641E2ACD5001E2034D696FFA8` |
| TELFHASH | `t128218e0c493813f0a7751ddd2aedef76e59130df4b226e378e14e9aeaa6d8425d00c1c` |
| SSDEEP | `3072:MmFjepSzJE+HjPbQ/X2c07INXD6TsJvvISylJ:MuzJE+HjPbNbgXD64J34lJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_dd08b2de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd08b2de0994f6c606c9f967fde19bf149f361d945634aca720c50559f8ea8a5"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-30 05:42:34"
  condition:
    hash.sha256(0, filesize) == "dd08b2de0994f6c606c9f967fde19bf149f361d945634aca720c50559f8ea8a5"
}
```

### Sample 36: `91c0ef0d749ad109`

| Field | Value |
|---|---|
| SHA-256 | `91c0ef0d749ad109221116ebbdf13fd31c44f5293d133526a532d074a878f7d8` |
| Family label | `Gafgyt` |
| File name | `nerv.x86` |
| File type | `elf` |
| First seen | `2026-12-30 05:38:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `acf8e99223c2a0593c7501e08e6d0bf4` |
| SHA-1 | `fea5862fd2e02701f48488e250f09200c3d74aeb` |
| SHA-256 | `91c0ef0d749ad109221116ebbdf13fd31c44f5293d133526a532d074a878f7d8` |
| SHA3-384 | `0ad199345d396060fa2ebf5d15feeca14e3b3b7939927636f92cb5ffbe0168273bccb88ffd58156482cf4f7c129de432` |
| TLSH | `T19B936BC1E253E8F5ED1705751137E33B4B37F539102DD697DBA8AA32BCA2600D5262AC` |
| TELFHASH | `t196410cfa197f0cd897d4a802d20e2f31798eab3b656073e206f3b5753067501517ac39` |
| SSDEEP | `1536:Lh+jn2+ifI/EIzRBIepUGzX+VCW+XpElUxc2V79KTiI3nPKxCdg71G+dkChCG:9+jn2tA/EIzPIepUG6VCPulY79AiI3PK` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_036_91c0ef0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91c0ef0d749ad109221116ebbdf13fd31c44f5293d133526a532d074a878f7d8"
    family = "Gafgyt"
    file_name = "nerv.x86"
    file_type = "elf"
    first_seen = "2026-12-30 05:38:04"
  condition:
    hash.sha256(0, filesize) == "91c0ef0d749ad109221116ebbdf13fd31c44f5293d133526a532d074a878f7d8"
}
```

### Sample 37: `ad4f2b76c7f57ab5`

| Field | Value |
|---|---|
| SHA-256 | `ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698` |
| Family label | `unknown` |
| File name | `ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698` |
| File type | `sh` |
| First seen | `2026-12-30 05:37:51` |
| Reporter | `zam89` |
| Tags | `DoSNet, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1a04972a9ee6e0855b0d770c16a0bacb` |
| SHA-1 | `7081159fef23d76c5259fea4cc6dc21115337ef8` |
| SHA-256 | `ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698` |
| SHA3-384 | `545245d34378e5fafbf246eab0f2757ef2db2de50e04bd5a9cda60d919a4a31d8258e3570795ad15ae1bf39f01f0afd1` |
| TLSH | `T1775173E6FA355E7036ADC5297A87B49009830A378934388A70937C583BBC32AF200723` |
| SSDEEP | `48:B3NfiNP5G+8Hk3GgYpk9uefvjvM9//oLqK/ouCQfYDC83Xua9/8l2G7K:B3NfiNn8E2DpkcKbvkQvQN3Xb9kRK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_ad4f2b76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698"
    family = "unknown"
    file_name = "ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698"
    file_type = "sh"
    first_seen = "2026-12-30 05:37:51"
  condition:
    hash.sha256(0, filesize) == "ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698"
}
```

### Sample 38: `0a6fc4315c699c94`

| Field | Value |
|---|---|
| SHA-256 | `0a6fc4315c699c94922893f9ce4bf2556f507d01810eebdd8662c4d0a1d9d6f8` |
| Family label | `unknown` |
| File name | `update.bat` |
| File type | `bat` |
| First seen | `2026-12-30 05:33:54` |
| Reporter | `KodaDr` |
| Tags | `bat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b39bfb15d7786541467adc0da6fbdbf` |
| SHA-1 | `6fda76a7990f00f3d656c03da9437186c78941a1` |
| SHA-256 | `0a6fc4315c699c94922893f9ce4bf2556f507d01810eebdd8662c4d0a1d9d6f8` |
| SHA3-384 | `d0d260b6b614a65710f2d464ce954d6a5fec2c48615a8a205e114426d2b7a5c2993318b677a60693f52e47c220b0766b` |
| TLSH | `T1CF168A5FA9F7098F59295A156FD69B26B4C3C83FBD3C51BF79012204CAA340E24F7A48` |
| SSDEEP | `24576:7Aa/2wjUQgqjNLsF3Pt9ZqQbHuaL43U04hYwB4Qn0cHkYKPFmfB0IW8K6LH:fPMWUEsb0cERIObMH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `bat`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_0a6fc431
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a6fc4315c699c94922893f9ce4bf2556f507d01810eebdd8662c4d0a1d9d6f8"
    family = "unknown"
    file_name = "update.bat"
    file_type = "bat"
    first_seen = "2026-12-30 05:33:54"
  condition:
    hash.sha256(0, filesize) == "0a6fc4315c699c94922893f9ce4bf2556f507d01810eebdd8662c4d0a1d9d6f8"
}
```

### Sample 39: `53962855dfbbee8c`

| Field | Value |
|---|---|
| SHA-256 | `53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b` |
| Family label | `unknown` |
| File name | `53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b` |
| File type | `sh` |
| First seen | `2026-12-30 05:32:45` |
| Reporter | `zam89` |
| Tags | `DoSNet, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `499673a767bf703f05172931ad5342a5` |
| SHA-1 | `81918be286d491e8af3075b2b33bf804af0fae69` |
| SHA-256 | `53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b` |
| SHA3-384 | `30b4da028d6fc210a7c7cccfb698b627ca4ad6db522509eeda08b1ad09bb51021e51a0caddff133a2648b9c92fea760c` |
| TLSH | `T14A5165F6FA355E70369DC6697E87B490098346378935389970977C583BBC32AF250723` |
| SSDEEP | `48:B3NfiNP5G+8Hk3GgYpk9uefvjiX9//oLqK/ouxQfYDC83Xua9/8l2G7K:B3NfiNn8E2DpkcKbitQWQN3Xb9kRK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_53962855
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b"
    family = "unknown"
    file_name = "53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b"
    file_type = "sh"
    first_seen = "2026-12-30 05:32:45"
  condition:
    hash.sha256(0, filesize) == "53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b"
}
```

### Sample 40: `cfac3e2fc5444120`

| Field | Value |
|---|---|
| SHA-256 | `cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244` |
| Family label | `Mirai` |
| File name | `mpsl` |
| File type | `elf` |
| First seen | `2026-12-30 05:30:01` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0644ef7103acedc01fbe6e94b977dc72` |
| SHA-1 | `abeaf81009f0712bf3a569a4b4666315ae22ebec` |
| SHA-256 | `cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244` |
| SHA3-384 | `2e48a78850978f3cad0ce29e678cd42ad9c35e9c5f8d853fb48d4a8d5eba1631f23519e20bf2b2b5f6a5ef93a7f27ee2` |
| TLSH | `T1E5D3190ABF210FFBD86FDD3706A80A1625CD695722A43B767974C818F61B64B0DE3874` |
| SSDEEP | `1536:j8gQE+jq5ledR0d7MOdHBxMHDpZDBCfp7R54lcD8+JEDBFLP198h7/NMhEZB9qkP:EEU5wM6n+pIyDBBP38NokP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_cfac3e2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-30 05:30:01"
  condition:
    hash.sha256(0, filesize) == "cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244"
}
```

### Sample 41: `763db75fddf8c2c1`

| Field | Value |
|---|---|
| SHA-256 | `763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091` |
| Family label | `Mirai` |
| File name | `zerppc` |
| File type | `elf` |
| First seen | `2026-12-30 05:29:58` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `edd453746f04d772b1e16444f23de9a5` |
| SHA-1 | `a6d4bdda450d10ad01c958b2ca1286a724322272` |
| SHA-256 | `763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091` |
| SHA3-384 | `d8f82eb47dd224a740bc7d961327fa4c00ac0edb791ae53636424c78efba6c93b72bbf63ee96cb9df568db2ed4eb36dd` |
| TLSH | `T12F935E00B71C0D87E1676EF03A3F27D1D3EED69121F4A685245EFA8A9275E320586ECD` |
| SSDEEP | `1536:nc+/VRfW5EA6Jek3Sz2fph51asV28RoY+AD2/oz3AyUdscqp2yge0fLxi+P:ncSPmY0KSz2fphvtNlPD3Gd2gxLtP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_763db75f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-30 05:29:58"
  condition:
    hash.sha256(0, filesize) == "763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091"
}
```

### Sample 42: `3a24e67ba0d07cb8`

| Field | Value |
|---|---|
| SHA-256 | `3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006` |
| Family label | `unknown` |
| File name | `3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006` |
| File type | `sh` |
| First seen | `2026-12-30 05:27:39` |
| Reporter | `zam89` |
| Tags | `honeypot, sh, VC2` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e9a92770cbe112315cdcacd55c838c7` |
| SHA-1 | `b62c66361aba043bc5b46f3633ac9f6ddc5dc81c` |
| SHA-256 | `3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006` |
| SHA3-384 | `17c6083eb82234ae747d6dbe36d264a388c4eeb456bea514dab427336a5020cddd688229a9c8a76a325505485eb3c8ce` |
| TLSH | `T125F05C89FE1CCD313BA4796DD1365345A98508792479F4A1704FFEE13924507739C238` |
| SSDEEP | `12:/KDtHr1gry89S2qV6GOnIi6onIiBwosQ9Ht:gHr1gu8s2qyzpnznFt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_3a24e67b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006"
    family = "unknown"
    file_name = "3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006"
    file_type = "sh"
    first_seen = "2026-12-30 05:27:39"
  condition:
    hash.sha256(0, filesize) == "3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006"
}
```

### Sample 43: `13dfcea6f7d3b47f`

| Field | Value |
|---|---|
| SHA-256 | `13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a` |
| Family label | `Snowlight` |
| File name | `13dfcea6f7d3b47f.bin` |
| File type | `elf` |
| First seen | `2026-12-30 05:24:40` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e858f0c846456b885688da54150284d` |
| SHA-1 | `e36e2ab5b2075c31371cab4742e9b2547b2a5501` |
| SHA-256 | `13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a` |
| SHA3-384 | `4e41707969296dcdfddd7866e8b050a2d76dc74e63542ed35d1427c5d13939c48e769e1b029143add5698baaaff56ffe` |
| TLSH | `T1D4E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3feJheuhiC5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbveJhA8Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_043_13dfcea6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a"
    family = "Snowlight"
    file_name = "13dfcea6f7d3b47f.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:40"
  condition:
    hash.sha256(0, filesize) == "13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a"
}
```

### Sample 44: `7caca34c64d966f1`

| Field | Value |
|---|---|
| SHA-256 | `7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f` |
| Family label | `Snowlight` |
| File name | `7caca34c64d966f1.bin` |
| File type | `elf` |
| First seen | `2026-12-30 05:24:32` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9162fef8ac91aa732358b6432d0ba3a7` |
| SHA-1 | `9bb668c4eda41c87b56cd11a655f580059e31fb6` |
| SHA-256 | `7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f` |
| SHA3-384 | `f4cdcf757380b7fa427b1e26e4113a833ca5aeb31f5af38865c65c6911d07733baaf7d15ca7a515064c0fb6a14c4ab05` |
| TLSH | `T1E2123047A2D0CE3FC8D953384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6JH5ML09V1J9G8Ym4+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHuZMWT1YmxhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_044_7caca34c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f"
    family = "Snowlight"
    file_name = "7caca34c64d966f1.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:32"
  condition:
    hash.sha256(0, filesize) == "7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f"
}
```

### Sample 45: `2e535240ee51fc68`

| Field | Value |
|---|---|
| SHA-256 | `2e535240ee51fc683aff783accb21764e716d377471a869b9d616bc8f5c6947c` |
| Family label | `Snowlight` |
| File name | `2e535240ee51fc68.bin` |
| File type | `elf` |
| First seen | `2026-12-30 05:24:24` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `405af1377b47a947af1a3540c19a3493` |
| SHA-1 | `5cc8ad7f92a5ea8f540c6a245392d01eff631aa4` |
| SHA-256 | `2e535240ee51fc683aff783accb21764e716d377471a869b9d616bc8f5c6947c` |
| SHA3-384 | `1a468156f70975b8a377e02f50583a9ca2f258506a7cca7decdf55877b428bce980792be4948e53d2939be49dfa3161b` |
| TLSH | `T110123047A2D0CE3FC8D953384467122472B794BEDF629723064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6hH5ML09V1J9G8Yma+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH+ZMWT1YmnhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_045_2e535240
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e535240ee51fc683aff783accb21764e716d377471a869b9d616bc8f5c6947c"
    family = "Snowlight"
    file_name = "2e535240ee51fc68.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:24"
  condition:
    hash.sha256(0, filesize) == "2e535240ee51fc683aff783accb21764e716d377471a869b9d616bc8f5c6947c"
}
```

### Sample 46: `e55f93870580ef97`

| Field | Value |
|---|---|
| SHA-256 | `e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-30 05:24:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a4677373cfa0d86ad676704658d5cc0` |
| SHA-1 | `61abfa3300ca374a0b60c928daa149519a629cb1` |
| SHA-256 | `e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed` |
| SHA3-384 | `3dd188bd26aba93b97f45708239c45795ccd709f093393db8e1ced386f69f8bb9faa7a54c7288fe36fb149d4f6c83a69` |
| TLSH | `T181E42955F8809FA1C6C029B6F75D86AC33134B79C3EB720699254B343BA786B0F3B645` |
| TELFHASH | `t1c2e0681733f40d6e51fa40408149612b42b93a67530130c38f5d92abca87fa1b8d8a33` |
| SSDEEP | `12288:kDYpHX10TAy9WJF2p6XxSIDe4xdKmtZd5MgpIomyy:cwHX10Tq8oq4xImHdi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_e55f9387
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:05"
  condition:
    hash.sha256(0, filesize) == "e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed"
}
```

### Sample 47: `5378277fcde24737`

| Field | Value |
|---|---|
| SHA-256 | `5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8` |
| Family label | `unknown` |
| File name | `5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8.apk` |
| File type | `apk` |
| First seen | `2026-12-30 05:20:43` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f618beeb2e7f879e87b0ddaf25ae2f14` |
| SHA-1 | `880ce55b04d51e308e1ecdf157a1e9fb7ecf237b` |
| SHA-256 | `5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8` |
| SHA3-384 | `1a65860b8aa4de4d857e885bccd783e4b8c7769c15c86e6e6a37761a1801f68ac65862cf5236ac52fecae32ed4ef3a10` |
| TLSH | `T1CAE612A7FFC8A97AC8F6833548356721650B9C208B5396CB9914323C68F76D11EC9ECD` |
| SSDEEP | `196608:Vsjo8lWkNfDDOesYRi/lVri58HSNAt8o2ntzk2Ua2CgPf8pH6Rawp:VLkWkdyVYRMHwowVia22azp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_5378277f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8"
    family = "unknown"
    file_name = "5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8.apk"
    file_type = "apk"
    first_seen = "2026-12-30 05:20:43"
  condition:
    hash.sha256(0, filesize) == "5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8"
}
```

### Sample 48: `0a23f9dc70cfb01e`

| Field | Value |
|---|---|
| SHA-256 | `0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726` |
| Family label | `unknown` |
| File name | `0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726.apk` |
| File type | `apk` |
| First seen | `2026-12-30 05:20:25` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `305c29b7697164ec66b5a0cb7c9b6f45` |
| SHA-1 | `583a3c6ab13210a158ec72b0d8a6b728a7573dfb` |
| SHA-256 | `0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726` |
| SHA3-384 | `8fb9bff873fd470f92878ba94e1793c3a836ba9a722a8b01e5bf19cf7fd52613cbe7b7e55930e9e4dd03117f5942163f` |
| TLSH | `T1BA1733F7502F1B60ECEB13B450D6161A862A9A4A1F1A8AC13DCE634EDF0A47FF5D1781` |
| SSDEEP | `393216:UB4xlMd6ap1XRsacAXGwP2udoZC6PWYpLZuRt/m8pZHnj8Et:Hxmd6Sgk2wP2EYKR/Zb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_0a23f9dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726"
    family = "unknown"
    file_name = "0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726.apk"
    file_type = "apk"
    first_seen = "2026-12-30 05:20:25"
  condition:
    hash.sha256(0, filesize) == "0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726"
}
```

### Sample 49: `6a045ba88dc6a120`

| Field | Value |
|---|---|
| SHA-256 | `6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-30 05:19:43` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b6ed3b610fa33006f9cdf59ee7699fc` |
| SHA-1 | `78887f72640674d21b0b688d253aa7e727f5ca1c` |
| SHA-256 | `6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b` |
| SHA3-384 | `5dc8dcbca556a4c570c11d406e8e20ed813c8b4fa496a7037d1b8a86c77533a3554d506d247e4be7fdc41a78eb028f14` |
| TLSH | `T104D58D0FF5A244ACDCAAC834934FE073D625B8994117753B2FD1AB502B76E609F0D7A2` |
| SSDEEP | `49152:Nxwun+8y6SVC+N8I6mbsc/my7hZjCwIU6iun6Zw3:NlJud8Itb2yLCP+uCw3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_6a045ba8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 05:19:43"
  condition:
    hash.sha256(0, filesize) == "6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b"
}
```

### Sample 50: `e52e73d30fb57fdc`

| Field | Value |
|---|---|
| SHA-256 | `e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727` |
| Family label | `Mirai` |
| File name | `e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727` |
| File type | `elf` |
| First seen | `2026-12-30 05:17:35` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `500ad7f64b4905102720a103aee85105` |
| SHA-1 | `848874a9cf7c78441117dc40e818067b52498a44` |
| SHA-256 | `e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727` |
| SHA3-384 | `bb125dbe63dd2e4f8ef5f3f5665d1cf1e2cc7661c72ce0bcc493040192d5e36f11dfb9817c810793272df0a73e83eb2e` |
| TLSH | `T10314198AFD81AF5585C527BBFE2E418A331317B8D2EE71129D145F2873CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oN8:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_e52e73d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727"
    family = "Mirai"
    file_name = "e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727"
    file_type = "elf"
    first_seen = "2026-12-30 05:17:35"
  condition:
    hash.sha256(0, filesize) == "e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727"
}
```

### Sample 51: `d4957549905d810f`

| Field | Value |
|---|---|
| SHA-256 | `d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137` |
| Family label | `Mirai` |
| File name | `d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137` |
| File type | `elf` |
| First seen | `2026-12-30 05:17:11` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9fbfceacb2dd2c779710feb7868f542f` |
| SHA-1 | `bf9beea9e2e4c02d644bb7ec5998478bbefd31af` |
| SHA-256 | `d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137` |
| SHA3-384 | `82692ae2b1f876e3221313dc5998e91ba481dd0a986e1d0e691c04996ffbb56c52c664222f05e804b00542145f6822fe` |
| TLSH | `T18B14198AFD81AF5585C527BBFE2E418A331317B8D2EE71129D145F2873CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNL:T2s/bW+UmJqBxAuaPRhVabEDSDP99zB1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_d4957549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137"
    family = "Mirai"
    file_name = "d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137"
    file_type = "elf"
    first_seen = "2026-12-30 05:17:11"
  condition:
    hash.sha256(0, filesize) == "d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137"
}
```

### Sample 52: `c24e35674a71adcd`

| Field | Value |
|---|---|
| SHA-256 | `c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316` |
| Family label | `Mirai` |
| File name | `c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316` |
| File type | `elf` |
| First seen | `2026-12-30 05:16:47` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `002f3dcb80407a469040eb01da1082ae` |
| SHA-1 | `33977d9e6b32a29cfea1f5ac19b2cd30ba1ffe82` |
| SHA-256 | `c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316` |
| SHA3-384 | `6c9b093ee7ff435f89f107571e8d78ba3b53a59980ff59de43ce5f2af1963dc9be322d7af07eabb1f38b481d22147515` |
| TLSH | `T19F14198AFD81AF5585C527BBFE2E418A331317B8D2EE71129D145F2873CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_c24e3567
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316"
    family = "Mirai"
    file_name = "c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:47"
  condition:
    hash.sha256(0, filesize) == "c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316"
}
```

### Sample 53: `9f841eaa42b3313d`

| Field | Value |
|---|---|
| SHA-256 | `9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3` |
| Family label | `Mirai` |
| File name | `9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3` |
| File type | `elf` |
| First seen | `2026-12-30 05:16:38` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16343781186b3ce8c5a631fb288e3916` |
| SHA-1 | `3d9b82cb8a6ced1c9003018f935f25cf7cf350e0` |
| SHA-256 | `9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3` |
| SHA3-384 | `2bfebc0a108bb8c89f83d152c7243990eade987b3b7a09abb3707d88ebfb5b577124f5df1e8a660f41245bd3452b3832` |
| TLSH | `T1F214198AFC81AF5586D127BBFE2E418A331317B8D2EE71129D145F2477CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqi:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_9f841eaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3"
    family = "Mirai"
    file_name = "9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:38"
  condition:
    hash.sha256(0, filesize) == "9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3"
}
```

### Sample 54: `74168f5a41d1ba61`

| Field | Value |
|---|---|
| SHA-256 | `74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7` |
| Family label | `Mirai` |
| File name | `74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7` |
| File type | `elf` |
| First seen | `2026-12-30 05:16:30` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b3ae8cd22586fdc91d2a556a33c9351` |
| SHA-1 | `4aebe5b4c95a8b95cb9c40b857b2cee97b7a021c` |
| SHA-256 | `74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7` |
| SHA3-384 | `d42119461a31e2ccfd50f7db12b3f0b6c2ce6013057a307667f7945be4b761a27ac98f4cf0c020260eb035eb5093b366` |
| TLSH | `T1CE04198AFD81AF1586C527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E76542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPp:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_74168f5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7"
    family = "Mirai"
    file_name = "74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:30"
  condition:
    hash.sha256(0, filesize) == "74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7"
}
```

### Sample 55: `65db5f727f9559ee`

| Field | Value |
|---|---|
| SHA-256 | `65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2` |
| Family label | `Mirai` |
| File name | `65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2` |
| File type | `elf` |
| First seen | `2026-12-30 05:16:22` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `60e49cdd2fb4f1808f052373eba73c67` |
| SHA-1 | `2224c490280f270cfc0ed831da6da017594415b2` |
| SHA-256 | `65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2` |
| SHA3-384 | `588b3162c298b3b4922c0d8db6e511340884b5ad1575602628e3e53e0d79cbe12f07f1c8adb658797ec7e5fc993aa96b` |
| TLSH | `T13704198AFD81AF5585C527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPo:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_65db5f72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2"
    family = "Mirai"
    file_name = "65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:22"
  condition:
    hash.sha256(0, filesize) == "65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2"
}
```

### Sample 56: `091ace5fad101342`

| Field | Value |
|---|---|
| SHA-256 | `091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3` |
| Family label | `Mirai` |
| File name | `091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3` |
| File type | `elf` |
| First seen | `2026-12-30 05:16:14` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88bbf045bf7ca5eb7b462e248c386b7b` |
| SHA-1 | `11cbcad5a38a97f2f915929573159346dcfc64d5` |
| SHA-256 | `091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3` |
| SHA3-384 | `75596db507c89812130beda2835ac4ebbaaf5b5257997892baf374dc06add0b664cd5756ad319e18118d05232237cbe2` |
| TLSH | `T1B014198AFD81AF5585C527BBFE2E418A331317B8D2EE71129D145F2873CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNR:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_091ace5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3"
    family = "Mirai"
    file_name = "091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:14"
  condition:
    hash.sha256(0, filesize) == "091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3"
}
```

### Sample 57: `f081d06550737b5a`

| Field | Value |
|---|---|
| SHA-256 | `f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-30 05:09:48` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51707ab663725807ae8000486ce196d9` |
| SHA-1 | `130074cb2d52e7289f6c5e549e9bb034e402d3a5` |
| SHA-256 | `f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5` |
| SHA3-384 | `a500af7f89aeb1efac0603c9b098bfb93ad600d22de3ec6c6e1788777822db5c7d1349c9ecd3164282e655726e8b182b` |
| TLSH | `T15F934D55FD919A13CAD526B7FB1E428C372713B8D2EA32039D296F21374B82B0E3B541` |
| TELFHASH | `t1d1311168d7a529de97d88084a18e711a1efc74f57f503852f5b9af0f81a31c2b02c42b` |
| SSDEEP | `1536:18R0VzN+pGsBlIwlA0KjD8If6qIDbWU+1AQBvUJ1Wm2nJacjy7Mt5S0ok:18EEMwywZ4tSqMWXA6vuYnkcjMM/S0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_f081d065
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-30 05:09:48"
  condition:
    hash.sha256(0, filesize) == "f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5"
}
```

### Sample 58: `46786d3f44cf70d0`

| Field | Value |
|---|---|
| SHA-256 | `46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5` |
| Family label | `unknown` |
| File name | `46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5` |
| File type | `sh` |
| First seen | `2026-12-30 05:07:11` |
| Reporter | `zam89` |
| Tags | `DoSNet, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `148312a5c9b66d0581de39bcd35d0458` |
| SHA-1 | `5b039498ed34bedba51feb28d8cb30b62aa10b12` |
| SHA-256 | `46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5` |
| SHA3-384 | `f921ddd4d717ddecdf82df18a2f81c69f841eb84a537f68dd905425b599b55620db60876105788a99eacb2a2dd5d7f3b` |
| TLSH | `T14A6186F6FE362B70329D86592D87FD92094716B749353C84B0577C683B7C65AF210B22` |
| SSDEEP | `96:B3NfiNn8E2DpkcKbithuOJ9b8hQN3Xb9kRK:vKNn464huOJ9bd1hAK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_46786d3f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5"
    family = "unknown"
    file_name = "46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5"
    file_type = "sh"
    first_seen = "2026-12-30 05:07:11"
  condition:
    hash.sha256(0, filesize) == "46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5"
}
```

### Sample 59: `16de5417556113e3`

| Field | Value |
|---|---|
| SHA-256 | `16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded` |
| Family label | `unknown` |
| File name | `16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded` |
| File type | `sh` |
| First seen | `2026-12-30 05:01:48` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `363d62119c6f56a58025180a01d9aff9` |
| SHA-1 | `233b235afd4c02f49a91921878ab8d3016ce07f3` |
| SHA-256 | `16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded` |
| SHA3-384 | `b797235708d17cb1cbf65c23459a75c76920d356eb4a4fc7a0d51fd34641050b3d3703d1d9729ac9c4a1a48e02df27ff` |
| TLSH | `T1E9F164B1F4A54E362B9D8968B84B590E25820B3F09FA3E60709BFC3871FC765646C725` |
| SSDEEP | `192:p6ent80DR66RDzfzEixc5SGSJekJjYCQsX2VTL2Snrd:p6enNx1GYe8jTQsoxnrd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_16de5417
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded"
    family = "unknown"
    file_name = "16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded"
    file_type = "sh"
    first_seen = "2026-12-30 05:01:48"
  condition:
    hash.sha256(0, filesize) == "16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded"
}
```

### Sample 60: `dd1e0f2b675138a4`

| Field | Value |
|---|---|
| SHA-256 | `dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03` |
| Family label | `unknown` |
| File name | `dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:58:44` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b197562610e3a101b1b4bc02fc62ac9b` |
| SHA-1 | `58229f164e6a38f5f36b548bd96920126b257a53` |
| SHA-256 | `dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03` |
| SHA3-384 | `3606dc77c5d50fc441c4de8443eac89ce2852ee6986cca1b05b68df7fa488320778a042fbab11c19262b7941f1610e39` |
| TLSH | `T1D0672357FBC9997AC4F7833148369725290B9C248B6392CB9904727C78F76D02E89ECD` |
| SSDEEP | `393216:LtrMsvy2iz5zPWUCwk23Z1nOPZbQOfInKWnD3It71lFP44n5jB+/epwV9EqVgg+G:LtrMsBikdo1n4bNuvMt1DA4nc57U0oC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_dd1e0f2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03"
    family = "unknown"
    file_name = "dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:58:44"
  condition:
    hash.sha256(0, filesize) == "dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03"
}
```

### Sample 61: `bbe9c0646cf1a760`

| Field | Value |
|---|---|
| SHA-256 | `bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da` |
| Family label | `unknown` |
| File name | `bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:58:14` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ac0300b8f38440c2de42965eb0e9e859` |
| SHA-1 | `eafbf6e61863611e5000fbef42d3a9a0ad945982` |
| SHA-256 | `bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da` |
| SHA3-384 | `0a473f44ee21cdc05901dab8c599ff443d17afb1afdbd79a45bf15ba4f839c0749a0a13ef5b3c10e3a4d1844352d2fb9` |
| TLSH | `T1191733D561E0DE1FED831A3952BF7950718A8759014F79FEB8CD02028F3AEAEA67051C` |
| SSDEEP | `393216:tgHfJImdOFdZBf2khaiDIAg3kZiGDDaPyh0WyrsdT2Ex:IjdEhugaiDIEZip1WMMTp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_bbe9c064
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da"
    family = "unknown"
    file_name = "bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:58:14"
  condition:
    hash.sha256(0, filesize) == "bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da"
}
```

### Sample 62: `af5f9a29c5f8de64`

| Field | Value |
|---|---|
| SHA-256 | `af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169` |
| Family label | `unknown` |
| File name | `af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:57:49` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d05a59028721869b1e42ffd804adde35` |
| SHA-1 | `a22cd274e554897d3755f44d71088674f786c9ea` |
| SHA-256 | `af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169` |
| SHA3-384 | `5fade70121834c059220f6d7b43781ed3319761327d7e20ad5589bd28ab1f5378c8bd7993f1e5ebb6ed337ad50ebec0b` |
| TLSH | `T13C1733DD1EA647B8FE866D7A931C2ADE611084184E51C7F2B2FC498543F7ACF1A72C84` |
| SSDEEP | `393216:IhTpAkIubO5ntqEDpb4Z3JbxolHQKoKTTxQF96YwW/tiq3tKgfKpv2chEw:CTHI+ont3KZ3K/oKTlqFwsgq3tK/JL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_af5f9a29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169"
    family = "unknown"
    file_name = "af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:57:49"
  condition:
    hash.sha256(0, filesize) == "af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169"
}
```

### Sample 63: `714a6d1acfc5f64b`

| Field | Value |
|---|---|
| SHA-256 | `714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16` |
| Family label | `unknown` |
| File name | `714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:57:22` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7ef00d1b2e56da236d51cf43033190f` |
| SHA-1 | `ba2fd0b2b7b8c1b6a64266a73fce9d02a9b78290` |
| SHA-256 | `714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16` |
| SHA3-384 | `8acb94774a037d94d6506eedcf8a8c27730b97f6087cf27b2b39d607eed9626b8cd9248da4f6d5a81235893f60b8b6e6` |
| TLSH | `T1004733CBB816BD36C83746FC547B36125A3DCA8583E4829E89D99B1C281B0D1B33D9D7` |
| SSDEEP | `393216:mY/wKMdKyhAM4kLGiYMrEOV/NgJbEnCIBPz4jEdR7vqbU:xwKMdIkGiYMrEOV1gJb+CIBvdRGbU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_714a6d1a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16"
    family = "unknown"
    file_name = "714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:57:22"
  condition:
    hash.sha256(0, filesize) == "714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16"
}
```

### Sample 64: `3741febfaf56a396`

| Field | Value |
|---|---|
| SHA-256 | `3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9` |
| Family label | `unknown` |
| File name | `3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:56:43` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec2f2f5f2b8f1910ca63fa8eead4f511` |
| SHA-1 | `8db5f6f0d94734dc74dcd04f93410a7bf89b2882` |
| SHA-256 | `3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9` |
| SHA3-384 | `e0c4e9e10d54e971661390d7096eee5c16afa5bc405f6baa28eea8c83e38e68928a0d779f360bdf007086d7eba51b402` |
| TLSH | `T103A6025BFBC5A87AC4F683354876672029479C318B6397C79944323CA8F76D42E89ECC` |
| SSDEEP | `196608:iAxnIibgm8StcwbYM1guQVFJM4lWYdkDShsVN/7j7C/gUiLtBituGwfE:LnRgH9wE9M4lyqA/7j+Nk8MbE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_3741febf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9"
    family = "unknown"
    file_name = "3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:56:43"
  condition:
    hash.sha256(0, filesize) == "3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9"
}
```

### Sample 65: `05717ffe072cadab`

| Field | Value |
|---|---|
| SHA-256 | `05717ffe072cadab2baf7387ae2eb2e136968af2612e3446c130c00794d4c5b3` |
| Family label | `Mirai` |
| File name | `jklsh4` |
| File type | `elf` |
| First seen | `2026-12-30 04:53:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c7a715b602d92010e1cce2e45019bb9` |
| SHA-1 | `c7f5da6669f7c86e6b3ac121c3648cfd8914b250` |
| SHA-256 | `05717ffe072cadab2baf7387ae2eb2e136968af2612e3446c130c00794d4c5b3` |
| SHA3-384 | `251b525cd2387d7151fa0d228aa994a54f5a48bbc9724cab6004c02938c40a7eee57b28be40d7da029388228156c93f6` |
| TLSH | `T12D93AF72D56A2E84D058A5F4B0748FBC4B13A9A4814B5EFA54F7C67C4083EE8F54A3F8` |
| SSDEEP | `1536:IL7eWlLuDgWbeFm0rmFbckNP9Dw7liUCtHtiK9Xqjz1b7afm+CZZLFnV:IHeS8geckNP9DwJiUCtHtF9Az1bYm+uL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_05717ffe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05717ffe072cadab2baf7387ae2eb2e136968af2612e3446c130c00794d4c5b3"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-30 04:53:25"
  condition:
    hash.sha256(0, filesize) == "05717ffe072cadab2baf7387ae2eb2e136968af2612e3446c130c00794d4c5b3"
}
```

### Sample 66: `e813f77ffa461857`

| Field | Value |
|---|---|
| SHA-256 | `e813f77ffa461857b39fc2d3a004a64b3c142056ef192619184bee8c0187240e` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-30 04:46:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7654db9e495c1445485745ed68528178` |
| SHA-1 | `359733cfa478a12c8984689f318c7f92870c976e` |
| SHA-256 | `e813f77ffa461857b39fc2d3a004a64b3c142056ef192619184bee8c0187240e` |
| SHA3-384 | `3332f2e81acf37a7e97fb80954d1791683443cd918d561a5f8a2854960dd81f779ddd95483281255a087732df2466dfe` |
| TLSH | `T17CB34C32BD7A0D1BC4C4A47761F34261F2F6578510BC8A1E7EA20E8DEF1565032A77BA` |
| SSDEEP | `1536:Ab9orYvwtGCGKV2QurBS1KQSf/ajLnJlxLCHMtbX1PNW55otuD:q9oMoG4SIKQSnvstlPNwBD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_e813f77f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e813f77ffa461857b39fc2d3a004a64b3c142056ef192619184bee8c0187240e"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-30 04:46:14"
  condition:
    hash.sha256(0, filesize) == "e813f77ffa461857b39fc2d3a004a64b3c142056ef192619184bee8c0187240e"
}
```

### Sample 67: `31b0d2b6374650cf`

| Field | Value |
|---|---|
| SHA-256 | `31b0d2b6374650cf366181008e82dfc86507af81495047d926b267b7da898765` |
| Family label | `Mirai` |
| File name | `nklarm5` |
| File type | `elf` |
| First seen | `2026-12-30 04:45:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4cf45ff04097fc9a4d732e1a41a0bafe` |
| SHA-1 | `867d546ad8b2734ba2b20c0512491263f5df6cbf` |
| SHA-256 | `31b0d2b6374650cf366181008e82dfc86507af81495047d926b267b7da898765` |
| SHA3-384 | `7da838d8291a450e59abb4279dca1d61f7c186908607b31988f464a2d139e726960948a06afc1ac26dc2b5973183e6ce` |
| TLSH | `T177934D45FD519A13CAD526B7FB1E428C372713B8D2EA72039D296F21378B86B0E3B541` |
| TELFHASH | `t18d31ed75c79a2fae17d48549528e340f5eed70b6bf213852f0ac590fca931c0b03d82a` |
| SSDEEP | `1536:U4zF9xR2kuGzLv49zQzd12fD5k/3tC0Tqa+GC+27E5s1Wm2QZQmD6dB1yUfk26g:U4fL/nw9CuuFCLWCLEGYQumDs1ymks` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_31b0d2b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31b0d2b6374650cf366181008e82dfc86507af81495047d926b267b7da898765"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-30 04:45:06"
  condition:
    hash.sha256(0, filesize) == "31b0d2b6374650cf366181008e82dfc86507af81495047d926b267b7da898765"
}
```

### Sample 68: `da1997a3a28e54bd`

| Field | Value |
|---|---|
| SHA-256 | `da1997a3a28e54bd8e55333926366762fcb6932b79ad3f5a9cdd90bdeb1da0bc` |
| Family label | `Mirai` |
| File name | `nerv.x86_64` |
| File type | `elf` |
| First seen | `2026-12-30 04:39:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7bba239bb579c9da23f0dd9814c534e` |
| SHA-1 | `df01dac9ce72da04b17a7aa692b13251500dcdc6` |
| SHA-256 | `da1997a3a28e54bd8e55333926366762fcb6932b79ad3f5a9cdd90bdeb1da0bc` |
| SHA3-384 | `4843ce2e420dc4aa795655f92c92de11b4640bd1d9bddcbb346711f5d84fe513a85375315ff220de78fd29c6156508f9` |
| TLSH | `T1A1A33A03B4C088FDC18AC17817AF763AD972F56D0139F1FB2BD0EA166D4DE215A1EA54` |
| TELFHASH | `t1cb317d701d9d28a850eb5729734ee0f9e9b1092504f235e65d37ecd2cf57b804ea50d3` |
| SSDEEP | `3072:EpSf3dIub3tZGahSksTYjSSYYQ2V1E1oRi6LbDMfsVsd/Uu:MSmub3tZrhSYjSSCiax6HDZsd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_da1997a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da1997a3a28e54bd8e55333926366762fcb6932b79ad3f5a9cdd90bdeb1da0bc"
    family = "Mirai"
    file_name = "nerv.x86_64"
    file_type = "elf"
    first_seen = "2026-12-30 04:39:06"
  condition:
    hash.sha256(0, filesize) == "da1997a3a28e54bd8e55333926366762fcb6932b79ad3f5a9cdd90bdeb1da0bc"
}
```

### Sample 69: `6e18b3d2cc43dc58`

| Field | Value |
|---|---|
| SHA-256 | `6e18b3d2cc43dc587338c43d95c2e67482c264e7f6f70f3598d770a628ee215f` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-30 04:38:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c5be6af46e3f115b4be1429bc02a2fd` |
| SHA-1 | `041ab51f855551e6b63bfa4c03d022433c023034` |
| SHA-256 | `6e18b3d2cc43dc587338c43d95c2e67482c264e7f6f70f3598d770a628ee215f` |
| SHA3-384 | `c982b680591c9116925186d30b1b9db77bc56266c6e8991eaf33b96989b8faee1719d7fef243fa195c99afb6ab04a51e` |
| TLSH | `T155864A06F6552FA1C8544D3389B34F6027726D562B328693E704E7BEACB73421F66F88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Tf7WtqKDTSD5tLL/Q5YcV3TS0ADRuKHHxWmgQZl8a3+LlvagUovCxshgSJjpDKAh:b7WtzDy5tLDAV3TSFNurr0vXxZcEI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_6e18b3d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e18b3d2cc43dc587338c43d95c2e67482c264e7f6f70f3598d770a628ee215f"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 04:38:06"
  condition:
    hash.sha256(0, filesize) == "6e18b3d2cc43dc587338c43d95c2e67482c264e7f6f70f3598d770a628ee215f"
}
```

### Sample 70: `cf4b86074c4d930b`

| Field | Value |
|---|---|
| SHA-256 | `cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1` |
| Family label | `unknown` |
| File name | `cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:36:25` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `caaef229403d0a702f9d4d01c0bbc275` |
| SHA-1 | `c6b94c0a65103d86b739c8c28dc5687db34098f0` |
| SHA-256 | `cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1` |
| SHA3-384 | `df09b3e71d61887fb6dfdac4f1bb7d2f6562c7e9e501c32c56a61bb425099d06ed7f900183f4c2397bb23756142b9833` |
| TLSH | `T1CF572367FB88A97AC4F3833649756621640B9C358B53D2CB9A14363C68F72D41F89ECC` |
| SSDEEP | `786432:JLdGMA2tf9wrpXnLlxSY7kMDRJutEXgho:JLDAUwlXnfYMDRJDyo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_cf4b8607
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1"
    family = "unknown"
    file_name = "cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:36:25"
  condition:
    hash.sha256(0, filesize) == "cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1"
}
```

### Sample 71: `509fb3b555d92d06`

| Field | Value |
|---|---|
| SHA-256 | `509fb3b555d92d06011e8a546a4bd93728bde6b5cfa008daee1a42acfd94e298` |
| Family label | `Mirai` |
| File name | `nerv.mpsl` |
| File type | `elf` |
| First seen | `2026-12-30 04:34:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2f453919d772e184a626764978988d9d` |
| SHA-1 | `06dbd2a2dae764b6b9632f2b5dadb9f5aa0b70c6` |
| SHA-256 | `509fb3b555d92d06011e8a546a4bd93728bde6b5cfa008daee1a42acfd94e298` |
| SHA3-384 | `a439f268843668d46d30a52b0dbb3b1dc2f1bca2b7a5de525d8985fb6e702d5b6c22347dcd34d3bca1d9d242a48dd60d` |
| TLSH | `T158D30816FB210EFBDCABCD374AE91705258C651A22AE7F367934C928F44B15B16E3C60` |
| SSDEEP | `3072:NXj17Jo82I/GFSiPep0639c51hER2jPrkz:NXFLOPX8mxERWYz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_509fb3b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "509fb3b555d92d06011e8a546a4bd93728bde6b5cfa008daee1a42acfd94e298"
    family = "Mirai"
    file_name = "nerv.mpsl"
    file_type = "elf"
    first_seen = "2026-12-30 04:34:05"
  condition:
    hash.sha256(0, filesize) == "509fb3b555d92d06011e8a546a4bd93728bde6b5cfa008daee1a42acfd94e298"
}
```

### Sample 72: `31522f1d08d044fe`

| Field | Value |
|---|---|
| SHA-256 | `31522f1d08d044fe86ad4e8ac3c1384f23a4ddded1308ca032b215fb2860afe2` |
| Family label | `Mirai` |
| File name | `nerv.ppc` |
| File type | `elf` |
| First seen | `2026-12-30 04:33:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb4997fdeefb1ba101f9d8b4d1b9f001` |
| SHA-1 | `c8446d48674f1a481e95008c17e295a74200b4ea` |
| SHA-256 | `31522f1d08d044fe86ad4e8ac3c1384f23a4ddded1308ca032b215fb2860afe2` |
| SHA3-384 | `a50772acab1c6e2bc74adf8402790106569f94915b8d8f978ce55bdbc0c94610c6583180dd760c9dfc78629b79166659` |
| TLSH | `T1ABB34D02731C0F47C5A75AB02E3F57E193FF999021F4BA89251E9B5692B1E361182FCD` |
| SSDEEP | `1536:bL8aGHx7rZazxJWsvNW/GHogtC4sr73+LzK9HqfYLObJqe4KwgmkyRwPIe15:bKKNvjoUsWCOb9djH5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_31522f1d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31522f1d08d044fe86ad4e8ac3c1384f23a4ddded1308ca032b215fb2860afe2"
    family = "Mirai"
    file_name = "nerv.ppc"
    file_type = "elf"
    first_seen = "2026-12-30 04:33:05"
  condition:
    hash.sha256(0, filesize) == "31522f1d08d044fe86ad4e8ac3c1384f23a4ddded1308ca032b215fb2860afe2"
}
```

### Sample 73: `37a13964648f10ad`

| Field | Value |
|---|---|
| SHA-256 | `37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c` |
| Family label | `unknown` |
| File name | `k.sh` |
| File type | `sh` |
| First seen | `2026-12-30 04:31:15` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18579fd2b8908c345ba1cbe07851b136` |
| SHA-1 | `02b4f1bb289673e78435f0b9c92bde4a244826e6` |
| SHA-256 | `37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c` |
| SHA3-384 | `0a35bcc7d9569f8e6247c3d487d773b17b3b5b426e385301aa7729777518d6661fa781a016a44bcc56d7f29dd12af7d3` |
| TLSH | `T195D05BE56060407134D8CC4F68A94C4D72076144D4890EC7B7FD352DA6B2C12F05C950` |
| SSDEEP | `6:Q6Z9FEK9AJyRqfYJtCrydK6ydKa3BxDCHD2JMIu+:Q6nFJAJyYfj2dwdfBECS+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_37a13964
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c"
    family = "unknown"
    file_name = "k.sh"
    file_type = "sh"
    first_seen = "2026-12-30 04:31:15"
  condition:
    hash.sha256(0, filesize) == "37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c"
}
```

### Sample 74: `89280a9462069fe7`

| Field | Value |
|---|---|
| SHA-256 | `89280a9462069fe7b4d848489a12d23c07104829e6988650c85ddb7a6facee21` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-30 04:29:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `528ac6efe0b58677d39d36c13cf29540` |
| SHA-1 | `c01d16d72f767e6b2c13bee6c50041fe4bf13afb` |
| SHA-256 | `89280a9462069fe7b4d848489a12d23c07104829e6988650c85ddb7a6facee21` |
| SHA3-384 | `abd863e48d0de3f2539c4a96b4b62f5692c1322ece530ec820a989ed4bedd64a2fce6d766f1e795a7a9545004ab4e939` |
| TLSH | `T1AE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSv:SDjxB4m5n8XlaPWi+d+a4TjxQP4F` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_89280a94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89280a9462069fe7b4d848489a12d23c07104829e6988650c85ddb7a6facee21"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 04:29:06"
  condition:
    hash.sha256(0, filesize) == "89280a9462069fe7b4d848489a12d23c07104829e6988650c85ddb7a6facee21"
}
```

### Sample 75: `4b13f0a4f954dead`

| Field | Value |
|---|---|
| SHA-256 | `4b13f0a4f954deadb8e4f02335646bf180f4b8c53ae0faba486100741a6404b5` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-30 04:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2fd48b616405b4f5c6a01b3c0ca78622` |
| SHA-1 | `63f8b9077a8bedaeaa292a238fccf48d8d5ece73` |
| SHA-256 | `4b13f0a4f954deadb8e4f02335646bf180f4b8c53ae0faba486100741a6404b5` |
| SHA3-384 | `e3e1b9a7d283167dd844cc145826c94630cd9fd35ec203cdb486611f82624bd1ade404b36567960ae3e7f979c95a9662` |
| TLSH | `T17EA35BD6F400CD7DF80AE73785634926B270E3A106D32F36A2677967BD321A44973E86` |
| SSDEEP | `1536:mSeMWzQQEsn42sg42ZW8A3FM86eunShHuWe+1jrglN2sU55dH:leXEsFvZW8A3FcsHzeuDbdH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_4b13f0a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b13f0a4f954deadb8e4f02335646bf180f4b8c53ae0faba486100741a6404b5"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-30 04:28:04"
  condition:
    hash.sha256(0, filesize) == "4b13f0a4f954deadb8e4f02335646bf180f4b8c53ae0faba486100741a6404b5"
}
```

### Sample 76: `63857895f92821dd`

| Field | Value |
|---|---|
| SHA-256 | `63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382` |
| Family label | `unknown` |
| File name | `63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382` |
| File type | `sh` |
| First seen | `2026-12-30 04:26:17` |
| Reporter | `zam89` |
| Tags | `Dropper, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35362243fe82310d739de1be4dc2dfd7` |
| SHA-1 | `50c262210d364fa8a952a8c576b208814b7a17df` |
| SHA-256 | `63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382` |
| SHA3-384 | `f94341d989a83ee20170be46726a88c310a9245e5ae8d020a64a74d829fe860493e6d8c811a92d0da73f39a5e8eb9967` |
| TLSH | `T17951BDD4F0301A02FE89995974F57BC44B9315FACA882672FC87ACA1B50CD257A77B32` |
| SSDEEP | `48:Py65n7iLHiwFNizBNibeRdi31diMgqiuOiBxi91iaviXTiT4i4Mim8diQodi+vRU:Py42jKXy3HYyShWNsiwD+w8WWke` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_63857895
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382"
    family = "unknown"
    file_name = "63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382"
    file_type = "sh"
    first_seen = "2026-12-30 04:26:17"
  condition:
    hash.sha256(0, filesize) == "63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382"
}
```

### Sample 77: `c8b58aaa23280b32`

| Field | Value |
|---|---|
| SHA-256 | `c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00` |
| Family label | `unknown` |
| File name | `c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:25:53` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dc640d7634b86ccf2c2a40aeed8a240` |
| SHA-1 | `1cfc292fd7d57fac090a9f57cb06dde04591ecc9` |
| SHA-256 | `c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00` |
| SHA3-384 | `62d655249160734a1b3a5cd9a041f5b66fb38ba325413b934f43dc431f6f1364b9e942c98d954154b08ae3c17cd8d877` |
| TLSH | `T12AE61257FB84997AF4F3833548366321E90B9C218B53A29B9914723C68B76D05FC9ECC` |
| SSDEEP | `393216:G8cWV8J5tuXxHVaos+GzbNhygzNwxELxDhH4s7:G8coO5usllcMN5N1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_c8b58aaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00"
    family = "unknown"
    file_name = "c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:25:53"
  condition:
    hash.sha256(0, filesize) == "c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00"
}
```

### Sample 78: `cebe62b5a06b9200`

| Field | Value |
|---|---|
| SHA-256 | `cebe62b5a06b920098df0d84e63b8d118269fecfab00bf5b3bd835716cbd46b2` |
| Family label | `Snowlight` |
| File name | `cebe62b5a06b9200.bin` |
| File type | `elf` |
| First seen | `2026-12-30 04:25:45` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d63d674ecb74ae51bd478ce7d7c108e8` |
| SHA-1 | `a8899cc22f9e07e0f3220f93282f60338cc7c0eb` |
| SHA-256 | `cebe62b5a06b920098df0d84e63b8d118269fecfab00bf5b3bd835716cbd46b2` |
| SHA3-384 | `108848832ba9cd0f47896c4dde13bc2224d793c0238717f4ca0ecd32bdb7e664771ee181c5c2fe6cb9a50e6bb800bf49` |
| TLSH | `T15B123047A2D0CE3FC8D953384467122472B794BEDF629713064915B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ym0+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1Ym1hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_078_cebe62b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cebe62b5a06b920098df0d84e63b8d118269fecfab00bf5b3bd835716cbd46b2"
    family = "Snowlight"
    file_name = "cebe62b5a06b9200.bin"
    file_type = "elf"
    first_seen = "2026-12-30 04:25:45"
  condition:
    hash.sha256(0, filesize) == "cebe62b5a06b920098df0d84e63b8d118269fecfab00bf5b3bd835716cbd46b2"
}
```

### Sample 79: `a9922978d68526b1`

| Field | Value |
|---|---|
| SHA-256 | `a9922978d68526b11ab0fbe37037351075345481836b32bc121f727f68421b30` |
| Family label | `Snowlight` |
| File name | `a9922978d68526b1.bin` |
| File type | `elf` |
| First seen | `2026-12-30 04:25:37` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f58d1e8ad3a05168ff088ecf5144c6e0` |
| SHA-1 | `0a22230843f94e98f7d24470a8704e970a2a490b` |
| SHA-256 | `a9922978d68526b11ab0fbe37037351075345481836b32bc121f727f68421b30` |
| SHA3-384 | `7c61b56ea33f5a984c3c848e6ad4b5c5c98621a8dd0af12eae054453b60e9effe21b17e5c5b726e26fc0ad72af938cd6` |
| TLSH | `T15B122F47A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6TH5ML09V1J9G8Ymn+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH0ZMWT1Ym+hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_079_a9922978
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9922978d68526b11ab0fbe37037351075345481836b32bc121f727f68421b30"
    family = "Snowlight"
    file_name = "a9922978d68526b1.bin"
    file_type = "elf"
    first_seen = "2026-12-30 04:25:37"
  condition:
    hash.sha256(0, filesize) == "a9922978d68526b11ab0fbe37037351075345481836b32bc121f727f68421b30"
}
```

### Sample 80: `95dac2f3a99938c5`

| Field | Value |
|---|---|
| SHA-256 | `95dac2f3a99938c5c3d835d9771962d9dfdadc8b10ccf51e5af82b6deb0708e0` |
| Family label | `Snowlight` |
| File name | `95dac2f3a99938c5.bin` |
| File type | `elf` |
| First seen | `2026-12-30 04:25:29` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b4bdb3c518b39c54bb72354d3f994c3f` |
| SHA-1 | `c4bfe9686d83a60a19b97b2ff53137f1423e292e` |
| SHA-256 | `95dac2f3a99938c5c3d835d9771962d9dfdadc8b10ccf51e5af82b6deb0708e0` |
| SHA3-384 | `f4f806b075035dfc59558e3d2dc9abb0430adf5e1e931b1cfb32066926d88f8235e72d3fa28e40ad4af7dc7835832208` |
| TLSH | `T1BBE17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3wJheuhiU5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbAJhA6Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_080_95dac2f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95dac2f3a99938c5c3d835d9771962d9dfdadc8b10ccf51e5af82b6deb0708e0"
    family = "Snowlight"
    file_name = "95dac2f3a99938c5.bin"
    file_type = "elf"
    first_seen = "2026-12-30 04:25:29"
  condition:
    hash.sha256(0, filesize) == "95dac2f3a99938c5c3d835d9771962d9dfdadc8b10ccf51e5af82b6deb0708e0"
}
```

### Sample 81: `e2ffd0bc7d16a525`

| Field | Value |
|---|---|
| SHA-256 | `e2ffd0bc7d16a52538331f9da90d924848b61132da23dbef4e2b1d1829be3a9e` |
| Family label | `unknown` |
| File name | `e2ffd0bc7d16a525.bin` |
| File type | `macho` |
| First seen | `2026-12-30 04:25:21` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3e575ba4fc914b1eae71ce64b967e27` |
| SHA-1 | `c3f8cdf1771f1e37b21deaa95df807e6bb79d471` |
| SHA-256 | `e2ffd0bc7d16a52538331f9da90d924848b61132da23dbef4e2b1d1829be3a9e` |
| SHA3-384 | `5d2fab1b19067ec5d2f56371d382c5873e56ad28f57c98c5a2e2a59c1bca883704b2e4d95eb00edc4e70005442a9a3c2` |
| TLSH | `T1D6F26F139B1C1A61C54C633C92BB1B026276F1D086C56B674B10C72CAFCA3C5BDB5D8B` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMR7PlxkllLRgowjWaXLRgoz0MLAau:MGL7IKo4Gxcf/mJfulilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_e2ffd0bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2ffd0bc7d16a52538331f9da90d924848b61132da23dbef4e2b1d1829be3a9e"
    family = "unknown"
    file_name = "e2ffd0bc7d16a525.bin"
    file_type = "macho"
    first_seen = "2026-12-30 04:25:21"
  condition:
    hash.sha256(0, filesize) == "e2ffd0bc7d16a52538331f9da90d924848b61132da23dbef4e2b1d1829be3a9e"
}
```

### Sample 82: `dfcbc0bd2a17c151`

| Field | Value |
|---|---|
| SHA-256 | `dfcbc0bd2a17c1519ace0555f1cd99062b036c3ebf2d803eed8ddff041d29f96` |
| Family label | `unknown` |
| File name | `dfcbc0bd2a17c151.bin` |
| File type | `macho` |
| First seen | `2026-12-30 04:25:15` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d729224d8d020ea5f9dfdb24294d2e27` |
| SHA-1 | `cc06713906af616bbfdcd7cddffecfb9721834e8` |
| SHA-256 | `dfcbc0bd2a17c1519ace0555f1cd99062b036c3ebf2d803eed8ddff041d29f96` |
| SHA3-384 | `c283c78e7003f8be25bd74aa50c2a777e949716854c1fe067f6d790b3041006b8a49cce53983747919c65cfc6fdeae97` |
| TLSH | `T102F25F139B1C0A61C05C633C92BB1B026236F5D086C56B674B10C76CAFCA3C5BEB5D87` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMRFUPlxkllLRgowjWaXLRgoz0MLAR:MGL7IKo4Gxcf/mJfBlilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_dfcbc0bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dfcbc0bd2a17c1519ace0555f1cd99062b036c3ebf2d803eed8ddff041d29f96"
    family = "unknown"
    file_name = "dfcbc0bd2a17c151.bin"
    file_type = "macho"
    first_seen = "2026-12-30 04:25:15"
  condition:
    hash.sha256(0, filesize) == "dfcbc0bd2a17c1519ace0555f1cd99062b036c3ebf2d803eed8ddff041d29f96"
}
```

### Sample 83: `36d3005ebd0dd33e`

| Field | Value |
|---|---|
| SHA-256 | `36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6` |
| Family label | `unknown` |
| File name | `36d3005ebd0dd33e.bin` |
| File type | `exe` |
| First seen | `2026-12-30 04:25:08` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7abef1bf21e587653013ff2520c92409` |
| SHA-1 | `6810b5cb2cd43c8946f4a5da1f613972100e611b` |
| SHA-256 | `36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6` |
| SHA3-384 | `8a7be2f1b45240fd356a0fd517d3d37cdab0d4e854d387dc36a4c5b380f173f163f77502167d719498f390d6b5323d6b` |
| IMPHASH | `07640a5aab542912d3987fba8a4e719f` |
| TLSH | `T154049F1775E255BCC13BDB74C5E246B29A31B4620930ACBE1B94CB352E22D10EF2DF69` |
| SSDEEP | `3072:5c448ql3nh1t/nPM2Mr/tj1pThovNa7h6psatA4lt0/psWSfzf5c5wv941/nO8LY:5T4r3nt/76lj1piNh2uFWSfzfi5+9S/o` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_36d3005e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6"
    family = "unknown"
    file_name = "36d3005ebd0dd33e.bin"
    file_type = "exe"
    first_seen = "2026-12-30 04:25:08"
  condition:
    hash.sha256(0, filesize) == "36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6"
}
```

### Sample 84: `ce0f3695fc8d451f`

| Field | Value |
|---|---|
| SHA-256 | `ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c` |
| Family label | `unknown` |
| File name | `ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c.exe` |
| File type | `exe` |
| First seen | `2026-12-30 04:22:39` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1f91f8d3dbde8a8099e8f33fc3c8bd1` |
| SHA-1 | `7574d735e349a2e7400f40e9a08b592157ec19ec` |
| SHA-256 | `ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c` |
| SHA3-384 | `a4ffaa244fc63e3851096bae96ae9075a1f9e853c7fa3700be0451b0cdde97c0c22fd45192ca0537bc06f712f887d6bb` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T15516F1055BD61E13E59703B399B186643EBFF94C2767F71B2424FB1E1BB2AC49880326` |
| SSDEEP | `98304:ZftOc9A9iUbxrY8ygzeItFf51jP09u5eGWW:jyFhY8ygVz1o9u5PF` |
| ICON-DHASH | `00ccecc8ccccf070` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_ce0f3695
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c"
    family = "unknown"
    file_name = "ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c.exe"
    file_type = "exe"
    first_seen = "2026-12-30 04:22:39"
  condition:
    hash.sha256(0, filesize) == "ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c"
}
```

### Sample 85: `0c6127f3d4ec5574`

| Field | Value |
|---|---|
| SHA-256 | `0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a` |
| Family label | `unknown` |
| File name | `0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a` |
| File type | `sh` |
| First seen | `2026-12-30 04:21:09` |
| Reporter | `zam89` |
| Tags | `Dropper, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1b57e6f9b21f45eff2ef9c3b63e1661` |
| SHA-1 | `e2cc98f121dff5cf2252d6ac0de38a511adf6c24` |
| SHA-256 | `0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a` |
| SHA3-384 | `131f06358ac1b27f5d884ba922988a9225c3f908cebddc7ec7d160b1937604ca8507e0e32d7a2ab7561076355eb43225` |
| TLSH | `T14451BDD4F0301A02FE89995974F57BC44B9315FACA882672FC87ACA1B50CD257A77B32` |
| SSDEEP | `48:Py65lxi91iaviXTiT4i4Mim8diQodi+vRsiEYiQ9Uicgi2Si2GiX7iLHiwFNizBQ:PycShWNsiwD+w8WWkG2jKXy3HYG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_0c6127f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a"
    family = "unknown"
    file_name = "0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a"
    file_type = "sh"
    first_seen = "2026-12-30 04:21:09"
  condition:
    hash.sha256(0, filesize) == "0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a"
}
```

### Sample 86: `f63578721f2873fd`

| Field | Value |
|---|---|
| SHA-256 | `f63578721f2873fd44adccd0656a7983256394a8cb1198cfa03399929f0a0b01` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-30 04:19:44` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12c04fa171d0785943bca1608ab1a971` |
| SHA-1 | `2c571e39defb78d29c8a6e47d9b37ceb22f8eca6` |
| SHA-256 | `f63578721f2873fd44adccd0656a7983256394a8cb1198cfa03399929f0a0b01` |
| SHA3-384 | `6bf84f8cdb4c487ed1c9b71d5dc4e76cc5f456e97e6f0e391b03ad08fdc3db8d7555c17f822754d3e5367972bfc00218` |
| TLSH | `T1B7A35BD6F400DC7DF80AE73B84634926B270E3A106D21F36A2677967FD361A44973E86` |
| SSDEEP | `1536:2iim2XJFDbk0B3I2eg9m5u8Xdv8Kee+xhYeWO+1jrwFdmcUJ33:1i3I0BH05u8XdxwYDOuTx3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_f6357872
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f63578721f2873fd44adccd0656a7983256394a8cb1198cfa03399929f0a0b01"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-30 04:19:44"
  condition:
    hash.sha256(0, filesize) == "f63578721f2873fd44adccd0656a7983256394a8cb1198cfa03399929f0a0b01"
}
```

### Sample 87: `5f8d0e2c758d401d`

| Field | Value |
|---|---|
| SHA-256 | `5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68` |
| Family label | `unknown` |
| File name | `5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68.exe` |
| File type | `exe` |
| First seen | `2026-12-30 04:17:39` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8ddaf513ffaf5dbf60ab6734f0ae499` |
| SHA-1 | `9ea6f4522a158f3faf218569ae7c847fdabc8540` |
| SHA-256 | `5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68` |
| SHA3-384 | `ce05b2b6b291875590e071b697b6a6e866d94e1ef015c4d7d3df1d44486b13f99310d847d2be82fefe0262b1cdbd89e0` |
| IMPHASH | `573bb7b41bc641bd95c0f5eec13c233b` |
| TLSH | `T15E453311E2D60922EE850B73302B9CAE0FF56D5A2314B98FEF02D76855436EBD909BC5` |
| SSDEEP | `24576:myWZsSEuO8g59Fj/7/LdwM2vkxC4JTHDgGCHgqjmItCz051/NACS+Aus/i:1gs1TOM28xC+0GCHIItCK1u6Ps/i` |
| ICON-DHASH | `0ccb6b2b5b0f0796` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_5f8d0e2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68"
    family = "unknown"
    file_name = "5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68.exe"
    file_type = "exe"
    first_seen = "2026-12-30 04:17:39"
  condition:
    hash.sha256(0, filesize) == "5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68"
}
```

### Sample 88: `9782eb521ab47902`

| Field | Value |
|---|---|
| SHA-256 | `9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868` |
| Family label | `Mirai` |
| File name | `9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868` |
| File type | `elf` |
| First seen | `2026-12-30 04:16:01` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f1587ab96bfe18a3c3ad1a8f6f80e6ac` |
| SHA-1 | `30b197c89494585143797d3ac76049f5c6b06886` |
| SHA-256 | `9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868` |
| SHA3-384 | `1e22b2e5f7f6159fd9209d328e1591c503d8f07ba9e04d4ceb3c88fb9488b2851c65552fe66e69186099601c76a1ec20` |
| TLSH | `T1A624C747FE49EEC6C03C4FB0AF4DC71661983085A696A22BB7B4BB9DB3593101D9748C` |
| SSDEEP | `6144:cMcblwa6zraL5i6TFBct8dprWnd5bnJ/hwgqnrMfhqLdGgEC49lgf4El1RHb17Sl:cMy76zrali6TFBct8/rWnd5Vhw/rChqo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_9782eb52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868"
    family = "Mirai"
    file_name = "9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868"
    file_type = "elf"
    first_seen = "2026-12-30 04:16:01"
  condition:
    hash.sha256(0, filesize) == "9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868"
}
```

### Sample 89: `58550ce31dce0103`

| Field | Value |
|---|---|
| SHA-256 | `58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088` |
| Family label | `unknown` |
| File name | `58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088` |
| File type | `elf` |
| First seen | `2026-12-30 04:14:14` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c00707b30fe9c961ce25cf43c7738d02` |
| SHA-1 | `90a9142980d025875d0d52f9ad17007a4c87f4e0` |
| SHA-256 | `58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088` |
| SHA3-384 | `e4f2ca9472828cbc09b97a14bc0268e8f1e3aac1abb1d00ea9030f60b676d053d6f66c122ffcda0f7039c7ae9d4f0911` |
| TLSH | `T15EF2F2486E11DF52DB1009B32D5CAAACC9BBB7AA073B3071DCA5FD4F839615A588F340` |
| SSDEEP | `768:pwkyTc9pHiGJ7bLxlpuYPW55oXnOsUkAtkgP1NjSfK:pxpJNlEYvXndUt/afK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_58550ce3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088"
    family = "unknown"
    file_name = "58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088"
    file_type = "elf"
    first_seen = "2026-12-30 04:14:14"
  condition:
    hash.sha256(0, filesize) == "58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088"
}
```

### Sample 90: `7ac20b44aaf2f716`

| Field | Value |
|---|---|
| SHA-256 | `7ac20b44aaf2f716d936e3e659bf7fa016229069730e4a91cc7df852b6f233c5` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-30 04:11:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ed6820363e679181016e81895405ef8` |
| SHA-1 | `c7189bea43c6f06419a90a65445efbbfcc652bee` |
| SHA-256 | `7ac20b44aaf2f716d936e3e659bf7fa016229069730e4a91cc7df852b6f233c5` |
| SHA3-384 | `c975d6fc2743abd24258c2c1b3d7d36377d7477c8cda3215c3582b249bfa2bd16cbc380d4ae8233a53d3e4c773d461dd` |
| TLSH | `T102934C55BC51AA13CAD526B7FB1E42CC372707B8D2EA32039D296F21374B86B0E3B551` |
| TELFHASH | `t1cd211459ce660cd9b7d94114c08eb01b09fdb1b63e563c12f6757a8f8642293f03c827` |
| SSDEEP | `1536:cTlEIS+0pGZ9wWJlgNbj2XTO1bdRcPxui8saHrgqc1Wm2oJ0CwYHeVtS4TDkvs:cTAHMDlJAv6ObdWJutsmrwYolPHW0KWs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_7ac20b44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ac20b44aaf2f716d936e3e659bf7fa016229069730e4a91cc7df852b6f233c5"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-30 04:11:07"
  condition:
    hash.sha256(0, filesize) == "7ac20b44aaf2f716d936e3e659bf7fa016229069730e4a91cc7df852b6f233c5"
}
```

### Sample 91: `3d4b00bc682c61ed`

| Field | Value |
|---|---|
| SHA-256 | `3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09` |
| Family label | `Mirai` |
| File name | `3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09` |
| File type | `elf` |
| First seen | `2026-12-30 04:10:55` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f4f888f134aadf0587842374d5de19a` |
| SHA-1 | `c8694715b92285b46202523df98fd8564f8bf84c` |
| SHA-256 | `3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09` |
| SHA3-384 | `2c71a5f0dcd12dac314fe5768491163593a3821edcdc4a9668a5b04e4a10866b88c6303df70c58c8bc24d3c4e6b5288f` |
| TLSH | `T1D924D67AFE52EFEDC012CA306F71D6A081822D711D525A723270F79DAB352582F9B6D0` |
| SSDEEP | `3072:oKFqJ6LCKlcDz/l3Pui62yRlLT3GFA9jdywmxmgUohUzj8PMp+4G8XcZ:oM5lkz/lr/ElT3GFt3FepDG8sZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_3d4b00bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09"
    family = "Mirai"
    file_name = "3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09"
    file_type = "elf"
    first_seen = "2026-12-30 04:10:55"
  condition:
    hash.sha256(0, filesize) == "3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09"
}
```

### Sample 92: `dc8b8860eaa1e997`

| Field | Value |
|---|---|
| SHA-256 | `dc8b8860eaa1e997647e42e9d8b4abd4a210477ca40d6eff5e34985ff074f6a2` |
| Family label | `Mirai` |
| File name | `nerv.m68k` |
| File type | `elf` |
| First seen | `2026-12-30 04:10:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `484b42b3778c4577627c425b0781bd77` |
| SHA-1 | `4fc9dce85cddd96212dfe08712bbcf5aa2ccd4e4` |
| SHA-256 | `dc8b8860eaa1e997647e42e9d8b4abd4a210477ca40d6eff5e34985ff074f6a2` |
| SHA3-384 | `b73f5332bc461a0fe5e36bca96d55731019ecda685fa0a25c319524d47a61d324cdfa58ee3252f782a671bc4cf0b7715` |
| TLSH | `T1A2B34AD6F801DD7DFC0EDB7F4457050AB621A36216935F3A6357BE63BC310A86922E82` |
| SSDEEP | `1536:e/Fd8W57sFSZrHZVjYMVZZzBso1K8FJBGxtjovb5c/nLa17AuQJCPVA:QFdti+1VjjZZlso1/BQolKRuQJuVA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_dc8b8860
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc8b8860eaa1e997647e42e9d8b4abd4a210477ca40d6eff5e34985ff074f6a2"
    family = "Mirai"
    file_name = "nerv.m68k"
    file_type = "elf"
    first_seen = "2026-12-30 04:10:14"
  condition:
    hash.sha256(0, filesize) == "dc8b8860eaa1e997647e42e9d8b4abd4a210477ca40d6eff5e34985ff074f6a2"
}
```

### Sample 93: `df7e44730be6970c`

| Field | Value |
|---|---|
| SHA-256 | `df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04` |
| Family label | `unknown` |
| File name | `df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:05:26` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6baeeed0e3b309831d353044ae58e40` |
| SHA-1 | `2e774d4bcc08dd653c753d2f3c935f59565e0dba` |
| SHA-256 | `df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04` |
| SHA3-384 | `3501b72571f2cd80004760fdcff9632de62493082d28c26e79d01ec457f0afbaa9cb62bdcc926052eabaaff4192c81a9` |
| TLSH | `T17B672317FFC199AAC4F2833209365726554B8C318B5392DB9E14323C68F36D46F8AED9` |
| SSDEEP | `393216:ittq1/Jg0P2+0X0L0/RK1suxYGUrAqXGD4nmNkQV+mcttB4w/Uh3HDCkwEbUpDX4:F1hNPl0XowRasvrArEwV+mcttyDRwXiZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_df7e4473
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04"
    family = "unknown"
    file_name = "df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:05:26"
  condition:
    hash.sha256(0, filesize) == "df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04"
}
```

### Sample 94: `679d71a85bfd9ccf`

| Field | Value |
|---|---|
| SHA-256 | `679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918` |
| Family label | `unknown` |
| File name | `679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918` |
| File type | `exe` |
| First seen | `2026-12-30 04:05:19` |
| Reporter | `singulariti` |
| Tags | `exe, LBG1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8c30d9b08069f6e6765d87efd4a2806` |
| SHA-1 | `6d25ca5fb37c074cdec3def518ddb0543a5c3ce7` |
| SHA-256 | `679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918` |
| SHA3-384 | `1bc55d18496207c30bd3101a8129321925b1b233eabc7be46b54aa48af05dbde200dc268c33df183fa4f16314b8f9924` |
| TLSH | `T179E48EA897B28531E59CD43CBD1ADAC744487C513A7DEB63E4E164B06DF84CB02B623B` |
| SSDEEP | `12288:bvq9BOzkDV4vrFgrsM5hGM1SQgFk8Uk63raDATvDeuE:bi9Ys4TSV5hGM1Rd8F63uDAlE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_679d71a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918"
    family = "unknown"
    file_name = "679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918"
    file_type = "exe"
    first_seen = "2026-12-30 04:05:19"
  condition:
    hash.sha256(0, filesize) == "679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918"
}
```

### Sample 95: `4d87dac506c56ca3`

| Field | Value |
|---|---|
| SHA-256 | `4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08` |
| Family label | `unknown` |
| File name | `4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08` |
| File type | `exe` |
| First seen | `2026-12-30 04:05:15` |
| Reporter | `singulariti` |
| Tags | `exe, LBG1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `957134e971b732977549f09cafbdbfbc` |
| SHA-1 | `90cbacb93222c72ef59118d0407cbf310a1574f5` |
| SHA-256 | `4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08` |
| SHA3-384 | `cf9f54b8257ea16fa83363c325c7d1ff6c73576b4416c003d3d92af5449209297f1b3fb0eaf4dc141174f1afd0affb66` |
| TLSH | `T1B3E48E422EE4D5A3D236726A26BF35A63344C4E1C358CF5A981CF01A6964DFF0B3D768` |
| SSDEEP | `12288:rPox6qjgxn7qWe0bp5D3SLJ1lHX1vXMn/sTQrtiK5c+4tPAvh8MXd+s:0x6qghe0b3D38dX1v8n/Tc+8Mws` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_4d87dac5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08"
    family = "unknown"
    file_name = "4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08"
    file_type = "exe"
    first_seen = "2026-12-30 04:05:15"
  condition:
    hash.sha256(0, filesize) == "4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08"
}
```

### Sample 96: `3812b142c3105509`

| Field | Value |
|---|---|
| SHA-256 | `3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd` |
| Family label | `Mirai` |
| File name | `3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd` |
| File type | `elf` |
| First seen | `2026-12-30 04:05:01` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `507b6f946ae15b3366939a9ec68b39d9` |
| SHA-1 | `b8f29925adb2c9e4ca9eb46558ef81474a4294c3` |
| SHA-256 | `3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd` |
| SHA3-384 | `197cd7b1ecc50deedd2238eb1d4ab06e64a402455dbbb11a0a43b4a4bddcb16f7d5526f3d115242e88e311b902052077` |
| TLSH | `T193145B017B1C4D23E5AE6FF01A3F0369F3E63AA301A4C475492DEB4613715762B86EB9` |
| SSDEEP | `3072:m0UXn4imACSPZDLse+MTL6Jpqh7EvUeEtNp7/JUCNw812PlnT5p6UrN07dhBw3bI:IXnnJPZHseh6Jpi4Etj+Ceifr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_3812b142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd"
    family = "Mirai"
    file_name = "3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd"
    file_type = "elf"
    first_seen = "2026-12-30 04:05:01"
  condition:
    hash.sha256(0, filesize) == "3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd"
}
```

### Sample 97: `0a29417c965b26cc`

| Field | Value |
|---|---|
| SHA-256 | `0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a` |
| Family label | `unknown` |
| File name | `0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a.apk` |
| File type | `apk` |
| First seen | `2026-12-30 04:05:00` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9869f2fd51962c01b9971e2684fbe4d4` |
| SHA-1 | `93e3f52f644d4b07f39f37f57e945462c3e6afbd` |
| SHA-256 | `0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a` |
| SHA3-384 | `43abe8f12f493a44d315109b26cae069f39be373c0fbd6deac0110f506e92990462cf7d2c622e9b30ef031ed4ccf76f0` |
| TLSH | `T19567235BFB84A97AF4F2833658761325E90B8C308B63DA979958323874B36D41FC59CC` |
| SSDEEP | `786432:7nDm+RTp+LuhocJlN49/xKkeXtbe+05V8X6ziKvIVKJKZOp:7tsuhdJHnkIe+izigIVij` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_0a29417c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a"
    family = "unknown"
    file_name = "0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:05:00"
  condition:
    hash.sha256(0, filesize) == "0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a"
}
```

### Sample 98: `2e9a650574e87b98`

| Field | Value |
|---|---|
| SHA-256 | `2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd` |
| Family label | `Mirai` |
| File name | `2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd` |
| File type | `elf` |
| First seen | `2026-12-30 03:59:52` |
| Reporter | `zam89` |
| Tags | `elf, Gafgyt, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d6d5b380f5adcab8c279e434b372b25` |
| SHA-1 | `e9b5ad5fe021457e69621574ba66766b8b943245` |
| SHA-256 | `2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd` |
| SHA3-384 | `3a7c6507fee491f15ff71d32e4a497b7c75df84be5b0051474e83414fac057f5676b915d1f97cc9a3e20c45203f2498f` |
| TLSH | `T166D3F6AAFD42D951C0D029B6FA5EE0C933431BBDD3D973069D15CB3026CF98A4E3A691` |
| TELFHASH | `t1ee017bd5a4e81bfa738587b8c6a5a07441b9388e5b1068a7c98ce31f19825c1701a607` |
| SSDEEP | `3072:Hr/o0nioVcD4wxtAZaXy3K7ul0vAer5n2sB9PBz08YbgpcL:LwyDhdIvql+9Msl0PbOq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_2e9a6505
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd"
    family = "Mirai"
    file_name = "2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd"
    file_type = "elf"
    first_seen = "2026-12-30 03:59:52"
  condition:
    hash.sha256(0, filesize) == "2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd"
}
```

### Sample 99: `4161cb8a21d93f1e`

| Field | Value |
|---|---|
| SHA-256 | `4161cb8a21d93f1e9fd22577fdb7f02bece155e4aeb61c733056dcdd6eacd059` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-30 03:59:47` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `14dc72d486be2107e2442939428dd087` |
| SHA-1 | `388024fb834d4cddda0666d355d9ada6925dd187` |
| SHA-256 | `4161cb8a21d93f1e9fd22577fdb7f02bece155e4aeb61c733056dcdd6eacd059` |
| SHA3-384 | `91d78ccba0097e389c13c57ae7bf4c198260f98202b19d74accbc24f78b161a5ec211e7b95dca5f2055b9fa249d814e1` |
| TLSH | `T1AEA37E04BB0D0987E1675EF03E3F27D1D3EED5D021F0A689241EEA899272E321586EDD` |
| SSDEEP | `1536:nmcX5oOQ+qCglouSw8+1/Qf4J7d3rA/Xd3FIzQLcNFwTqpkIOD6z0FJxAba2:nmcwCHuSw8+RQoCPdd4NG6zuxx2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_4161cb8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4161cb8a21d93f1e9fd22577fdb7f02bece155e4aeb61c733056dcdd6eacd059"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-30 03:59:47"
  condition:
    hash.sha256(0, filesize) == "4161cb8a21d93f1e9fd22577fdb7f02bece155e4aeb61c733056dcdd6eacd059"
}
```

### Sample 100: `9b15e81a2d9f3da9`

| Field | Value |
|---|---|
| SHA-256 | `9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b` |
| Family label | `Mirai` |
| File name | `9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b` |
| File type | `elf` |
| First seen | `2026-12-30 03:54:44` |
| Reporter | `zam89` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `112e04e3adb6e015cfb40de7552b0351` |
| SHA-1 | `5f2a246d37a6fa02c5cf3898d0f558e210db45e6` |
| SHA-256 | `9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b` |
| SHA3-384 | `d58852c69998a62b193e0fca637b570c6c3001bca67306a0b2e7d89e28b0b769dd8678ed84bd1017b118065bb6b7066c` |
| TLSH | `T1BDD31B06F810DAB4E67271B0519ED7319934983423134BDFEF9A6DB1AD2A1C04F6E36E` |
| TELFHASH | `t1b33143109e9632b5d3c388e1cdb6a636f7b942ced3115b1087847d7a6e4398099c7813` |
| SSDEEP | `3072:GRVJvFGwfPLJsoUymOESJMH1JYN951RgW3hgjV:GRHvFH31so5Jo/YNtRfi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_100_9b15e81a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b"
    family = "Mirai"
    file_name = "9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b"
    file_type = "elf"
    first_seen = "2026-12-30 03:54:44"
  condition:
    hash.sha256(0, filesize) == "9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b"
}
```


## Combined YARA Rules

These rules are exact SHA-256 sample indicators. They are useful for known-sample matching, not for detecting variants or inferring behavior. Broader YARA coverage requires static features from source code or file bytes.

```yara
import "hash"

/*
 * MalwareBazaar exact-hash YARA indicators.
 * Generated from metadata only; samples were not executed.
 * Selector: 100
 * Generated: 2026-12-30T06:48:20.334180+00:00
 */

rule MalwareBazaar_unknown_001_8b34e8c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b34e8c8d24c3be268fb5e7a7397018068fa027fa0aff824d193f82a67edf536"
    family = "unknown"
    file_name = "z"
    file_type = "elf"
    first_seen = "2026-12-30 06:43:04"
  condition:
    hash.sha256(0, filesize) == "8b34e8c8d24c3be268fb5e7a7397018068fa027fa0aff824d193f82a67edf536"
}

rule MalwareBazaar_unknown_002_f8aaac5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416"
    family = "unknown"
    file_name = "f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416.apk"
    file_type = "apk"
    first_seen = "2026-12-30 06:42:17"
  condition:
    hash.sha256(0, filesize) == "f8aaac5f0fa970e9e215de3d1ce27bba3ecd9444bfe9d019247d85ca7e247416"
}

rule MalwareBazaar_unknown_003_9774e715
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e"
    family = "unknown"
    file_name = "9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e.apk"
    file_type = "apk"
    first_seen = "2026-12-30 06:41:43"
  condition:
    hash.sha256(0, filesize) == "9774e71561bdebc565aff0b8c85a2fec6c01bbb7633f4e1e836987441523904e"
}

rule MalwareBazaar_Mirai_004_b2504ec7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2504ec7ca416448a9d03ac0d971b1a9960501b248947fdd6c42068812d38fc0"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-30 06:41:05"
  condition:
    hash.sha256(0, filesize) == "b2504ec7ca416448a9d03ac0d971b1a9960501b248947fdd6c42068812d38fc0"
}

rule MalwareBazaar_unknown_005_d2749901
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb"
    family = "unknown"
    file_name = "cakeminer-alpine.sh"
    file_type = "sh"
    first_seen = "2026-12-30 06:34:56"
  condition:
    hash.sha256(0, filesize) == "d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb"
}

rule MalwareBazaar_Mirai_006_2e70a59c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e70a59c82e5c8cf738708b4e675f2a8768224916fc51e932f4c4339d25a0e07"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-30 06:32:14"
  condition:
    hash.sha256(0, filesize) == "2e70a59c82e5c8cf738708b4e675f2a8768224916fc51e932f4c4339d25a0e07"
}

rule MalwareBazaar_unknown_007_652eb0a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec"
    family = "unknown"
    file_name = "652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec"
    file_type = "sh"
    first_seen = "2026-12-30 06:25:48"
  condition:
    hash.sha256(0, filesize) == "652eb0a46d8849c6f537e6bccd4d25ff62868395bc0c8efcb9de4f562a4175ec"
}

rule MalwareBazaar_Snowlight_008_98244441
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "982444415baa9ff85ff8cc0b30fde24135a82335207b3e42f7f94952ef88d938"
    family = "Snowlight"
    file_name = "982444415baa9ff8.bin"
    file_type = "elf"
    first_seen = "2026-12-30 06:24:33"
  condition:
    hash.sha256(0, filesize) == "982444415baa9ff85ff8cc0b30fde24135a82335207b3e42f7f94952ef88d938"
}

rule MalwareBazaar_Snowlight_009_d67b6a6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d67b6a6ec285c8f9972d84af3749a6212d1b18aee794fbae53c328c0eb7350da"
    family = "Snowlight"
    file_name = "d67b6a6ec285c8f9.bin"
    file_type = "elf"
    first_seen = "2026-12-30 06:24:25"
  condition:
    hash.sha256(0, filesize) == "d67b6a6ec285c8f9972d84af3749a6212d1b18aee794fbae53c328c0eb7350da"
}

rule MalwareBazaar_Snowlight_010_f5657008
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f565700844386de3f131386e8853620b74dbec0f7a89f02c0216c709b9f44620"
    family = "Snowlight"
    file_name = "f565700844386de3.bin"
    file_type = "elf"
    first_seen = "2026-12-30 06:24:17"
  condition:
    hash.sha256(0, filesize) == "f565700844386de3f131386e8853620b74dbec0f7a89f02c0216c709b9f44620"
}

rule MalwareBazaar_unknown_011_4d97476e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630"
    family = "unknown"
    file_name = "4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630.apk"
    file_type = "apk"
    first_seen = "2026-12-30 06:21:16"
  condition:
    hash.sha256(0, filesize) == "4d97476e5264b1aa0121d5389053afb377b0d03e2422f059d761c0536b764630"
}

rule MalwareBazaar_Mirai_012_94c6ed63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94c6ed63e4039faf675100a1dd8a0a3e83ffc5d31c7d6e64b2d2bb383364d0a2"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-30 06:19:06"
  condition:
    hash.sha256(0, filesize) == "94c6ed63e4039faf675100a1dd8a0a3e83ffc5d31c7d6e64b2d2bb383364d0a2"
}

rule MalwareBazaar_unknown_013_72e46a23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b"
    family = "unknown"
    file_name = "72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b"
    file_type = "sh"
    first_seen = "2026-12-30 06:18:53"
  condition:
    hash.sha256(0, filesize) == "72e46a236a74630378d368ba3fb97de8542b2c35a1cb39f2baebbe2d744e7c6b"
}

rule MalwareBazaar_Prometei_014_bdb719d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdb719d9e3e0797b627049f1dc2a4099ec1eb2981e19b2f5608b5ed8d2befb44"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 06:18:05"
  condition:
    hash.sha256(0, filesize) == "bdb719d9e3e0797b627049f1dc2a4099ec1eb2981e19b2f5608b5ed8d2befb44"
}

rule MalwareBazaar_unknown_015_1eb1585d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1eb1585d970aa19c2bb0febd104425e961fd64a395ef2925fba9e5df671d91c3"
    family = "unknown"
    file_name = "n3881.sh"
    file_type = "sh"
    first_seen = "2026-12-30 06:17:15"
  condition:
    hash.sha256(0, filesize) == "1eb1585d970aa19c2bb0febd104425e961fd64a395ef2925fba9e5df671d91c3"
}

rule MalwareBazaar_unknown_016_c8d093b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8d093b5706f3e69a2127a1dee0003bab01e4596e56739f67676625d699a3434"
    family = "unknown"
    file_name = "d2749901f30ab256a4120ad0613ac4b3c932b6ec38042ff45e5912f32283edfb.zip"
    file_type = "zip"
    first_seen = "2026-12-30 06:16:21"
  condition:
    hash.sha256(0, filesize) == "c8d093b5706f3e69a2127a1dee0003bab01e4596e56739f67676625d699a3434"
}

rule MalwareBazaar_unknown_017_5f98589b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0"
    family = "unknown"
    file_name = "5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0.exe"
    file_type = "exe"
    first_seen = "2026-12-30 06:13:12"
  condition:
    hash.sha256(0, filesize) == "5f98589ba3c59c39672a389dfa921ad06e4b912b326637a7c18dc51a8a716bf0"
}

rule MalwareBazaar_unknown_018_32e84dec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479"
    family = "unknown"
    file_name = "32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479"
    file_type = "sh"
    first_seen = "2026-12-30 06:08:39"
  condition:
    hash.sha256(0, filesize) == "32e84dec98e492cd5070571b0c298a09f9ec997b8dabeb753d46c1a6c6326479"
}

rule MalwareBazaar_unknown_019_18d51f52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8"
    family = "unknown"
    file_name = "18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8"
    file_type = "exe"
    first_seen = "2026-12-30 06:06:13"
  condition:
    hash.sha256(0, filesize) == "18d51f52e125fdd94fd51370f330685badbe92f9dfc4d8340f1307b868e48cd8"
}

rule MalwareBazaar_unknown_020_05c0c2fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99"
    family = "unknown"
    file_name = "05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99"
    file_type = "elf"
    first_seen = "2026-12-30 06:06:09"
  condition:
    hash.sha256(0, filesize) == "05c0c2fee32b2cfbbc1f7b909d26596f7155adc14519b846f3eedc802369fc99"
}

rule MalwareBazaar_Mirai_021_80d322e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80d322e7be6cbcd7506e8efc55e8f433eeb1444ed2c5cd8b83558047d8104453"
    family = "Mirai"
    file_name = "nerv.arm4"
    file_type = "elf"
    first_seen = "2026-12-30 06:03:21"
  condition:
    hash.sha256(0, filesize) == "80d322e7be6cbcd7506e8efc55e8f433eeb1444ed2c5cd8b83558047d8104453"
}

rule MalwareBazaar_Prometei_022_137086ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "137086ffc617c986fb4ef7884d4fabe01b264646911fafca034b81b84512fb2a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 05:58:26"
  condition:
    hash.sha256(0, filesize) == "137086ffc617c986fb4ef7884d4fabe01b264646911fafca034b81b84512fb2a"
}

rule MalwareBazaar_unknown_023_c5dc12db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685"
    family = "unknown"
    file_name = "c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685"
    file_type = "gz"
    first_seen = "2026-12-30 05:58:25"
  condition:
    hash.sha256(0, filesize) == "c5dc12dbb9bb51ea8acf93d6349d5bc7fe5ee11b68d6371c1bbb098e21d0f685"
}

rule MalwareBazaar_unknown_024_ba18c81c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba18c81c873f9471cdea7b7e1d4740363b294b1000c8bd9a6c6993713a7f240c"
    family = "unknown"
    file_name = "rin.py"
    file_type = "py"
    first_seen = "2026-12-30 05:55:42"
  condition:
    hash.sha256(0, filesize) == "ba18c81c873f9471cdea7b7e1d4740363b294b1000c8bd9a6c6993713a7f240c"
}

rule MalwareBazaar_unknown_025_93feb4ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651"
    family = "unknown"
    file_name = "93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:55:37"
  condition:
    hash.sha256(0, filesize) == "93feb4ad853cd2c25af35925d9619c9749902a9dec8b93dbc951fef051a1f651"
}

rule MalwareBazaar_unknown_026_1de46e7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1de46e7d6f8f1efa77f8ed1e2bed2ccf6353c20341a399f133f436d4ed897b35"
    family = "unknown"
    file_name = "i.sh"
    file_type = "sh"
    first_seen = "2026-12-30 05:55:15"
  condition:
    hash.sha256(0, filesize) == "1de46e7d6f8f1efa77f8ed1e2bed2ccf6353c20341a399f133f436d4ed897b35"
}

rule MalwareBazaar_unknown_027_51363b30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12"
    family = "unknown"
    file_name = "51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12"
    file_type = "sh"
    first_seen = "2026-12-30 05:53:13"
  condition:
    hash.sha256(0, filesize) == "51363b3059d891f5ae600ce721ddcda71f2803e4a6b2a68b6b7abe4e62db0d12"
}

rule MalwareBazaar_Prometei_028_a42bd4bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a42bd4bbca76ac85fc73d952692d964ab6caddf3a12615b4128b446646f2f9a2"
    family = "Prometei"
    file_name = "k.phpamips"
    file_type = "elf"
    first_seen = "2026-12-30 05:51:15"
  condition:
    hash.sha256(0, filesize) == "a42bd4bbca76ac85fc73d952692d964ab6caddf3a12615b4128b446646f2f9a2"
}

rule MalwareBazaar_unknown_029_bf189474
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf18947489047325635864806472acd18582af2510b7285faae6b62010ee7a7b"
    family = "unknown"
    file_name = "telnet.sh"
    file_type = "sh"
    first_seen = "2026-12-30 05:50:43"
  condition:
    hash.sha256(0, filesize) == "bf18947489047325635864806472acd18582af2510b7285faae6b62010ee7a7b"
}

rule MalwareBazaar_Gafgyt_030_3afc7d1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3afc7d1e781452f9ff652a3aff9505e7e58180f778b3cefa68e56aaf519561ba"
    family = "Gafgyt"
    file_name = "nerv.arm6"
    file_type = "elf"
    first_seen = "2026-12-30 05:50:05"
  condition:
    hash.sha256(0, filesize) == "3afc7d1e781452f9ff652a3aff9505e7e58180f778b3cefa68e56aaf519561ba"
}

rule MalwareBazaar_unknown_031_bcd28244
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434"
    family = "unknown"
    file_name = "bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434"
    file_type = "sh"
    first_seen = "2026-12-30 05:48:08"
  condition:
    hash.sha256(0, filesize) == "bcd282449eb55343a121b5267e163a94feac132832cc2dd1f52683b8a1873434"
}

rule MalwareBazaar_unknown_032_6a7b8b94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a7b8b9411ba13705d09ca5b2b6d05e7992927b05fce14067d30bcf8378554a0"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 05:46:06"
  condition:
    hash.sha256(0, filesize) == "6a7b8b9411ba13705d09ca5b2b6d05e7992927b05fce14067d30bcf8378554a0"
}

rule MalwareBazaar_unknown_033_a1ede6c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f"
    family = "unknown"
    file_name = "a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f"
    file_type = "sh"
    first_seen = "2026-12-30 05:43:00"
  condition:
    hash.sha256(0, filesize) == "a1ede6c7645dc84bc3c8694a50af7cb817452c01f871393f616f01a33f74ed7f"
}

rule MalwareBazaar_Mirai_034_5c257c6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c257c6f7d5dee8016e3ed6cb36b812a42a5a4537ec2f3f4ff44e1fbbc75b476"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-30 05:42:36"
  condition:
    hash.sha256(0, filesize) == "5c257c6f7d5dee8016e3ed6cb36b812a42a5a4537ec2f3f4ff44e1fbbc75b476"
}

rule MalwareBazaar_Mirai_035_dd08b2de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd08b2de0994f6c606c9f967fde19bf149f361d945634aca720c50559f8ea8a5"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-30 05:42:34"
  condition:
    hash.sha256(0, filesize) == "dd08b2de0994f6c606c9f967fde19bf149f361d945634aca720c50559f8ea8a5"
}

rule MalwareBazaar_Gafgyt_036_91c0ef0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91c0ef0d749ad109221116ebbdf13fd31c44f5293d133526a532d074a878f7d8"
    family = "Gafgyt"
    file_name = "nerv.x86"
    file_type = "elf"
    first_seen = "2026-12-30 05:38:04"
  condition:
    hash.sha256(0, filesize) == "91c0ef0d749ad109221116ebbdf13fd31c44f5293d133526a532d074a878f7d8"
}

rule MalwareBazaar_unknown_037_ad4f2b76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698"
    family = "unknown"
    file_name = "ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698"
    file_type = "sh"
    first_seen = "2026-12-30 05:37:51"
  condition:
    hash.sha256(0, filesize) == "ad4f2b76c7f57ab546d159be5678052a30a084aa60a7ef997dd0fc104ccd0698"
}

rule MalwareBazaar_unknown_038_0a6fc431
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a6fc4315c699c94922893f9ce4bf2556f507d01810eebdd8662c4d0a1d9d6f8"
    family = "unknown"
    file_name = "update.bat"
    file_type = "bat"
    first_seen = "2026-12-30 05:33:54"
  condition:
    hash.sha256(0, filesize) == "0a6fc4315c699c94922893f9ce4bf2556f507d01810eebdd8662c4d0a1d9d6f8"
}

rule MalwareBazaar_unknown_039_53962855
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b"
    family = "unknown"
    file_name = "53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b"
    file_type = "sh"
    first_seen = "2026-12-30 05:32:45"
  condition:
    hash.sha256(0, filesize) == "53962855dfbbee8cfb53b186d53c7509f1ff41b5bdaf101da9b7be863e70033b"
}

rule MalwareBazaar_Mirai_040_cfac3e2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-30 05:30:01"
  condition:
    hash.sha256(0, filesize) == "cfac3e2fc5444120e32ae1eb269cfdd6b9ac589f52a56bbf5253a3c462db0244"
}

rule MalwareBazaar_Mirai_041_763db75f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-30 05:29:58"
  condition:
    hash.sha256(0, filesize) == "763db75fddf8c2c1dec040e16c15b00b807e88a074a951b22049d78a1ffcb091"
}

rule MalwareBazaar_unknown_042_3a24e67b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006"
    family = "unknown"
    file_name = "3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006"
    file_type = "sh"
    first_seen = "2026-12-30 05:27:39"
  condition:
    hash.sha256(0, filesize) == "3a24e67ba0d07cb8bdaab173baca9a2e37cacc8509337944cb14bf32e4d8d006"
}

rule MalwareBazaar_Snowlight_043_13dfcea6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a"
    family = "Snowlight"
    file_name = "13dfcea6f7d3b47f.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:40"
  condition:
    hash.sha256(0, filesize) == "13dfcea6f7d3b47f8a09d8305dbfb84dec902daa380c3ea02f1f9e9810180f2a"
}

rule MalwareBazaar_Snowlight_044_7caca34c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f"
    family = "Snowlight"
    file_name = "7caca34c64d966f1.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:32"
  condition:
    hash.sha256(0, filesize) == "7caca34c64d966f139a1caa1cafe5bdbd7adf51ab352832ab5824d493d25c44f"
}

rule MalwareBazaar_Snowlight_045_2e535240
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e535240ee51fc683aff783accb21764e716d377471a869b9d616bc8f5c6947c"
    family = "Snowlight"
    file_name = "2e535240ee51fc68.bin"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:24"
  condition:
    hash.sha256(0, filesize) == "2e535240ee51fc683aff783accb21764e716d377471a869b9d616bc8f5c6947c"
}

rule MalwareBazaar_Mirai_046_e55f9387
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-30 05:24:05"
  condition:
    hash.sha256(0, filesize) == "e55f93870580ef97b7bb3f4f0d94ed19489edda4b1e85bf2a0cd01ee5aa542ed"
}

rule MalwareBazaar_unknown_047_5378277f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8"
    family = "unknown"
    file_name = "5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8.apk"
    file_type = "apk"
    first_seen = "2026-12-30 05:20:43"
  condition:
    hash.sha256(0, filesize) == "5378277fcde247372f01ebe0d243ccb9ef4fdfdc992cc57c06910c22a53efaf8"
}

rule MalwareBazaar_unknown_048_0a23f9dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726"
    family = "unknown"
    file_name = "0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726.apk"
    file_type = "apk"
    first_seen = "2026-12-30 05:20:25"
  condition:
    hash.sha256(0, filesize) == "0a23f9dc70cfb01eca9299d58a752008f049e98923eb734a41d4234a7dbab726"
}

rule MalwareBazaar_unknown_049_6a045ba8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 05:19:43"
  condition:
    hash.sha256(0, filesize) == "6a045ba88dc6a120e6404ea9e8289065f4300097c1b341c45d09299e90872f4b"
}

rule MalwareBazaar_Mirai_050_e52e73d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727"
    family = "Mirai"
    file_name = "e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727"
    file_type = "elf"
    first_seen = "2026-12-30 05:17:35"
  condition:
    hash.sha256(0, filesize) == "e52e73d30fb57fdc4f872cb1643859bd9e71d11f20889855888d7251aeb02727"
}

rule MalwareBazaar_Mirai_051_d4957549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137"
    family = "Mirai"
    file_name = "d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137"
    file_type = "elf"
    first_seen = "2026-12-30 05:17:11"
  condition:
    hash.sha256(0, filesize) == "d4957549905d810fa357b2ef0fa24d60a54a3d11f76f71e6e7ff6763f6edb137"
}

rule MalwareBazaar_Mirai_052_c24e3567
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316"
    family = "Mirai"
    file_name = "c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:47"
  condition:
    hash.sha256(0, filesize) == "c24e35674a71adcda84aa459c4b88caf6762e4ad2696584e203f395925cde316"
}

rule MalwareBazaar_Mirai_053_9f841eaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3"
    family = "Mirai"
    file_name = "9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:38"
  condition:
    hash.sha256(0, filesize) == "9f841eaa42b3313d03c3bfe923dd22dce3a607214d70d74228a02fb57f823fb3"
}

rule MalwareBazaar_Mirai_054_74168f5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7"
    family = "Mirai"
    file_name = "74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:30"
  condition:
    hash.sha256(0, filesize) == "74168f5a41d1ba61a04a051da84537fafa405332db05c5a2870d4fbe74aa4fb7"
}

rule MalwareBazaar_Mirai_055_65db5f72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2"
    family = "Mirai"
    file_name = "65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:22"
  condition:
    hash.sha256(0, filesize) == "65db5f727f9559ee67e558f766a4256c8c983d55f8ee3dfef6fa7274684371a2"
}

rule MalwareBazaar_Mirai_056_091ace5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3"
    family = "Mirai"
    file_name = "091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3"
    file_type = "elf"
    first_seen = "2026-12-30 05:16:14"
  condition:
    hash.sha256(0, filesize) == "091ace5fad10134210cbb8b065b58989313360001407091fe7ce73a83dca7be3"
}

rule MalwareBazaar_Mirai_057_f081d065
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-30 05:09:48"
  condition:
    hash.sha256(0, filesize) == "f081d06550737b5a2c5cf61bf20f96d8d9cc9efe567c4630d6397ac4c7cbf0e5"
}

rule MalwareBazaar_unknown_058_46786d3f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5"
    family = "unknown"
    file_name = "46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5"
    file_type = "sh"
    first_seen = "2026-12-30 05:07:11"
  condition:
    hash.sha256(0, filesize) == "46786d3f44cf70d0e0f6cf9926946984dec9edc07c3bcfd4c0045d2386d4f3e5"
}

rule MalwareBazaar_unknown_059_16de5417
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded"
    family = "unknown"
    file_name = "16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded"
    file_type = "sh"
    first_seen = "2026-12-30 05:01:48"
  condition:
    hash.sha256(0, filesize) == "16de5417556113e3baaf49ac4632d8cd761719d50863a25122fb778a937f2ded"
}

rule MalwareBazaar_unknown_060_dd1e0f2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03"
    family = "unknown"
    file_name = "dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:58:44"
  condition:
    hash.sha256(0, filesize) == "dd1e0f2b675138a434d5d3197ffb2e48a43069831cdf67cab1054eec4ee29a03"
}

rule MalwareBazaar_unknown_061_bbe9c064
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da"
    family = "unknown"
    file_name = "bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:58:14"
  condition:
    hash.sha256(0, filesize) == "bbe9c0646cf1a76007e668e8929b3a82e5d868322793587167410dc8ee41c4da"
}

rule MalwareBazaar_unknown_062_af5f9a29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169"
    family = "unknown"
    file_name = "af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:57:49"
  condition:
    hash.sha256(0, filesize) == "af5f9a29c5f8de64e9fe4421b00d369aa0b95c3ebe4a04697bb968a4fb075169"
}

rule MalwareBazaar_unknown_063_714a6d1a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16"
    family = "unknown"
    file_name = "714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:57:22"
  condition:
    hash.sha256(0, filesize) == "714a6d1acfc5f64b4cce0fe4e4a45304cfff52e574eb4873ab0248b4783e4f16"
}

rule MalwareBazaar_unknown_064_3741febf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9"
    family = "unknown"
    file_name = "3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:56:43"
  condition:
    hash.sha256(0, filesize) == "3741febfaf56a396234f244f3ba6b830da9c92b9229cf55fe217e2ece861f0d9"
}

rule MalwareBazaar_Mirai_065_05717ffe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05717ffe072cadab2baf7387ae2eb2e136968af2612e3446c130c00794d4c5b3"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-30 04:53:25"
  condition:
    hash.sha256(0, filesize) == "05717ffe072cadab2baf7387ae2eb2e136968af2612e3446c130c00794d4c5b3"
}

rule MalwareBazaar_Mirai_066_e813f77f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e813f77ffa461857b39fc2d3a004a64b3c142056ef192619184bee8c0187240e"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-30 04:46:14"
  condition:
    hash.sha256(0, filesize) == "e813f77ffa461857b39fc2d3a004a64b3c142056ef192619184bee8c0187240e"
}

rule MalwareBazaar_Mirai_067_31b0d2b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31b0d2b6374650cf366181008e82dfc86507af81495047d926b267b7da898765"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-30 04:45:06"
  condition:
    hash.sha256(0, filesize) == "31b0d2b6374650cf366181008e82dfc86507af81495047d926b267b7da898765"
}

rule MalwareBazaar_Mirai_068_da1997a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da1997a3a28e54bd8e55333926366762fcb6932b79ad3f5a9cdd90bdeb1da0bc"
    family = "Mirai"
    file_name = "nerv.x86_64"
    file_type = "elf"
    first_seen = "2026-12-30 04:39:06"
  condition:
    hash.sha256(0, filesize) == "da1997a3a28e54bd8e55333926366762fcb6932b79ad3f5a9cdd90bdeb1da0bc"
}

rule MalwareBazaar_unknown_069_6e18b3d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e18b3d2cc43dc587338c43d95c2e67482c264e7f6f70f3598d770a628ee215f"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 04:38:06"
  condition:
    hash.sha256(0, filesize) == "6e18b3d2cc43dc587338c43d95c2e67482c264e7f6f70f3598d770a628ee215f"
}

rule MalwareBazaar_unknown_070_cf4b8607
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1"
    family = "unknown"
    file_name = "cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:36:25"
  condition:
    hash.sha256(0, filesize) == "cf4b86074c4d930b4f0c8555d4db60bbbc6b6577c9e440347be0dacc37e6d8d1"
}

rule MalwareBazaar_Mirai_071_509fb3b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "509fb3b555d92d06011e8a546a4bd93728bde6b5cfa008daee1a42acfd94e298"
    family = "Mirai"
    file_name = "nerv.mpsl"
    file_type = "elf"
    first_seen = "2026-12-30 04:34:05"
  condition:
    hash.sha256(0, filesize) == "509fb3b555d92d06011e8a546a4bd93728bde6b5cfa008daee1a42acfd94e298"
}

rule MalwareBazaar_Mirai_072_31522f1d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31522f1d08d044fe86ad4e8ac3c1384f23a4ddded1308ca032b215fb2860afe2"
    family = "Mirai"
    file_name = "nerv.ppc"
    file_type = "elf"
    first_seen = "2026-12-30 04:33:05"
  condition:
    hash.sha256(0, filesize) == "31522f1d08d044fe86ad4e8ac3c1384f23a4ddded1308ca032b215fb2860afe2"
}

rule MalwareBazaar_unknown_073_37a13964
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c"
    family = "unknown"
    file_name = "k.sh"
    file_type = "sh"
    first_seen = "2026-12-30 04:31:15"
  condition:
    hash.sha256(0, filesize) == "37a13964648f10ad3aa3a5aa0e8cd982ea90eb99516e47699541b905e5dab81c"
}

rule MalwareBazaar_Prometei_074_89280a94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89280a9462069fe7b4d848489a12d23c07104829e6988650c85ddb7a6facee21"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-30 04:29:06"
  condition:
    hash.sha256(0, filesize) == "89280a9462069fe7b4d848489a12d23c07104829e6988650c85ddb7a6facee21"
}

rule MalwareBazaar_Mirai_075_4b13f0a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b13f0a4f954deadb8e4f02335646bf180f4b8c53ae0faba486100741a6404b5"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-30 04:28:04"
  condition:
    hash.sha256(0, filesize) == "4b13f0a4f954deadb8e4f02335646bf180f4b8c53ae0faba486100741a6404b5"
}

rule MalwareBazaar_unknown_076_63857895
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382"
    family = "unknown"
    file_name = "63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382"
    file_type = "sh"
    first_seen = "2026-12-30 04:26:17"
  condition:
    hash.sha256(0, filesize) == "63857895f92821dd96f30b3c87b0328d7dcb20592c943e9a294aad53dd735382"
}

rule MalwareBazaar_unknown_077_c8b58aaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00"
    family = "unknown"
    file_name = "c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:25:53"
  condition:
    hash.sha256(0, filesize) == "c8b58aaa23280b328035629901a02872ee44e98d452c4b2faa421df9b1254b00"
}

rule MalwareBazaar_Snowlight_078_cebe62b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cebe62b5a06b920098df0d84e63b8d118269fecfab00bf5b3bd835716cbd46b2"
    family = "Snowlight"
    file_name = "cebe62b5a06b9200.bin"
    file_type = "elf"
    first_seen = "2026-12-30 04:25:45"
  condition:
    hash.sha256(0, filesize) == "cebe62b5a06b920098df0d84e63b8d118269fecfab00bf5b3bd835716cbd46b2"
}

rule MalwareBazaar_Snowlight_079_a9922978
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9922978d68526b11ab0fbe37037351075345481836b32bc121f727f68421b30"
    family = "Snowlight"
    file_name = "a9922978d68526b1.bin"
    file_type = "elf"
    first_seen = "2026-12-30 04:25:37"
  condition:
    hash.sha256(0, filesize) == "a9922978d68526b11ab0fbe37037351075345481836b32bc121f727f68421b30"
}

rule MalwareBazaar_Snowlight_080_95dac2f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95dac2f3a99938c5c3d835d9771962d9dfdadc8b10ccf51e5af82b6deb0708e0"
    family = "Snowlight"
    file_name = "95dac2f3a99938c5.bin"
    file_type = "elf"
    first_seen = "2026-12-30 04:25:29"
  condition:
    hash.sha256(0, filesize) == "95dac2f3a99938c5c3d835d9771962d9dfdadc8b10ccf51e5af82b6deb0708e0"
}

rule MalwareBazaar_unknown_081_e2ffd0bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2ffd0bc7d16a52538331f9da90d924848b61132da23dbef4e2b1d1829be3a9e"
    family = "unknown"
    file_name = "e2ffd0bc7d16a525.bin"
    file_type = "macho"
    first_seen = "2026-12-30 04:25:21"
  condition:
    hash.sha256(0, filesize) == "e2ffd0bc7d16a52538331f9da90d924848b61132da23dbef4e2b1d1829be3a9e"
}

rule MalwareBazaar_unknown_082_dfcbc0bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dfcbc0bd2a17c1519ace0555f1cd99062b036c3ebf2d803eed8ddff041d29f96"
    family = "unknown"
    file_name = "dfcbc0bd2a17c151.bin"
    file_type = "macho"
    first_seen = "2026-12-30 04:25:15"
  condition:
    hash.sha256(0, filesize) == "dfcbc0bd2a17c1519ace0555f1cd99062b036c3ebf2d803eed8ddff041d29f96"
}

rule MalwareBazaar_unknown_083_36d3005e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6"
    family = "unknown"
    file_name = "36d3005ebd0dd33e.bin"
    file_type = "exe"
    first_seen = "2026-12-30 04:25:08"
  condition:
    hash.sha256(0, filesize) == "36d3005ebd0dd33e6db50aafc345b750c03312dfbf4da3d472a67d01cf43ece6"
}

rule MalwareBazaar_unknown_084_ce0f3695
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c"
    family = "unknown"
    file_name = "ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c.exe"
    file_type = "exe"
    first_seen = "2026-12-30 04:22:39"
  condition:
    hash.sha256(0, filesize) == "ce0f3695fc8d451f0780c52af5a5a5d791f4fb7356c767151dc5d64e65387e2c"
}

rule MalwareBazaar_unknown_085_0c6127f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a"
    family = "unknown"
    file_name = "0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a"
    file_type = "sh"
    first_seen = "2026-12-30 04:21:09"
  condition:
    hash.sha256(0, filesize) == "0c6127f3d4ec55748b06b157ca9dd1d21382ce7546e54d4d5bdfe9aa2580d01a"
}

rule MalwareBazaar_Mirai_086_f6357872
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f63578721f2873fd44adccd0656a7983256394a8cb1198cfa03399929f0a0b01"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-30 04:19:44"
  condition:
    hash.sha256(0, filesize) == "f63578721f2873fd44adccd0656a7983256394a8cb1198cfa03399929f0a0b01"
}

rule MalwareBazaar_unknown_087_5f8d0e2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68"
    family = "unknown"
    file_name = "5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68.exe"
    file_type = "exe"
    first_seen = "2026-12-30 04:17:39"
  condition:
    hash.sha256(0, filesize) == "5f8d0e2c758d401d07bc69b730491c144e0805998ae61dcb7cfddbc88c13fc68"
}

rule MalwareBazaar_Mirai_088_9782eb52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868"
    family = "Mirai"
    file_name = "9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868"
    file_type = "elf"
    first_seen = "2026-12-30 04:16:01"
  condition:
    hash.sha256(0, filesize) == "9782eb521ab47902a31e955d70593a9de30c423be99131f8272acfbe3e700868"
}

rule MalwareBazaar_unknown_089_58550ce3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088"
    family = "unknown"
    file_name = "58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088"
    file_type = "elf"
    first_seen = "2026-12-30 04:14:14"
  condition:
    hash.sha256(0, filesize) == "58550ce31dce0103ac2f805147c03fb8efcb9735a5d1defaacf52968bf000088"
}

rule MalwareBazaar_Mirai_090_7ac20b44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ac20b44aaf2f716d936e3e659bf7fa016229069730e4a91cc7df852b6f233c5"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-30 04:11:07"
  condition:
    hash.sha256(0, filesize) == "7ac20b44aaf2f716d936e3e659bf7fa016229069730e4a91cc7df852b6f233c5"
}

rule MalwareBazaar_Mirai_091_3d4b00bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09"
    family = "Mirai"
    file_name = "3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09"
    file_type = "elf"
    first_seen = "2026-12-30 04:10:55"
  condition:
    hash.sha256(0, filesize) == "3d4b00bc682c61edd43802047904ecd1aecd94cf137c6e06525836a643498e09"
}

rule MalwareBazaar_Mirai_092_dc8b8860
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc8b8860eaa1e997647e42e9d8b4abd4a210477ca40d6eff5e34985ff074f6a2"
    family = "Mirai"
    file_name = "nerv.m68k"
    file_type = "elf"
    first_seen = "2026-12-30 04:10:14"
  condition:
    hash.sha256(0, filesize) == "dc8b8860eaa1e997647e42e9d8b4abd4a210477ca40d6eff5e34985ff074f6a2"
}

rule MalwareBazaar_unknown_093_df7e4473
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04"
    family = "unknown"
    file_name = "df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:05:26"
  condition:
    hash.sha256(0, filesize) == "df7e44730be6970c603087d223031aa1214005ece332a4c98a2e730f5792ca04"
}

rule MalwareBazaar_unknown_094_679d71a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918"
    family = "unknown"
    file_name = "679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918"
    file_type = "exe"
    first_seen = "2026-12-30 04:05:19"
  condition:
    hash.sha256(0, filesize) == "679d71a85bfd9ccf9ec47d939d35fdd9c5161da79beba9637c9b1a9092424918"
}

rule MalwareBazaar_unknown_095_4d87dac5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08"
    family = "unknown"
    file_name = "4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08"
    file_type = "exe"
    first_seen = "2026-12-30 04:05:15"
  condition:
    hash.sha256(0, filesize) == "4d87dac506c56ca366f413ecf9a0a61da310a4a7037804c2ef5fc50ee9669f08"
}

rule MalwareBazaar_Mirai_096_3812b142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd"
    family = "Mirai"
    file_name = "3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd"
    file_type = "elf"
    first_seen = "2026-12-30 04:05:01"
  condition:
    hash.sha256(0, filesize) == "3812b142c3105509ebec24388e02a6a99a0236299dfffe845db704fffd14ecdd"
}

rule MalwareBazaar_unknown_097_0a29417c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a"
    family = "unknown"
    file_name = "0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a.apk"
    file_type = "apk"
    first_seen = "2026-12-30 04:05:00"
  condition:
    hash.sha256(0, filesize) == "0a29417c965b26ccfad51be973acfc004f75d39a5ae9424ec42d925c1ea70c3a"
}

rule MalwareBazaar_Mirai_098_2e9a6505
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd"
    family = "Mirai"
    file_name = "2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd"
    file_type = "elf"
    first_seen = "2026-12-30 03:59:52"
  condition:
    hash.sha256(0, filesize) == "2e9a650574e87b9824cc4d02f7da8351c02e5fea0d5a91bcf9573257f5ebf9cd"
}

rule MalwareBazaar_Mirai_099_4161cb8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4161cb8a21d93f1e9fd22577fdb7f02bece155e4aeb61c733056dcdd6eacd059"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-30 03:59:47"
  condition:
    hash.sha256(0, filesize) == "4161cb8a21d93f1e9fd22577fdb7f02bece155e4aeb61c733056dcdd6eacd059"
}

rule MalwareBazaar_Mirai_100_9b15e81a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b"
    family = "Mirai"
    file_name = "9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b"
    file_type = "elf"
    first_seen = "2026-12-30 03:54:44"
  condition:
    hash.sha256(0, filesize) == "9b15e81a2d9f3da90a5f60708b57b98d0506bab05f39e7d8b9a560604be0911b"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
