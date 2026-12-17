# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-17

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 672 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 672 |
| Unique family labels | 7 |
| Unique file types | 5 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 36 |
| Mirai | 28 |
| VisionBot | 23 |
| Prometei | 7 |
| DDoSAgent | 4 |
| Meterpreter | 1 |
| VShell | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 80 |
| exe | 10 |
| sh | 7 |
| zip | 2 |
| ps1 | 1 |

## Per-Sample Analysis

### Sample 1: `85faaa7de3ae23bc`

| Field | Value |
|---|---|
| SHA-256 | `85faaa7de3ae23bc2c253b3aa876993d36279a180de2432e3aa70dbe6e03041f` |
| Family label | `unknown` |
| File name | `Multi Roblox Account.zip` |
| File type | `zip` |
| First seen | `2026-12-17 06:05:17` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, gmail-stealer, infostealer, roblox, youtube-stealer, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b22629a227488617f0b6f6c9f909e09c` |
| SHA-1 | `4d2986d2168883b1a92a7db9a5169d6ad3b2f7b3` |
| SHA-256 | `85faaa7de3ae23bc2c253b3aa876993d36279a180de2432e3aa70dbe6e03041f` |
| SHA3-384 | `c75ab95db3cce30a75fbe87bff36814c6ad7dd320830692edb50f1402f07d2f308f68a8003ca88cfe82bea1915540724` |
| TLSH | `T105A312BC068FE5D3F9C483711E791C0BAA38D6C4D5359C242C2F18CE22AE46DB995D1E` |
| SSDEEP | `1536:pklACM0nC90cRQRkUw1GiNIwXEk71U3gwVFqkvJaCPO5iLw7R9YN6GoacZxXg:pUACMN9nKkUwGcIwzCFfqYmicMNYZxQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_85faaa7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85faaa7de3ae23bc2c253b3aa876993d36279a180de2432e3aa70dbe6e03041f"
    family = "unknown"
    file_name = "Multi Roblox Account.zip"
    file_type = "zip"
    first_seen = "2026-12-17 06:05:17"
  condition:
    hash.sha256(0, filesize) == "85faaa7de3ae23bc2c253b3aa876993d36279a180de2432e3aa70dbe6e03041f"
}
```

### Sample 2: `e8bfbde8e53e30e4`

| Field | Value |
|---|---|
| SHA-256 | `e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108` |
| Family label | `Mirai` |
| File name | `e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:55` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec, Mirai, superh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd5fe85c3be448d069b5443e02c735fc` |
| SHA-1 | `cc85a40d0fa8369fd773dd69f303a4a610c9015e` |
| SHA-256 | `e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108` |
| SHA3-384 | `4b6d90d40f490ee8209d9e36859cbfc9239c0ac8f1cf28ba706ed560a21b1c1cbb94b186a5003ebe4b54538870dc2f70` |
| TLSH | `T1B2B34AB3DC756E68D254D5B0B0B48F781BA3A920818B2F9E5467C3748447DCEF90A7B8` |
| SSDEEP | `1536:XE8rWOCkf8ju5zFuwCLlTKiKB47J2lyWSL6EmxqW12iPCvxEoeU8Q:DZVzEwIlWiv4yWS+7xqWMi8xJN8Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_002_e8bfbde8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108"
    family = "Mirai"
    file_name = "e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:55"
  condition:
    hash.sha256(0, filesize) == "e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108"
}
```

### Sample 3: `c2357d4d6224112c`

| Field | Value |
|---|---|
| SHA-256 | `c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265` |
| Family label | `Mirai` |
| File name | `c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:49` |
| Reporter | `EnthecSolutions` |
| Tags | `arm, elf, enthec, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `674802345977752d58e55024e56d32f0` |
| SHA-1 | `05bed39b8badc804a07d2093e1e389dc5c648ae6` |
| SHA-256 | `c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265` |
| SHA3-384 | `0789ba3395314eb9c7289d6a4ba6f87ae55c26afb2e5bba2db9e187bc67e21414cb99e074794190ea1d3de57369322da` |
| TLSH | `T1DDC30895F8519B22CAC261BBFB4E438D7B261758D3EE720399156F31378B85B0E3B142` |
| TELFHASH | `t1b8e07d08c2a004c977f00743d1fb536293e036bc130003447af7fb36d2668e2e222031` |
| SSDEEP | `1536:zNZJi0n4Y3nAJBxADoKu74O+9KlFIMvfLC8dllpwywCIP64iwK8yrSnSOKQdJT4:F5nF3nuAJuEO+XWfeBnnzT4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_c2357d4d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265"
    family = "Mirai"
    file_name = "c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:49"
  condition:
    hash.sha256(0, filesize) == "c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265"
}
```

### Sample 4: `b3d56aa5ed70f2db`

| Field | Value |
|---|---|
| SHA-256 | `b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f` |
| Family label | `Mirai` |
| File name | `b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:43` |
| Reporter | `EnthecSolutions` |
| Tags | `arm, elf, enthec, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2cb852be16d9add23acde7eb18f24507` |
| SHA-1 | `cf8622c0e0c991ed96ae99b8151d760ffc5943dc` |
| SHA-256 | `b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f` |
| SHA3-384 | `c6187be81c0907489d785e662965796e95d3263cd58d16de707ea513706c56b6712e0e3c3dcf7e774f8fdb4cba3c3840` |
| TLSH | `T191D3F856F9819B11E5C151BAFE0E024E77131B7CE2DE73029E24AB34778B8BB0E3A515` |
| TELFHASH | `t1b201cb748e5811dca7e943e5c1af944e49bc72ed3a5391908a7cbb2f063a8c8343a07c` |
| SSDEEP | `3072:6KOEEu8U46CYXufOOmdvaEVcJeo1Qt1Tm8NR5r:6TEEu87SXufHmpaDj1Qt48NR5r` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_b3d56aa5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f"
    family = "Mirai"
    file_name = "b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:43"
  condition:
    hash.sha256(0, filesize) == "b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f"
}
```

### Sample 5: `939e3548bccdc8a2`

| Field | Value |
|---|---|
| SHA-256 | `939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873` |
| Family label | `Mirai` |
| File name | `939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:38` |
| Reporter | `EnthecSolutions` |
| Tags | `arm, elf, enthec, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `918869584272fbfdb8ec044323bd3092` |
| SHA-1 | `02e43da9d6c24a5c0042d574e0574de6ee053ba4` |
| SHA-256 | `939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873` |
| SHA3-384 | `e07bd0fff24af71f521e5238709b07fd7057e9899a2b2ca74c4278fcbeb1af8ce127696a0ac88bd7815518a80cd55d15` |
| TLSH | `T1CF141A46E6408B53C4D727B9FB9F431133239B6897AB73059628ABB43F8679E4F22105` |
| TELFHASH | `t1e121ed9665bd827aae612828dd284bf205178b223351bf35ef19c8c46c2f007f564d6f` |
| SSDEEP | `3072:K4qdTAiiqVZlvvoaJ9x0zSzJR1lqroF51Mu6pyXogM/R+AuYjmpF2e0ABAdjn:BqdTeqV73oaJ9xeS714roF5Su6UYgM/Z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_939e3548
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873"
    family = "Mirai"
    file_name = "939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:38"
  condition:
    hash.sha256(0, filesize) == "939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873"
}
```

### Sample 6: `7c354dd552bf16e9`

| Field | Value |
|---|---|
| SHA-256 | `7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe` |
| Family label | `Mirai` |
| File name | `7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:32` |
| Reporter | `EnthecSolutions` |
| Tags | `arm, elf, enthec, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9c3ef2ca9767aa6219654e41fd98b45` |
| SHA-1 | `bfdbb57742734903695e38e863b2a654661055ab` |
| SHA-256 | `7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe` |
| SHA3-384 | `f1867abb211c2f757ddbf3de51aaeabcd6f751d0325c03d9d39347f140c86dc2b59d06e44e4bd4fe0ab0cfa26b81ee59` |
| TLSH | `T1B7C3F795F9519F23CAC251BBFB4E428D7B261758D3EE320399156F31378B86B0E3A142` |
| TELFHASH | `t19fe07d28c2a000d933f01603c1eb126687f03b3523100105e2e6ef3642a6cc19222431` |
| SSDEEP | `1536:BfuonDF47ldUACprADoA6k7kZjiIWXhlBzaPXculc1wyw3KN2UuCzxiEr2OsedX3:dDFwdUXAbjkjivuPn65FKY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_7c354dd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe"
    family = "Mirai"
    file_name = "7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:32"
  condition:
    hash.sha256(0, filesize) == "7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe"
}
```

### Sample 7: `4984c5700447e618`

| Field | Value |
|---|---|
| SHA-256 | `4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e` |
| Family label | `Mirai` |
| File name | `4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:26` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec, mipsel, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eac5819e70b76ea05c64fcfd8cc3cd8b` |
| SHA-1 | `4de7cb47de4f3e965a9a3ce5f0ceb81a8b08774a` |
| SHA-256 | `4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e` |
| SHA3-384 | `9af64792f4a7e20af9fdcad670c3520f9e4f66e26e3b5c3252956996424239c1bfac81c56b2851d54e4dc317db4d9877` |
| TLSH | `T1A5F3C71AAF510EBBDCAFDD3702E9070239CC915722A43B753678D528F54A94F4AE3C68` |
| SSDEEP | `1536:+hSAoN4KOiSlMVkc4c1tou2UaliRkJHOmAXuCvy8kiZ55OqHzWUN6O4opZGnNVfb:yS3N4pMVQcjrI981dPeopMnHcMV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_4984c570
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e"
    family = "Mirai"
    file_name = "4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:26"
  condition:
    hash.sha256(0, filesize) == "4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e"
}
```

### Sample 8: `49109f77235dcac0`

| Field | Value |
|---|---|
| SHA-256 | `49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d` |
| Family label | `Mirai` |
| File name | `49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:21` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec, mips, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c481988f04be6dd87bbd401ff956f7d` |
| SHA-1 | `2c3064653692d188815b4aaca07ce06e06577042` |
| SHA-256 | `49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d` |
| SHA3-384 | `4627d7517cd0161cd648ff9cca49e63032118b6a25b08d0d92c448e58a0aebefd68e25cb05731fd662009eeb93a6e379` |
| TLSH | `T194F3A75A6E228F7EF27CC73047F74A21976D63DA23E1D684D2ACC1141F2425E641FBA8` |
| TELFHASH | `t167417f184a7413e4a3355c5e15adfb7be6a330df7e126d338e11e89aa769d834e10c0c` |
| SSDEEP | `3072:d3qMllCa0dHDcc0KGIQVslxASiZ0hsCKIYA:d3qMllCTGQOivANqsdIYA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_49109f77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d"
    family = "Mirai"
    file_name = "49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:21"
  condition:
    hash.sha256(0, filesize) == "49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d"
}
```

### Sample 9: `213192a7fdbd0657`

| Field | Value |
|---|---|
| SHA-256 | `213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec` |
| Family label | `Mirai` |
| File name | `213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:15` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec, m68k, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2f816d722e4e6fffef7c0c29c90f114` |
| SHA-1 | `88b2dd3dec2d178d5486061f85ed643a8a633177` |
| SHA-256 | `213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec` |
| SHA3-384 | `53c9d207594f3cad4a3151988b9ba32d37a6a18aabe6e820870455fd8bb5b56aae11a60811d1e8a8555afed9e0e2fb64` |
| TLSH | `T18EE317C7F900DEF6F80EE33748530409B130BBA609926A776257353BED3A1991577E8A` |
| SSDEEP | `3072:gOzsA2zA5ZB6rco+5JiVaIL0/Fi90YVKjbirLZmcy6VuC0:JN2z34B5JMaFA908L0cy6z0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_213192a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec"
    family = "Mirai"
    file_name = "213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:15"
  condition:
    hash.sha256(0, filesize) == "213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec"
}
```

### Sample 10: `007590463af38e4b`

| Field | Value |
|---|---|
| SHA-256 | `007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83` |
| Family label | `Mirai` |
| File name | `007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83` |
| File type | `elf` |
| First seen | `2026-12-17 06:00:09` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec, Mirai, powerpc, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c8cf203fcc8f1e42aa80c62d119b21a` |
| SHA-1 | `ef971c1ed215cabcfa57c9634498693748f93b4f` |
| SHA-256 | `007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83` |
| SHA3-384 | `bd1d91eb4be93df4e1c83384bd4997e91805da2a33c0b0c3d3fb225d714d66122674a1ef97ccb3a18166b85950233eef` |
| TLSH | `T1CDC33A06B30C0983E1673EF43B3B27D0D3DF9A9121E4F644255FAA8A91B2E32554ADDD` |
| SSDEEP | `1536:QuFWB9u81zx68zPL95kiAgsBXq+iGKDHvAHPaho7Tm+Usj19e8qMwyr/X:/FMc8ZxrPLQgsB6+4YHOyrf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_00759046
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83"
    family = "Mirai"
    file_name = "007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:09"
  condition:
    hash.sha256(0, filesize) == "007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83"
}
```

### Sample 11: `35052d84dda4eba0`

| Field | Value |
|---|---|
| SHA-256 | `35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85` |
| Family label | `Mirai` |
| File name | `35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85` |
| File type | `elf` |
| First seen | `2026-12-17 05:53:41` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8085c15119c63b7432a86fbae9e12558` |
| SHA-1 | `e2ce99021cbd2c2914ba459d0ca51b37bd1e7085` |
| SHA-256 | `35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85` |
| SHA3-384 | `af8967f010bcff6d99461fb9f36bcb1681cd8c009c92cc4263055478de440ce120299eb29756f5a292e5a331aeac7a03` |
| TLSH | `T159A32AA5B400DC7EF81BE6B384570B06F534A7E40F522F17B617FD23EA690A85C26D86` |
| SSDEEP | `3072:TkMsjqzYoT9NRjYjjYcYIKCGKAQokpkwKrzL:TP8oTaAQBJKj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_35052d84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85"
    family = "Mirai"
    file_name = "35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85"
    file_type = "elf"
    first_seen = "2026-12-17 05:53:41"
  condition:
    hash.sha256(0, filesize) == "35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85"
}
```

### Sample 12: `1b7ad5c0868ecd4b`

| Field | Value |
|---|---|
| SHA-256 | `1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365` |
| Family label | `Mirai` |
| File name | `1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365` |
| File type | `elf` |
| First seen | `2026-12-17 05:53:36` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db27be22dd32d42fd6efe0eadcfa9534` |
| SHA-1 | `25dd49854d987ad3554010943c8972d829caafa5` |
| SHA-256 | `1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365` |
| SHA3-384 | `c07d2da2d483362c00553a5425a60f957af4aaa294f0a528db8e963174d0518d52c2397fb02431e52b7c254bff04c763` |
| TLSH | `T1D5939E11CDA4ADE8F12A6E7110B4CAFA4B17B540D90A6EF73D4682615047E88F1EFBB4` |
| SSDEEP | `1536:inwYb+Ug1qcH1urxfAMqfg+IyElk/WS41zx2R0Zh175VeBC/VZfgn4b+Ry:inwYb+UgU4urxfKfablUWvdbtVeB27I4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_1b7ad5c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365"
    family = "Mirai"
    file_name = "1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365"
    file_type = "elf"
    first_seen = "2026-12-17 05:53:36"
  condition:
    hash.sha256(0, filesize) == "1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365"
}
```

### Sample 13: `bf17e15925b31885`

| Field | Value |
|---|---|
| SHA-256 | `bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313` |
| Family label | `Mirai` |
| File name | `bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313` |
| File type | `elf` |
| First seen | `2026-12-17 05:53:32` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3457dd9691c7772d7e35c10bd6486f27` |
| SHA-1 | `985e253741eb32889248031c72a60a473c740cc1` |
| SHA-256 | `bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313` |
| SHA3-384 | `8d57231ccc9a07328e11640ce714bd3380307aaf59d7c81b37909dee6ba081eba0bc48280f5a2909151a604493c2e351` |
| TLSH | `T1B6B33A11ED79693BC9C0713B50E34631F5B2035A2ABCC65E7E631D9CEF24650312FAAA` |
| SSDEEP | `1536:Rf2blMGGcUpbQE03RhkcaHQIk4ONq9j7z8MAD0P45uKSl37ONWxC08hiEPH7Mehj:92HUbQUFk4ONq9j7z8T0yNyfGVH7n` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_bf17e159
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313"
    family = "Mirai"
    file_name = "bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313"
    file_type = "elf"
    first_seen = "2026-12-17 05:53:32"
  condition:
    hash.sha256(0, filesize) == "bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313"
}
```

### Sample 14: `a3e70db028ace9fa`

| Field | Value |
|---|---|
| SHA-256 | `a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d` |
| Family label | `unknown` |
| File name | `a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d` |
| File type | `sh` |
| First seen | `2026-12-17 05:52:38` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2d0bb9c6fe85b0531e88759080b8488` |
| SHA-1 | `c47c9a23498be3d7159c205d4a7877f85bf2edd9` |
| SHA-256 | `a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d` |
| SHA3-384 | `47577ba5542aba453f69926f4ec14022a11f355bf8ffb1b4c4893defc2a2d34d011d096437e2a73f20e8c28b545b6c71` |
| TLSH | `T1012132C034D1EF7E9CA998263716743D211CA8C96F2B6AD49CDB64D8F3443C2B660D4D` |
| SSDEEP | `24:3eEBvi1TTBFBvK9hcTeTtqBvTm7T9V1BvWPOBt1HEByTvDp8nutqBVSjRVXBjtpj:3eovi9TB7v8hcScvI5VLvAu/I07p16I1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_a3e70db0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d"
    family = "unknown"
    file_name = "a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d"
    file_type = "sh"
    first_seen = "2026-12-17 05:52:38"
  condition:
    hash.sha256(0, filesize) == "a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d"
}
```

### Sample 15: `4bb1b7867bc9c0db`

| Field | Value |
|---|---|
| SHA-256 | `4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74` |
| Family label | `unknown` |
| File name | `4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74` |
| File type | `sh` |
| First seen | `2026-12-17 05:52:35` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b60287511b080a776aab77a004ac1820` |
| SHA-1 | `140562db44cea21a62e7e77a9eadbdce818529b3` |
| SHA-256 | `4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74` |
| SHA3-384 | `64200304144abb29e5e6252d3396282fe1462006137d9d01d492ec96bbd88e6373ede391a900dd0bf6cd131869688dad` |
| TLSH | `T1AD3141C124D2EB7ECD94DD157752A43D5038B8C56F2AAFE8D8DB18D9B240B92B630D4C` |
| SSDEEP | `24:6EBvi1ieBFBvK9h64TtqBvTm7Tp1BvWPOBx7EByTvDp8xrQtqBVSjRjBjtpRBNBm:6ovifB7v8h9cvI9LvAuS07pk46IXjDTm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_4bb1b786
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74"
    family = "unknown"
    file_name = "4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74"
    file_type = "sh"
    first_seen = "2026-12-17 05:52:35"
  condition:
    hash.sha256(0, filesize) == "4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74"
}
```

### Sample 16: `32939cc0eab14cad`

| Field | Value |
|---|---|
| SHA-256 | `32939cc0eab14caddfe164c74a21ad1cd053445f7a94dd5ef106d25a0d97625f` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-17 05:41:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aed9affce48b6bc5ea906ead15e9a763` |
| SHA-1 | `fcb0c3d64784a86e2e41ddfc7b51546c9f12f979` |
| SHA-256 | `32939cc0eab14caddfe164c74a21ad1cd053445f7a94dd5ef106d25a0d97625f` |
| SHA3-384 | `e77ccb9be2c927b4cba4d383a0a8a973fac17f02d61197ed013dcf52f084990af7a50b1c53caebaa70ced3fe4e4d9115` |
| TLSH | `T14E935DDAF783E9F5FC9705B1513A53528732E43A602AEE81D32A2835DC56500EB2B77C` |
| TELFHASH | `t1505123f73e6608f8f351ac5d931e1b43ab0a9a77166172b540f369a136e7ad180b1c30` |
| SSDEEP | `1536:0fX+UhIQI5a4spyYIUtPz9foefESGVdEOrpEB:UX+II3Fs0YIUVz9JRGjE7B` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_32939cc0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32939cc0eab14caddfe164c74a21ad1cd053445f7a94dd5ef106d25a0d97625f"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-17 05:41:15"
  condition:
    hash.sha256(0, filesize) == "32939cc0eab14caddfe164c74a21ad1cd053445f7a94dd5ef106d25a0d97625f"
}
```

### Sample 17: `4edd8a8ec2f63c48`

| Field | Value |
|---|---|
| SHA-256 | `4edd8a8ec2f63c484518aa44097aacac39f04115162250d7b5e0501e77cc20d9` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-17 05:41:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e7cbc0aa608a9a25fad5c79b70dbd342` |
| SHA-1 | `a81cab92552665bb733d7a83041acfddbe513e83` |
| SHA-256 | `4edd8a8ec2f63c484518aa44097aacac39f04115162250d7b5e0501e77cc20d9` |
| SHA3-384 | `04e5b387f0c9753ca127cd5b072a3e4b919c5761a9ffd5c2b52f1a0c316a9ac612b23749f471dda0f10740fb395ed080` |
| TLSH | `T16C13F19880C6D351DA8C12B2245A798343B3D60E41DCA4D71B80D92D3B66EB77D4FE63` |
| SSDEEP | `768:BM89n6FHN5VUBOAGUuW/hZxnRdi4IhpL9Joz/MRMZwenbcuyD7UM7U:T6FpVhWpZRffIhrJob7Tnouy8H` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_4edd8a8e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4edd8a8ec2f63c484518aa44097aacac39f04115162250d7b5e0501e77cc20d9"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-17 05:41:03"
  condition:
    hash.sha256(0, filesize) == "4edd8a8ec2f63c484518aa44097aacac39f04115162250d7b5e0501e77cc20d9"
}
```

### Sample 18: `419c5aea5acf08cf`

| Field | Value |
|---|---|
| SHA-256 | `419c5aea5acf08cfd9a912b58edc7fd576d6b3cbbfe7e0dcdddafb2a81a5b941` |
| Family label | `Meterpreter` |
| File name | `09eed5725bef7393c9cc82e02b2ceed6.exe` |
| File type | `exe` |
| First seen | `2026-12-17 05:30:10` |
| Reporter | `abuse_ch` |
| Tags | `exe, Meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09eed5725bef7393c9cc82e02b2ceed6` |
| SHA-1 | `1175af63df675f2e4d779ddce9ecbaa3d57700a5` |
| SHA-256 | `419c5aea5acf08cfd9a912b58edc7fd576d6b3cbbfe7e0dcdddafb2a81a5b941` |
| SHA3-384 | `e1dc948325076c226b125e395d2b740c06f3bc88df0ca99497f82f572ecb8a2c21dfb0d769dcdec19ab16ac69b5307d3` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T17EF1428373265CB6FA390BBFC283CAD692FD7A2417A7071B161C002A759191A7635B82` |
| SSDEEP | `24:ev1GSkiiljEiCpFNknehtht6dp5nKnFW3KZqxAUfEVBj1p:qkfj3CanehthEd/kW3rAu8` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_018_419c5aea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "419c5aea5acf08cfd9a912b58edc7fd576d6b3cbbfe7e0dcdddafb2a81a5b941"
    family = "Meterpreter"
    file_name = "09eed5725bef7393c9cc82e02b2ceed6.exe"
    file_type = "exe"
    first_seen = "2026-12-17 05:30:10"
  condition:
    hash.sha256(0, filesize) == "419c5aea5acf08cfd9a912b58edc7fd576d6b3cbbfe7e0dcdddafb2a81a5b941"
}
```

### Sample 19: `b5dccc12b7f45a10`

| Field | Value |
|---|---|
| SHA-256 | `b5dccc12b7f45a10e3dce85ceeb4edc01f0fdfeab8f2940c75b834685bad694b` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-17 05:24:42` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab06ade6de33e48e0793bfd89542798b` |
| SHA-1 | `6746ebea20b353ac0ace085ea377ff1805af8ce9` |
| SHA-256 | `b5dccc12b7f45a10e3dce85ceeb4edc01f0fdfeab8f2940c75b834685bad694b` |
| SHA3-384 | `01c0b57d89266e76e1d5830c52b183a38137a7824057f99baa83d643866ab61368230773ebe394d0f0946b2bcf1ffac3` |
| TLSH | `T155D120F6ED34DD31754AC439FE4E9666EA831A3B09782994B0D7BC085B2C15D222CF34` |
| SSDEEP | `96:aLnDnRj39SkpV1ut9PIBiSl8xvK5rEhMEKpmNNTcq/BT/F9FyfHyIGr:avtNStTPIBLSlK9CMENIqJF3yfK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_b5dccc12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5dccc12b7f45a10e3dce85ceeb4edc01f0fdfeab8f2940c75b834685bad694b"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-17 05:24:42"
  condition:
    hash.sha256(0, filesize) == "b5dccc12b7f45a10e3dce85ceeb4edc01f0fdfeab8f2940c75b834685bad694b"
}
```

### Sample 20: `83d5583050897137`

| Field | Value |
|---|---|
| SHA-256 | `83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056` |
| Family label | `VShell` |
| File name | `094343031f4d5d44a2dba815f619d917.exe` |
| File type | `exe` |
| First seen | `2026-12-17 04:35:13` |
| Reporter | `abuse_ch` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `094343031f4d5d44a2dba815f619d917` |
| SHA-1 | `4f8d8e35e713a5c28ce693d26b6ec029cf0e2936` |
| SHA-256 | `83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056` |
| SHA3-384 | `67cb1d82e159935969666acbe86abe2b09a5ea10f36f549221aeb2584c44be5ecce09dd31a9193764cdbb2e225fef704` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1ED71B54160545AF2D94CE3BF8587B895FD4EB248A2C80B0B0798981A2F7507BB1DD613` |
| SSDEEP | `48:6IZUBQYxZul2EywS6D3tjk7QLzgzIzQz4zAzo157D9N9XM/geu3ahr0/x:2BQMZ7EywS6D3t++D9vXeg` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_020_83d55830
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056"
    family = "VShell"
    file_name = "094343031f4d5d44a2dba815f619d917.exe"
    file_type = "exe"
    first_seen = "2026-12-17 04:35:13"
  condition:
    hash.sha256(0, filesize) == "83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056"
}
```

### Sample 21: `a56324ee63e11478`

| Field | Value |
|---|---|
| SHA-256 | `a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba` |
| Family label | `Mirai` |
| File name | `ppc440` |
| File type | `elf` |
| First seen | `2026-12-17 04:09:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ca0f853f2edc7643491a6cff4e46d300` |
| SHA-1 | `0d6f027f4a39c62dbaf2e68f557eae94eda2b62e` |
| SHA-256 | `a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba` |
| SHA3-384 | `b57e877c17410d9cc924642d860f006b368454e24e4b1304387414220b0f7d3ca893c842a5cb3006b87babb2ad0a69b0` |
| TLSH | `T1D5145A02A71C0947E1671DF4363B0BE0C3AB5AA230E9F645350FAF4D96B2D36954ADCE` |
| SSDEEP | `3072:8IJabteQaU4Pa1lzdEgYxuisMTLoJo8ys9qrRVGkkQJyg:4QNC1rrYxSMTuoUoRVvyg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_a56324ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba"
    family = "Mirai"
    file_name = "ppc440"
    file_type = "elf"
    first_seen = "2026-12-17 04:09:04"
  condition:
    hash.sha256(0, filesize) == "a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba"
}
```

### Sample 22: `bcf3aac1371c9423`

| Field | Value |
|---|---|
| SHA-256 | `bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab` |
| Family label | `unknown` |
| File name | `roblox-tools.zip` |
| File type | `zip` |
| First seen | `2026-12-17 04:06:41` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b3d3d5964c47d8a0029c049fce359c0` |
| SHA-1 | `df15551a9b0a7fded40bab281e4396d0033b8274` |
| SHA-256 | `bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab` |
| SHA3-384 | `46ff74d10564b528d2fe92787b1a0d2293645656bbdae023d99022854e072e3b2a8a1ba00a3d3aa2679d75ca8112f90a` |
| TLSH | `T123E312938B84BEB6F5BD743436E587C3A920C4D906941BDFDA7913C90C3F16A1A63B06` |
| SSDEEP | `3072:n0tqVfkFOk35cyTPuTz2pXLaYXTxGjR20y5iVZg7xM3X4TCfbBkgGMJ/xcF:nE2fkMoZTPuTz2pwUiZneG1uF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_bcf3aac1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab"
    family = "unknown"
    file_name = "roblox-tools.zip"
    file_type = "zip"
    first_seen = "2026-12-17 04:06:41"
  condition:
    hash.sha256(0, filesize) == "bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab"
}
```

### Sample 23: `0799e1d600b18f9a`

| Field | Value |
|---|---|
| SHA-256 | `0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4` |
| Family label | `Mirai` |
| File name | `i686` |
| File type | `elf` |
| First seen | `2026-12-17 03:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0886c4e897eab2447aaee2fb5c8e76b` |
| SHA-1 | `d2e669ea8d0442ff57549869b67c8f79067b014e` |
| SHA-256 | `0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4` |
| SHA3-384 | `b341162ae0e86fb34892db0ffbfae0566b14ec593ccf0b839439aabfee26432f19c4efec7209efb65a976f957e4c5c7d` |
| TLSH | `T128E38DC1EB43D1F5D85605F1103BAB199BB29836943BEB5BD7A63E31CC12A409B1B36C` |
| TELFHASH | `t133713bf9ba7b09dcab909503a74e5f12ed0d667b256036f609f358a4327350183bac39` |
| SSDEEP | `1536:DmYbzY5n5BvdS53oro9p/ke082aj2H9N0bC8/pWXaMkkz5nJkbqArCoyl8cH5aZX:DBM55BvdS53orm1Padu2bKMkkz59TH5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_0799e1d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-17 03:54:04"
  condition:
    hash.sha256(0, filesize) == "0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4"
}
```

### Sample 24: `f65ff7f9a35cd054`

| Field | Value |
|---|---|
| SHA-256 | `f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e` |
| Family label | `unknown` |
| File name | `bot_arm5.u` |
| File type | `elf` |
| First seen | `2026-12-17 03:42:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d740b1eb85f8f9bd6825507861d2095` |
| SHA-1 | `50e68de2069de6b74a79bfdb8f68d679a121e3ea` |
| SHA-256 | `f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e` |
| SHA3-384 | `dc94e38119055f1fb70710560b33087d8ea14795e48d07a9ba6044dec8d47ccceeb93352e0964530b127db145d092b3f` |
| TLSH | `T1F8361957B8924A43C4E83A76BCBD81C433A35EB99B9716566D04FE3C3EBE2990D34704` |
| TELFHASH | `t120e02bc79f0d27cc23c582b4908a2635dbe876f602109778dd89fb9b089688231de420` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:kphOKRjXgf/IvsV/evg9THuTTwH0hs0exq5y:kphOujXgf/esJeo9THzvcc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_f65ff7f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e"
    family = "unknown"
    file_name = "bot_arm5.u"
    file_type = "elf"
    first_seen = "2026-12-17 03:42:15"
  condition:
    hash.sha256(0, filesize) == "f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e"
}
```

### Sample 25: `d4796c795317b8a2`

| Field | Value |
|---|---|
| SHA-256 | `d4796c795317b8a20d32a06fef27d04eb7153e75df439ff75a38a0e9e1529f74` |
| Family label | `unknown` |
| File name | `bot_arm5.u` |
| File type | `elf` |
| First seen | `2026-12-17 03:42:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e27b14724fc719b0c326531e72cb9d73` |
| SHA-1 | `bf3b4557badd61bd0bfc534829d4ffe1874553bd` |
| SHA-256 | `d4796c795317b8a20d32a06fef27d04eb7153e75df439ff75a38a0e9e1529f74` |
| SHA3-384 | `cb58a6475abdee10863a455958a15e3a9cf0caedf2bdd0e394fbbb38f803d22778f6d271a642ae6b80eb940e32cb70cb` |
| TLSH | `T1859533751B44E94CDA2B2831C57E51D0D94E6E0DCEE08E0DE079EEDC60E639B7293AC9` |
| SSDEEP | `24576:cOF7kXfUAGmJxVqloMzfQtoliGgGZJ5njiOU3QLdQBaIeAHiuSJYug5qxU45CdGJ:cONmJxaffvbBmlOQBTuuSW9UCB7c` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_d4796c79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4796c795317b8a20d32a06fef27d04eb7153e75df439ff75a38a0e9e1529f74"
    family = "unknown"
    file_name = "bot_arm5.u"
    file_type = "elf"
    first_seen = "2026-12-17 03:42:05"
  condition:
    hash.sha256(0, filesize) == "d4796c795317b8a20d32a06fef27d04eb7153e75df439ff75a38a0e9e1529f74"
}
```

### Sample 26: `6ea3bb1e5694786d`

| Field | Value |
|---|---|
| SHA-256 | `6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed` |
| Family label | `Mirai` |
| File name | `6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed` |
| File type | `elf` |
| First seen | `2026-12-17 03:41:08` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49ae946ab9386e3e8f79dba09ed2d662` |
| SHA-1 | `38581f1c4696546b406ebe9a8e974d4341546777` |
| SHA-256 | `6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed` |
| SHA3-384 | `4f928397eed97360eb188793cacdeabfbcdaa8a6de9668d64c38100a6f485624f5281db8cbdff10085dcfef840b92258` |
| TLSH | `T179F31A8BFD81AE5586C5277BFE2E418A331317B8D2EE71129D141F2877CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPf:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_6ea3bb1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed"
    family = "Mirai"
    file_name = "6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed"
    file_type = "elf"
    first_seen = "2026-12-17 03:41:08"
  condition:
    hash.sha256(0, filesize) == "6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed"
}
```

### Sample 27: `ffcb35e0019a2c80`

| Field | Value |
|---|---|
| SHA-256 | `ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9` |
| Family label | `DDoSAgent` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-17 03:17:57` |
| Reporter | `anonymous` |
| Tags | `DDoSAgent, elf, golang, upx, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5bf6ac4fbfc17dbba3ac40f844978600` |
| SHA-1 | `441ac341a152c723171c82363b8c6b9a0ac1d8de` |
| SHA-256 | `ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9` |
| SHA3-384 | `23f053e2539cd54765ae8f66124d45b0c31e8643a980c743e7e700f180be3037a61ba30dc5a8cc132e2791d38c61ef44` |
| TLSH | `T1F3A533CA0E33DF026AD179B477AC8A585AD9FC050EB1C647BCFAB115C7792EA4930C91` |
| SSDEEP | `49152:MFRhAflU2bzd37R7guKPVPrmGK7NsSN8q3Zmp09ArW8JWcWHWEFG66J:jrzd379Mu7Nsa8q3ZmweJWtYR` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_027_ffcb35e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9"
    family = "DDoSAgent"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-17 03:17:57"
  condition:
    hash.sha256(0, filesize) == "ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9"
}
```

### Sample 28: `19b30855324e89da`

| Field | Value |
|---|---|
| SHA-256 | `19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff` |
| Family label | `DDoSAgent` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-17 03:17:49` |
| Reporter | `anonymous` |
| Tags | `DDoSAgent, elf, golang, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c38d26d36ceb679fc60a806e570e139` |
| SHA-1 | `eeae0d12d0760f8c7b0c4c8d1d1b3b2dd2bb6957` |
| SHA-256 | `19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff` |
| SHA3-384 | `65472c463145a7f42239146367eb28b50045f94c1ecfec702052c17923eef5cbc45500f9dd6e638278f300cb2a01dc62` |
| TLSH | `T163363A07EC9545A9C0EED631CA629253BA717C485B3027D32FA0F7382F76BD06AB9354` |
| TELFHASH | `t12012597109bd7571b6a6da207363b9b4667719e162fc38f01122a890ffc5f802ce6877` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:c98rqNoIyF4RnVp2J6YPq/0BGLNgV7t9lAqAi7S5EbHMpU9GhNxPXd17+8e8:YhyFKp2wBDNq7t3QEYBPNN` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_028_19b30855
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff"
    family = "DDoSAgent"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-17 03:17:49"
  condition:
    hash.sha256(0, filesize) == "19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff"
}
```

### Sample 29: `009f501cfaebe355`

| Field | Value |
|---|---|
| SHA-256 | `009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f` |
| Family label | `unknown` |
| File name | `009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f` |
| File type | `elf` |
| First seen | `2026-12-17 03:12:31` |
| Reporter | `tc033` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `14ea18b2ba1b16fb399de7c4ebbe97ba` |
| SHA-1 | `4ff7ce5b612b5c88e9dc19df1d37b16361ca3d34` |
| SHA-256 | `009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f` |
| SHA3-384 | `66aa868f5283e42f0a4c441d88a86d18f2c9919394d39d5fb5e4da13d57de1f9002ac5444c93c4cb6b698567232e29bd` |
| TLSH | `T1FA11468B4BB6A9F4D63EB23D97138726231BCA6442C183CAC78465004E91A0D4EF9ADC` |
| SSDEEP | `12:BBAYzk1b6U/VrTAf/rfVlpuAr2B1C1/UJiJcsivElX01sl:3u4KTAfDnTLssexMqs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_009f501c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f"
    family = "unknown"
    file_name = "009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f"
    file_type = "elf"
    first_seen = "2026-12-17 03:12:31"
  condition:
    hash.sha256(0, filesize) == "009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f"
}
```

### Sample 30: `5b80f4ccb7cd3057`

| Field | Value |
|---|---|
| SHA-256 | `5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8` |
| Family label | `Mirai` |
| File name | `5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8` |
| File type | `elf` |
| First seen | `2026-12-17 02:38:46` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `923709629628dd4beb59656bad64f134` |
| SHA-1 | `ac95e95c9c4c912c5d257a21436792d090682973` |
| SHA-256 | `5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8` |
| SHA3-384 | `79609d92d3b8ccb129bffa6d1caca87e64ba8c2e92ab601c8e178ed24670a74282e0b2fde75e5c6933820c93aeb1611f` |
| TLSH | `T111C3089BBC91EE694AC0177BFE2E418E330327B4D1DF71139D141F58B68A94F0E6A642` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuax:T2s/gAWuboqsJ9xcJxspJBqQgTuax` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_5b80f4cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8"
    family = "Mirai"
    file_name = "5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8"
    file_type = "elf"
    first_seen = "2026-12-17 02:38:46"
  condition:
    hash.sha256(0, filesize) == "5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8"
}
```

### Sample 31: `7e77ac72de83a458`

| Field | Value |
|---|---|
| SHA-256 | `7e77ac72de83a458e90c8317aea7f5871fbbfc46acdf7e45112eb9b0c5ab9fef` |
| Family label | `unknown` |
| File name | `file` |
| File type | `exe` |
| First seen | `2026-12-17 02:23:10` |
| Reporter | `Bitsight` |
| Tags | `dropped-by-phorpiex, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82129a7c4049a164b4c7cba689a8cadb` |
| SHA-1 | `f96350dbff1b9120bbbc817c0f6e05d27426c619` |
| SHA-256 | `7e77ac72de83a458e90c8317aea7f5871fbbfc46acdf7e45112eb9b0c5ab9fef` |
| SHA3-384 | `3dc0c7da1eb44cdfa956de7b38e620a52d39ce91f51d299eef32bce173f85f450683c3f10b02f25c5c1da74aee4601b0` |
| IMPHASH | `8b19eff636ee05a685c1b2b89b64e829` |
| TLSH | `T153225D09E9C28171C35089F01BF5886A89BD6473279670EFB7F3E9460F613D19072AF5` |
| SSDEEP | `192:zsG8EcRQRLHBRREjR+maRHFJxTlxmF+SBZRx52:zaFRCcQBRHFBxAZRf2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_7e77ac72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e77ac72de83a458e90c8317aea7f5871fbbfc46acdf7e45112eb9b0c5ab9fef"
    family = "unknown"
    file_name = "file"
    file_type = "exe"
    first_seen = "2026-12-17 02:23:10"
  condition:
    hash.sha256(0, filesize) == "7e77ac72de83a458e90c8317aea7f5871fbbfc46acdf7e45112eb9b0c5ab9fef"
}
```

### Sample 32: `548b94fcf87e72f1`

| Field | Value |
|---|---|
| SHA-256 | `548b94fcf87e72f10f553c691b6030210ad8d8e67f6195f25f752ba5f164030a` |
| Family label | `unknown` |
| File name | `wordpress.a64` |
| File type | `elf` |
| First seen | `2026-12-17 02:03:10` |
| Reporter | `boredchilada2` |
| Tags | `aarch64, elf, protokol-client` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3cd15b2959357fc4134b33947230b904` |
| SHA-1 | `bb2d9989cba486889a787a4bc0d1cfd44198c34f` |
| SHA-256 | `548b94fcf87e72f10f553c691b6030210ad8d8e67f6195f25f752ba5f164030a` |
| SHA3-384 | `e018a9aa4b2a4a10b52ad2f7faf9dc26206859f9bfbb2b2c157bcca00cf541554ad681627f9cea67847707d3aa6203a5` |
| TLSH | `T11BF37CD86B1DBC12D1CBF3F9DC8D4BB1201B7AB8C625D0B57D02531DC5A88AEE6E5821` |
| SSDEEP | `3072:SQXSXd7Hco71L4Cw+bSpfLqJZaPFFpKJfJj50gug:SQXSXIcbxewJBjzug` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_548b94fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "548b94fcf87e72f10f553c691b6030210ad8d8e67f6195f25f752ba5f164030a"
    family = "unknown"
    file_name = "wordpress.a64"
    file_type = "elf"
    first_seen = "2026-12-17 02:03:10"
  condition:
    hash.sha256(0, filesize) == "548b94fcf87e72f10f553c691b6030210ad8d8e67f6195f25f752ba5f164030a"
}
```

### Sample 33: `6303acdf8ee695c5`

| Field | Value |
|---|---|
| SHA-256 | `6303acdf8ee695c5d7dfe76e524004ac36727097e8859eb98c7b11051c05e52a` |
| Family label | `unknown` |
| File name | `wordpress.i686` |
| File type | `elf` |
| First seen | `2026-12-17 02:03:04` |
| Reporter | `boredchilada2` |
| Tags | `elf, i386, protokol-client` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e8a30b33fc3bbf56d0ba38dfb41530e` |
| SHA-1 | `1e6538162b40b9f23d28049bdefcc5b8ad4cb4ca` |
| SHA-256 | `6303acdf8ee695c5d7dfe76e524004ac36727097e8859eb98c7b11051c05e52a` |
| SHA3-384 | `88a710664fda82056018a1f14099af8babb3f2e36460bb61219f7e9d8eb7e96767908e38653437a53820d57c0b98cd33` |
| TLSH | `T109045C07FA53F272F1625271264ADB729975AA306022D80BF7962F74ECB06C2C54937F` |
| TELFHASH | `t13991aef27eae0aed33a0de06d30a7711ee0ad1b7285431f505f356e632f6a525671831` |
| SSDEEP | `3072:wzjAHpY/DTB/fJo6E2rEKWhc4UdAsMzaw8ZLrhmck11YCkJj50gug:wImRZoz2rE3hcldAsMz4ZLrsOjzug` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_6303acdf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6303acdf8ee695c5d7dfe76e524004ac36727097e8859eb98c7b11051c05e52a"
    family = "unknown"
    file_name = "wordpress.i686"
    file_type = "elf"
    first_seen = "2026-12-17 02:03:04"
  condition:
    hash.sha256(0, filesize) == "6303acdf8ee695c5d7dfe76e524004ac36727097e8859eb98c7b11051c05e52a"
}
```

### Sample 34: `48f0754998c9371c`

| Field | Value |
|---|---|
| SHA-256 | `48f0754998c9371c6c1b207ff29bf4ad156fc464e441024b0f59af5f06e767b7` |
| Family label | `unknown` |
| File name | `wordpress.x86_64` |
| File type | `elf` |
| First seen | `2026-12-17 02:02:57` |
| Reporter | `boredchilada2` |
| Tags | `elf, protokol-client, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b11a9d6da2ecf9efa366a6a947a5a23` |
| SHA-1 | `5dabfcda09b9604bee0aa5b93cd60a0c6d19ab5e` |
| SHA-256 | `48f0754998c9371c6c1b207ff29bf4ad156fc464e441024b0f59af5f06e767b7` |
| SHA3-384 | `cbf7bada828d2d934fb265ff7785a17c188753af5dbb1593e2057f943bcdf36d1aaa128e4b2f3c3886176ec52654456d` |
| TLSH | `T164043B03A9D1D0BDC0CAD6708B6FE626AD31B4D925317E3F6B98AD252C78F20672C751` |
| TELFHASH | `t12371bbb01ae438a472e3d916730ad736dd3e182501ec3af46a63ade4ec5afc44d46c36` |
| SSDEEP | `3072:4l35kLVPmiYhmHcJrdHn0Y376vh3VIS+FBs/qQ7Yu/363L7VKCUJNJj50guqo:4d5Bi0P5vQni3uv6kX1jzuqo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_48f07549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48f0754998c9371c6c1b207ff29bf4ad156fc464e441024b0f59af5f06e767b7"
    family = "unknown"
    file_name = "wordpress.x86_64"
    file_type = "elf"
    first_seen = "2026-12-17 02:02:57"
  condition:
    hash.sha256(0, filesize) == "48f0754998c9371c6c1b207ff29bf4ad156fc464e441024b0f59af5f06e767b7"
}
```

### Sample 35: `8c4066f3cb89e7bd`

| Field | Value |
|---|---|
| SHA-256 | `8c4066f3cb89e7bdbcc45170849a0caff73ad4d9787637195238d54c4979e6bc` |
| Family label | `unknown` |
| File name | `dmips` |
| File type | `elf` |
| First seen | `2026-12-17 02:02:51` |
| Reporter | `boredchilada2` |
| Tags | `elf, mips, protokol-client` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `195b070b54ee4bbffd3efb310d26a946` |
| SHA-1 | `c5ab21b1683d2b41f01c1f912c69cca45865a462` |
| SHA-256 | `8c4066f3cb89e7bdbcc45170849a0caff73ad4d9787637195238d54c4979e6bc` |
| SHA3-384 | `5bc27d45118aeb414c3c0047e3ce0390c9b19cf41bee81e674c3823931aa22d929a258770edd4da481492a2ca079a63c` |
| TLSH | `T1E914D65E7E618F6DF668C7398BF70E35D29933C626D1C245E0ACD5111E3424EA80FBA8` |
| TELFHASH | `t1d221954c4a7413e0a7351d9d1a2effb7d56030de6b256d334e11a9aaabbdd829e00d0c` |
| SSDEEP | `3072:RyOmYY74y7iC+ZAfs6gbvTKFXjjcgMlES3u17hd87wndnPyqD:wOFk7cufsUXjjcV3u7hMwncqD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_8c4066f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c4066f3cb89e7bdbcc45170849a0caff73ad4d9787637195238d54c4979e6bc"
    family = "unknown"
    file_name = "dmips"
    file_type = "elf"
    first_seen = "2026-12-17 02:02:51"
  condition:
    hash.sha256(0, filesize) == "8c4066f3cb89e7bdbcc45170849a0caff73ad4d9787637195238d54c4979e6bc"
}
```

### Sample 36: `a21484580a3084b2`

| Field | Value |
|---|---|
| SHA-256 | `a21484580a3084b25a6ad722e7ce1e4a40d5e931a5315eff16da6913fe8e7822` |
| Family label | `unknown` |
| File name | `q4w8z.w64o` |
| File type | `exe` |
| First seen | `2026-12-17 02:02:45` |
| Reporter | `boredchilada2` |
| Tags | `cryptominer, exe, monero, nemesiis, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `362012581e853c289faf34414b31f819` |
| SHA-1 | `6bdd4de992f260347e1ed3172724a27ab378e4ba` |
| SHA-256 | `a21484580a3084b25a6ad722e7ce1e4a40d5e931a5315eff16da6913fe8e7822` |
| SHA3-384 | `8bb66c54479a852ebd7201a171d13f57999b9691dd61612ee22c46bacf6efb7cb429dfb9c6f5dc8a869a88c29f3b1dd5` |
| IMPHASH | `51a04d9138b016de7b0ba9b7c796f8c0` |
| TLSH | `T1C9A66D57F19350ECC56FD170865BA772BA31F8290134BE7F2664EB312E22E505B2EB24` |
| SSDEEP | `98304:L/MDwKdstleFsZ35VIRveTAXMJyoL01X6kSvcwyZk8w+vMmeAKSQjH74cGtsiZ0u:TEZ8KCbnf6sgZEFH0d` |
| ICON-DHASH | `f8e4b4d959d6c678` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_a2148458
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a21484580a3084b25a6ad722e7ce1e4a40d5e931a5315eff16da6913fe8e7822"
    family = "unknown"
    file_name = "q4w8z.w64o"
    file_type = "exe"
    first_seen = "2026-12-17 02:02:45"
  condition:
    hash.sha256(0, filesize) == "a21484580a3084b25a6ad722e7ce1e4a40d5e931a5315eff16da6913fe8e7822"
}
```

### Sample 37: `197d8ac30ee42dc1`

| Field | Value |
|---|---|
| SHA-256 | `197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b` |
| Family label | `unknown` |
| File name | `w32` |
| File type | `exe` |
| First seen | `2026-12-17 02:02:12` |
| Reporter | `boredchilada2` |
| Tags | `exe, nemesiis, protokol-client, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `123f66f85fd17f0df6810d685399ab0e` |
| SHA-1 | `1ca32cd2a36f1e0df17ff4101e7bbe33cb197774` |
| SHA-256 | `197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b` |
| SHA3-384 | `c9e4ef0aa86384e22704bbc38ca25888845a2a6ff1212d739ee3cabe37def65aa24f3c8acdfd01a7584c5419b863e1bf` |
| IMPHASH | `88bcba29143c1cef38649ddf9c8d397a` |
| TLSH | `T13F046C6EEE0231BBF8239130438EE7FF552162349656985AEB464F58B5B78F0D708B13` |
| SSDEEP | `3072:389dEiuh3MRuE/rRtxOsPDeY/nuqHjTherc1rMKTX+3JhBBF7JbqoUU5r2cRC7OE:3cEKtxLDPnNHjg4FMU0KMrnubmiP/lT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_197d8ac3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b"
    family = "unknown"
    file_name = "w32"
    file_type = "exe"
    first_seen = "2026-12-17 02:02:12"
  condition:
    hash.sha256(0, filesize) == "197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b"
}
```

### Sample 38: `d2a442be9df41be2`

| Field | Value |
|---|---|
| SHA-256 | `d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80` |
| Family label | `unknown` |
| File name | `servd.ps1` |
| File type | `ps1` |
| First seen | `2026-12-17 02:02:05` |
| Reporter | `boredchilada2` |
| Tags | `downloader, nemesiis, paladin-loader, powershell, ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `700d2485c0adcebf24c4eb0969e7436d` |
| SHA-1 | `3c21ddaa5081b88821112081923d4f61cca1e0a9` |
| SHA-256 | `d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80` |
| SHA3-384 | `e2c9aa98f6656d1fbf8f84f21b99321f56240f7ca2c5d11069199862f12ec8a5720f729b3d8f7204810649b80a760e17` |
| TLSH | `T1E5E0F88A086C00023382160981F68BCDA006C428860F2BB68E32AB8334ECCA8AB0C118` |
| SSDEEP | `6:Q+eGgFeVEMJs3GLsiqygmCVKdpsAaF5zkRKTqMKY7DPD46g5GnbxXfMKREGWzmX0:R6Fe+MGcsDyg1Vw9O5zkAv74t58bN0Ka` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_d2a442be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80"
    family = "unknown"
    file_name = "servd.ps1"
    file_type = "ps1"
    first_seen = "2026-12-17 02:02:05"
  condition:
    hash.sha256(0, filesize) == "d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80"
}
```

### Sample 39: `ddaf9f4664713b27`

| Field | Value |
|---|---|
| SHA-256 | `ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf` |
| Family label | `unknown` |
| File name | `wdcore.dll` |
| File type | `exe` |
| First seen | `2026-12-17 02:01:58` |
| Reporter | `boredchilada2` |
| Tags | `dll, etherhiding, exe, go, nemesiis, paladin-loader, rat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `addd565854e0b71323fe42d52f68178c` |
| SHA-1 | `dc49aa142c3f9154814981b4f3fbf91ddc087e72` |
| SHA-256 | `ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf` |
| SHA3-384 | `8a90d283c8067abe9b126e13b4e5ac8ad81469a22806033475098301fa97742ede0e4fefe5691d33289a6ee83aa95cf1` |
| IMPHASH | `eecdf8d3920be4d1186418ecd7b8adc8` |
| TLSH | `T12D964A17ECA918A4C0AFD630CA6695237A31BC495B3123D71F54F7246F73BD0AABA344` |
| SSDEEP | `98304:K11kQci5tcXIbG/rzrEyzN3vK3hyCDSiP:AD56Ia/rsENi` |
| ICON-DHASH | `8e3369cccc69338c` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_ddaf9f46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"
    family = "unknown"
    file_name = "wdcore.dll"
    file_type = "exe"
    first_seen = "2026-12-17 02:01:58"
  condition:
    hash.sha256(0, filesize) == "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"
}
```

### Sample 40: `6a47ec2760e8984b`

| Field | Value |
|---|---|
| SHA-256 | `6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1` |
| Family label | `unknown` |
| File name | `Svc.exe` |
| File type | `exe` |
| First seen | `2026-12-17 02:01:46` |
| Reporter | `boredchilada2` |
| Tags | `etherhiding, exe, go, nemesiis, paladin-loader, rat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13c49a16e9f21b9e28f60c96210bbc28` |
| SHA-1 | `5a1d3049004548afae521ee8ee30e4d9d5747906` |
| SHA-256 | `6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1` |
| SHA3-384 | `972d40687d656f6764f12b8c72d9da2100d93046267f0260ea28f0287aba7dfce2287711a9f4147bd2a24c2ae896517d` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T18E863853ECA558E5C0ADE2308A72A5137B717C898B2123D72B50F7342F72BD0AEB9754` |
| SSDEEP | `49152:MK86vEs0j+8+iRWrTKgH/9I9eRYegUmHoT99018lkus2C9bnUFcRGShlujzaugi1:MLubPKgHrgL2SUGRGStguqVdeE` |
| ICON-DHASH | `8086d44d68b2158a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_6a47ec27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"
    family = "unknown"
    file_name = "Svc.exe"
    file_type = "exe"
    first_seen = "2026-12-17 02:01:46"
  condition:
    hash.sha256(0, filesize) == "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"
}
```

### Sample 41: `2cd36646cfdd0362`

| Field | Value |
|---|---|
| SHA-256 | `2cd36646cfdd0362dc88a6b867415d9767c7d9ec30b00fbaefc0d257f07cb22e` |
| Family label | `unknown` |
| File name | `FACEIT_Installer64.exe` |
| File type | `exe` |
| First seen | `2026-12-17 01:57:07` |
| Reporter | `Parper` |
| Tags | `berserk, exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78b7fd7761b9e2b5637e554e858f4836` |
| SHA-1 | `f512b45625de5e193888a6e35039f2eb699a73e4` |
| SHA-256 | `2cd36646cfdd0362dc88a6b867415d9767c7d9ec30b00fbaefc0d257f07cb22e` |
| SHA3-384 | `34a64cebd457c1460f6411564d390d685dc463d105b34b93043435490b8ebb0fc50cf57d2af7c28622c5e9b0fbbf662f` |
| IMPHASH | `2057790ae7855765d51bdc4142e62f9c` |
| TLSH | `T177483315A2845A78D741A139D70CD033E3367CC65EE0A39B87E07D6B3E631A17239EE6` |
| SSDEEP | `3145728:MqVSJG/WleF5ztpa6P9+VN/5hHLeEaTv3AS2fbfnGTs:MqUG/eKFtpa6PsVN/feEarP2fTnH` |
| ICON-DHASH | `30e88ea2b2cce8b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_2cd36646
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cd36646cfdd0362dc88a6b867415d9767c7d9ec30b00fbaefc0d257f07cb22e"
    family = "unknown"
    file_name = "FACEIT_Installer64.exe"
    file_type = "exe"
    first_seen = "2026-12-17 01:57:07"
  condition:
    hash.sha256(0, filesize) == "2cd36646cfdd0362dc88a6b867415d9767c7d9ec30b00fbaefc0d257f07cb22e"
}
```

### Sample 42: `08a1dd3966cbb1b5`

| Field | Value |
|---|---|
| SHA-256 | `08a1dd3966cbb1b53c3b98f0a5b8e4653803e1b26d24dc0a9e329b1c34f3f41e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:57:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `116d5eb7728f641cbad4ae0c18fbbc07` |
| SHA-1 | `e0ad7dbc24f8850d0c3d19906c057c7b5d05b9f2` |
| SHA-256 | `08a1dd3966cbb1b53c3b98f0a5b8e4653803e1b26d24dc0a9e329b1c34f3f41e` |
| SHA3-384 | `82e1ee18f88ef64167ad33723a2087020858b86f65a426c53eef5b0014588e537a34977cdf875f779c316fcb8499ca27` |
| TLSH | `T1AD556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSi:SDjxB4m5n8XlaPWi+d+a4TjxQP4Q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_042_08a1dd39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08a1dd3966cbb1b53c3b98f0a5b8e4653803e1b26d24dc0a9e329b1c34f3f41e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:57:04"
  condition:
    hash.sha256(0, filesize) == "08a1dd3966cbb1b53c3b98f0a5b8e4653803e1b26d24dc0a9e329b1c34f3f41e"
}
```

### Sample 43: `3da49df09c84618d`

| Field | Value |
|---|---|
| SHA-256 | `3da49df09c84618dac46063b4a1f0188a71469c41a03d1d710ed7ce8faad4a60` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-17 01:55:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72396ec8af2d1b48b8e05672544fbb96` |
| SHA-1 | `723a65acea341668cc34688a9aa56a33e34e4db4` |
| SHA-256 | `3da49df09c84618dac46063b4a1f0188a71469c41a03d1d710ed7ce8faad4a60` |
| SHA3-384 | `7e2fb5c468885e833ceefe95b82c592cec8adc0959ff17831683db72852ba37109a7ac07f3a4a097fdc69a8f1f3fc6f6` |
| TLSH | `T1B4661797B8D24952C4E83677B8BE81C433635EBA9B8716176D04FA383EBE1D90E34714` |
| TELFHASH | `t11ae0d8669f1d33cc6be04a61468c02798ed93afc1390abacce5e665a09528ce74a9019` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:W089//xKJAehHT9dm0aDh+z+IlQLDjTqT/LV4KOKJgBpEg5E2:Z89//IPJ/mv1+XKXe4KOLE2` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_043_3da49df0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3da49df09c84618dac46063b4a1f0188a71469c41a03d1d710ed7ce8faad4a60"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-17 01:55:22"
  condition:
    hash.sha256(0, filesize) == "3da49df09c84618dac46063b4a1f0188a71469c41a03d1d710ed7ce8faad4a60"
}
```

### Sample 44: `57fa937d0d77695f`

| Field | Value |
|---|---|
| SHA-256 | `57fa937d0d77695ff4c35e87bfe7501ee21e2b2bdc2f72f5399448d3a6d39b10` |
| Family label | `DDoSAgent` |
| File name | `bot_mips` |
| File type | `elf` |
| First seen | `2026-12-17 01:54:07` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `917d218c11aca78db01bca346bf12e14` |
| SHA-1 | `c9dbe99aa55ced961e35fbd033be5b91e190c0d4` |
| SHA-256 | `57fa937d0d77695ff4c35e87bfe7501ee21e2b2bdc2f72f5399448d3a6d39b10` |
| SHA3-384 | `4082546ef7d8fc68de0845c1f04f7a84ca924c9f0a41b1ccbf21d9f94f781ab2cf00a877f65d520420cd8f009d9b534a` |
| TLSH | `T1A64608136E28E70FC668113419B6CED42B791C8642D6A517B3A2F319E9F20BC596FCF1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:3iMuysSX8UpFrOJzP48Vf9iBPycMpQSMtg6/ULOPSzJqq0JEbbKgIItb4mfZXHXg:wowT79wejun/` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_044_57fa937d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57fa937d0d77695ff4c35e87bfe7501ee21e2b2bdc2f72f5399448d3a6d39b10"
    family = "DDoSAgent"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-17 01:54:07"
  condition:
    hash.sha256(0, filesize) == "57fa937d0d77695ff4c35e87bfe7501ee21e2b2bdc2f72f5399448d3a6d39b10"
}
```

### Sample 45: `070cda0808867480`

| Field | Value |
|---|---|
| SHA-256 | `070cda080886748024039c883252ec0b4faa33bc938e78ef8614519879b2c934` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-17 01:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `094669a5657bdddfd339c4206833e113` |
| SHA-1 | `d144c1655edce22a9e877606716667b96ab531b8` |
| SHA-256 | `070cda080886748024039c883252ec0b4faa33bc938e78ef8614519879b2c934` |
| SHA3-384 | `0b834d844904a3568d1ecd74b9cdb6b3b9f398768e16121aa6d210c17082e907bb15c9c5fb96d75f8cc169db4642211a` |
| TLSH | `T19695337583245BF71B1F25FA25AB485819A121CEC3A80808E8EF64E5EC45D3F1BEF725` |
| TELFHASH | `t1a09002b0d68a81c1a10355d1d98323174552483967945804a097879260915739200429` |
| SSDEEP | `24576:dXlHQ8slfK6DS9bso+SoIlM9Z8pVWS3EfOrajJuk9qnM5ioMXlYfPbIHdLmp8+OQ:dXlHQfnGHCHFVfyWuk9qM5in+jqdAltd` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_045_070cda08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "070cda080886748024039c883252ec0b4faa33bc938e78ef8614519879b2c934"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-17 01:54:04"
  condition:
    hash.sha256(0, filesize) == "070cda080886748024039c883252ec0b4faa33bc938e78ef8614519879b2c934"
}
```

### Sample 46: `8bead50fabce5a79`

| Field | Value |
|---|---|
| SHA-256 | `8bead50fabce5a790a76f1c4017056367df0a321493d37f923656471e50213f8` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:53:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d83d1e60a781e8e7bae213f6a933cdec` |
| SHA-1 | `8a0b9abbf88dbcf222e0f9eeb94ddaf536056db9` |
| SHA-256 | `8bead50fabce5a790a76f1c4017056367df0a321493d37f923656471e50213f8` |
| SHA3-384 | `cde679ee32c5be9b87382add981cd37ddeaae902fea6ed46a6c9904ea9184d2d63179a8bfcd7f2ec52d5c14d389e30e6` |
| TLSH | `T162556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSO:SDjxB4m5n8XlaPWi+d+a4TjxQP4s` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_046_8bead50f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bead50fabce5a790a76f1c4017056367df0a321493d37f923656471e50213f8"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:53:04"
  condition:
    hash.sha256(0, filesize) == "8bead50fabce5a790a76f1c4017056367df0a321493d37f923656471e50213f8"
}
```

### Sample 47: `a62a452e80d9aea7`

| Field | Value |
|---|---|
| SHA-256 | `a62a452e80d9aea7a2fcf7fb99ab8d1bc71799d796fce84ecfed315d693cb324` |
| Family label | `unknown` |
| File name | `gaytav74.exe` |
| File type | `exe` |
| First seen | `2026-12-17 01:52:34` |
| Reporter | `iamaachum` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cae67b137073b90756fcaadcd483c410` |
| SHA-1 | `e7875de3d715485c4572716a7743a6943b0840af` |
| SHA-256 | `a62a452e80d9aea7a2fcf7fb99ab8d1bc71799d796fce84ecfed315d693cb324` |
| SHA3-384 | `2f158f3a71319155ffcea4d6c7fc00d98d8852d2bc230b727ac37bf6a4cdd195e7f482677e5b7bc23232823d448ec2a2` |
| TLSH | `T11FB523A0A2A81F55C56980B3D074616B6775B35E4B1493FBDB07E6E83C9B023CE4B363` |
| SSDEEP | `24576:vzPKP+hYwQasbZrJs0zpWjTBwU78diruPI4gmowXBQlZz5r69QR:vzE+hYwW9Jsw4xwUwkruuKQrrR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_a62a452e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a62a452e80d9aea7a2fcf7fb99ab8d1bc71799d796fce84ecfed315d693cb324"
    family = "unknown"
    file_name = "gaytav74.exe"
    file_type = "exe"
    first_seen = "2026-12-17 01:52:34"
  condition:
    hash.sha256(0, filesize) == "a62a452e80d9aea7a2fcf7fb99ab8d1bc71799d796fce84ecfed315d693cb324"
}
```

### Sample 48: `f79068659a7cc133`

| Field | Value |
|---|---|
| SHA-256 | `f79068659a7cc13397244f0008c2a0486b1ae42a7a0ccfff96eb2ed256730d00` |
| Family label | `DDoSAgent` |
| File name | `bot_mipsel` |
| File type | `elf` |
| First seen | `2026-12-17 01:50:10` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e660aecc00541035b462994b4a456ea4` |
| SHA-1 | `cd2506e27bba698fff41809f1776ec5f9cb26308` |
| SHA-256 | `f79068659a7cc13397244f0008c2a0486b1ae42a7a0ccfff96eb2ed256730d00` |
| SHA3-384 | `5d9703d89776ae941812e506c7d2122b956bb564a2b1e9743c46f0a0b1573353864683395293999077f2c8b9e6988f1f` |
| TLSH | `T13846E909BCC42BE6C02D5B7484EACA5622705E145BF14A3626A4FFADBC762747F07C9C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:RWnpG6mE9uK5ELS5eimp5SAZG0sPXHtBvF6:kJvfE` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_048_f7906865
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f79068659a7cc13397244f0008c2a0486b1ae42a7a0ccfff96eb2ed256730d00"
    family = "DDoSAgent"
    file_name = "bot_mipsel"
    file_type = "elf"
    first_seen = "2026-12-17 01:50:10"
  condition:
    hash.sha256(0, filesize) == "f79068659a7cc13397244f0008c2a0486b1ae42a7a0ccfff96eb2ed256730d00"
}
```

### Sample 49: `cb674309ab2f912a`

| Field | Value |
|---|---|
| SHA-256 | `cb674309ab2f912a3f32e2a31efcb5438563a6428f28a9b6129afb618866ca41` |
| Family label | `unknown` |
| File name | `bot_arm64` |
| File type | `elf` |
| First seen | `2026-12-17 01:50:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c3ec67c62dc02bbe27d52864965e611` |
| SHA-1 | `4c833e66227e73c2ac32c36de978928c52856727` |
| SHA-256 | `cb674309ab2f912a3f32e2a31efcb5438563a6428f28a9b6129afb618866ca41` |
| SHA3-384 | `36ddee78a6b0e7d8aeb34c92558403aee237ee0fd28410db497909e67f2a3d07b8b01cd3098607d9421a07410ffcf281` |
| TLSH | `T16C366B98FC1DB452E9C97AB42F2501D9B239FC499F41C3237614F7ADA9F23648F22660` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:+Xx9eh+UbkOlDx9JMP+bXrl8jvgvqgJ8D5EMmy3X+Iz:Ax9GpDxS+b7l8jvgvqgJaEs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_cb674309
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb674309ab2f912a3f32e2a31efcb5438563a6428f28a9b6129afb618866ca41"
    family = "unknown"
    file_name = "bot_arm64"
    file_type = "elf"
    first_seen = "2026-12-17 01:50:06"
  condition:
    hash.sha256(0, filesize) == "cb674309ab2f912a3f32e2a31efcb5438563a6428f28a9b6129afb618866ca41"
}
```

### Sample 50: `db9a44d3af933bcb`

| Field | Value |
|---|---|
| SHA-256 | `db9a44d3af933bcb6127bbd3ce92b2d6088ede95459ff82e82babd6ffc707578` |
| Family label | `unknown` |
| File name | `k` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:53` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fad93cdf6198f734301a0541b2c18daa` |
| SHA-1 | `a7b6def728c38ca25bc0664c232b67df4447524a` |
| SHA-256 | `db9a44d3af933bcb6127bbd3ce92b2d6088ede95459ff82e82babd6ffc707578` |
| SHA3-384 | `50c6b1905821c2269af2aae7a4ffdd5dbdde94d81839bbc4323558879a6bbc735fa527329de37eac13efa61aa0146440` |
| TLSH | `T18553F891BE81D951C5D939FAFA1E82C8334307ACC3DE3206AE01EE3565DF9594A3EE41` |
| TELFHASH | `t16e3133bbdbf41eac47e4835082ca652adfe8355e070119a6ca4c134fde82682f11d802` |
| SSDEEP | `1536:c6OOwOrNjsHHJests6Yzh6OQRUtHA0J8ECLGxEuz5AWS1Ltov7Tr7:45mUel97NHIECLG1NADf27X7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_db9a44d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db9a44d3af933bcb6127bbd3ce92b2d6088ede95459ff82e82babd6ffc707578"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:53"
  condition:
    hash.sha256(0, filesize) == "db9a44d3af933bcb6127bbd3ce92b2d6088ede95459ff82e82babd6ffc707578"
}
```

### Sample 51: `8b1305558fedf046`

| Field | Value |
|---|---|
| SHA-256 | `8b1305558fedf0463119240bc616127d9cbaf3ce6eff3a8fb8bde9e8a93bed8e` |
| Family label | `unknown` |
| File name | `k` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:52` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `97df11a545b9e9f7995e57d094d03613` |
| SHA-1 | `8dfa90bc74426f91308e5c24a5452c9c70911190` |
| SHA-256 | `8b1305558fedf0463119240bc616127d9cbaf3ce6eff3a8fb8bde9e8a93bed8e` |
| SHA3-384 | `5272930b751c00e0b636135911dbc5946c59516578bd4be09595f1b0460cc3a6ff2b57f8fad44c1f661d31baa27839bb` |
| TLSH | `T104533903F9F244A8C495C238470A9B2AEB71BC4A532077DF67C87AB43E79B906F59750` |
| TELFHASH | `t1cb11254fa79c59085ee2918118843d1339ab14c287446c4762accb52163eff338e1a39` |
| SSDEEP | `1536:pGSZrNhy6Jk539OCQ0SkicF0vBQPpsgzQ3DnSKjI6IsAYI8tsqcTZss9pXa2a:sSK6SJ9Y0Hi00vSBsgczne652` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_8b130555
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b1305558fedf0463119240bc616127d9cbaf3ce6eff3a8fb8bde9e8a93bed8e"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:52"
  condition:
    hash.sha256(0, filesize) == "8b1305558fedf0463119240bc616127d9cbaf3ce6eff3a8fb8bde9e8a93bed8e"
}
```

### Sample 52: `6e117567e4a47812`

| Field | Value |
|---|---|
| SHA-256 | `6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1` |
| Family label | `unknown` |
| File name | `k` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:48` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `704fef1c26a51f8d632ad26b9bd9b160` |
| SHA-1 | `89af2924a61e781a4f15e6bcbc0a5f4aee474814` |
| SHA-256 | `6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1` |
| SHA3-384 | `44ad94fac9958c7d5c021eddeaf5a9eaf2518b139e8a9b22f3adca4201c63220cdfb58b9e9707c15dbb4665704ea0a64` |
| TLSH | `T1EE732A10A7081D7BC4BB9DB4447B0324BB855B8712E588160829FA435BB17736B8BEFF` |
| SSDEEP | `1536:trTbNYwDSLzYNN7VFGFLkN1r9m7Xxz9IWnve7LbqhvvdcESx8nLIU2Eon:xTbNRN5skIz952KuESxQxg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_6e117567
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:48"
  condition:
    hash.sha256(0, filesize) == "6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1"
}
```

### Sample 53: `afc89cbb3fceec22`

| Field | Value |
|---|---|
| SHA-256 | `afc89cbb3fceec22e2f1ee21691e5fd9e0ac393b580fa669fcf6f7c84eca2ff9` |
| Family label | `unknown` |
| File name | `k` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:46` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35d81aaa2ffd5fdd7fab5242687fc8ad` |
| SHA-1 | `507d26b6f163f257ffb0850e6e21080eef3e3205` |
| SHA-256 | `afc89cbb3fceec22e2f1ee21691e5fd9e0ac393b580fa669fcf6f7c84eca2ff9` |
| SHA3-384 | `a288beb5a5b9e111b348bac7abb6c6fbce0738bb6528d62b5701f93634e17e3d8c563c60e917b13fda61b55504e18d67` |
| TLSH | `T19873E8AABD42D911C5D539BBF91E81C833830BACC3DE3102AD01DB2535DFA994E7E652` |
| SSDEEP | `1536:JUAeWrNjrnW/g3QQOOyjx7BOkkyQy+dktijvfboh+6+I0wbyg7:LBhnWAhOHOjyUvfM9+L6yg7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_afc89cbb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afc89cbb3fceec22e2f1ee21691e5fd9e0ac393b580fa669fcf6f7c84eca2ff9"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:46"
  condition:
    hash.sha256(0, filesize) == "afc89cbb3fceec22e2f1ee21691e5fd9e0ac393b580fa669fcf6f7c84eca2ff9"
}
```

### Sample 54: `140596a73fb39775`

| Field | Value |
|---|---|
| SHA-256 | `140596a73fb397752bbfd8fac8c72d299239bab652e5e0f3583474ffeaf8fba9` |
| Family label | `unknown` |
| File name | `k` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:42` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a68cae56e962e1ccd3b139acd037fba8` |
| SHA-1 | `e4a9840b9f3954b5b3a68854ff3b3773a666f82b` |
| SHA-256 | `140596a73fb397752bbfd8fac8c72d299239bab652e5e0f3583474ffeaf8fba9` |
| SHA3-384 | `d8f44bce4fd5541945452050511a4729e65094a66ac7369c762128e664d067b51e42c417439ad22d32e3d6eff46b4674` |
| TLSH | `T13B73F9AABD42D911C5D539BBF91E91C833830BACC3DE3102AD02DB2535DF9994E3E652` |
| SSDEEP | `1536:3lG/rNjrnW/g3QQ8CyOkw7BOWkuUyKdo10XvTn8h+a+uS4bog7:VwhnWAhI/6OduOvTEF+riog7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_140596a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "140596a73fb397752bbfd8fac8c72d299239bab652e5e0f3583474ffeaf8fba9"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:42"
  condition:
    hash.sha256(0, filesize) == "140596a73fb397752bbfd8fac8c72d299239bab652e5e0f3583474ffeaf8fba9"
}
```

### Sample 55: `228c62bfce889373`

| Field | Value |
|---|---|
| SHA-256 | `228c62bfce88937314a864c6e6044bd61e421fb87daf1901de355317aa7d764c` |
| Family label | `unknown` |
| File name | `k` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:40` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78e6da254166a96610ca3a107a60eeab` |
| SHA-1 | `679c347534f851b5ac309c03861eee3f34931fb8` |
| SHA-256 | `228c62bfce88937314a864c6e6044bd61e421fb87daf1901de355317aa7d764c` |
| SHA3-384 | `1a211bed0716e2dd09e1cc74803ee9aed97844a314de08f1f038548e3f16495cd4daa28dc47d72bcf4225276c549add3` |
| TLSH | `T161536C01F6D5C7F1F99350B6406AD325EF309E2D1611CADBFBC67A7098A26028EE716C` |
| TELFHASH | `t10301bd3bcb504f89abe68708a0d70c4a38ea62402e8714d1d108132b5f879c2e05d013` |
| SSDEEP | `1536:Q+wWyrNxD5THofO+PN8/2Cl1VcCgM5Pcw5Z:6dfD5THoj5gjcO5PxZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_228c62bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "228c62bfce88937314a864c6e6044bd61e421fb87daf1901de355317aa7d764c"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:40"
  condition:
    hash.sha256(0, filesize) == "228c62bfce88937314a864c6e6044bd61e421fb87daf1901de355317aa7d764c"
}
```

### Sample 56: `51f8d367d4089d08`

| Field | Value |
|---|---|
| SHA-256 | `51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-17 01:49:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d095b6c5a58bcc7213053df0893cb0f3` |
| SHA-1 | `bad1348f2587c3bc78a7e59e5668acc7de6bdd43` |
| SHA-256 | `51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d` |
| SHA3-384 | `8890af0a082a02b482ee56f2d2b0d810d05d106a57034b9575d6153662408e7c3a15c312f63584a382ad00ab92b230f2` |
| TLSH | `T19BC33906B30C0947E1673EF43B3B27D093EF9A8121E4F640255FBA8991B6E32558ADDD` |
| SSDEEP | `1536:DTbVoWA12Jx61z0L9nQCsPsd++FDKDjtvAiPw6J7ON4gfj2f+8qNga6h:fR5AMJx60L6jsw+K2iDa6h` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_51f8d367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:04"
  condition:
    hash.sha256(0, filesize) == "51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d"
}
```

### Sample 57: `20dff67fb993bb55`

| Field | Value |
|---|---|
| SHA-256 | `20dff67fb993bb554d00af940b04d14067c120f0e3872cc140429b94f7a4d57d` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-17 01:45:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ad2e4ee53386f6771944abb97c387f4` |
| SHA-1 | `f6aac953bbf120962ec122e632edc8af3a0d4a7a` |
| SHA-256 | `20dff67fb993bb554d00af940b04d14067c120f0e3872cc140429b94f7a4d57d` |
| SHA3-384 | `e5080948258ff135650bf41036ce53f2f5bd00a3d41765610843c79dd3d8be87436832697b1a5d752c40bd74cfd4965d` |
| TLSH | `T16F660797B9D24992C4E43677B8BE81C433630EB98B8B56566D05FE383EBE1D90E34314` |
| TELFHASH | `t1c3d05e478f4c63dca7d254a0844c42289ec53efc4250bb988e5d62890e0aac63097050` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:3yiBKHjIRwFtqsnhdrxgWKdWGfUiEjg2Bw2bYdtHkUEg5EF:CiEjUShd1hYUiEjxbYdjEF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_057_20dff67f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20dff67fb993bb554d00af940b04d14067c120f0e3872cc140429b94f7a4d57d"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-17 01:45:27"
  condition:
    hash.sha256(0, filesize) == "20dff67fb993bb554d00af940b04d14067c120f0e3872cc140429b94f7a4d57d"
}
```

### Sample 58: `8bde9b511abcece5`

| Field | Value |
|---|---|
| SHA-256 | `8bde9b511abcece5b8599f456ee698014924fdb46937dd972539d05a88a9f955` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-17 01:45:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9257676f34fc317c74069c5c74f2934a` |
| SHA-1 | `43619c15eda274f44103614800dd5d25bf0723fa` |
| SHA-256 | `8bde9b511abcece5b8599f456ee698014924fdb46937dd972539d05a88a9f955` |
| SHA3-384 | `80c344796d00a970f72b0f6e5fe146dd33a09b0aacb5bb3559aef2259e9142f275d4719abc58c48b4fffd3833c9a1f28` |
| TLSH | `T1989533539C1755E3FA918CF87C9FAED6C1139BAD78C46ACE8388601E75C84088A785F7` |
| SSDEEP | `49152:P5fcTqB4Jkwxov/geM+BLZ2FMjMJlfBYOFLAEtEO9:xgDVw/gHkt2FM0BxkEtB` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_058_8bde9b51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bde9b511abcece5b8599f456ee698014924fdb46937dd972539d05a88a9f955"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-17 01:45:05"
  condition:
    hash.sha256(0, filesize) == "8bde9b511abcece5b8599f456ee698014924fdb46937dd972539d05a88a9f955"
}
```

### Sample 59: `c7033dd96f1657ef`

| Field | Value |
|---|---|
| SHA-256 | `c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c` |
| Family label | `Mirai` |
| File name | `kla.sh` |
| File type | `sh` |
| First seen | `2026-12-17 01:43:05` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c382065241a5126a3e15d5866ce34d7f` |
| SHA-1 | `c95fc79e3179813ab6d4c45a784d0c9260f2456f` |
| SHA-256 | `c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c` |
| SHA3-384 | `00ed91e7d6710bd80752ce8db881eb0289d8472c84bb36df00f2f077907544bc1e9aaaba199cb11d79e6bfb3c0b66f41` |
| TLSH | `T159813FD3F892073376CA987E5B9724852A42241B1539BC14344FF8313F69AA4E9F427A` |
| SSDEEP | `96:Xu2EnzuEtERS1rR8p5T+YBSTVgLZG9bdRT6hI:ebuEiY45C4STVgLZG5dd6hI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_c7033dd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c"
    family = "Mirai"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-17 01:43:05"
  condition:
    hash.sha256(0, filesize) == "c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c"
}
```

### Sample 60: `0070ccbd2980765b`

| Field | Value |
|---|---|
| SHA-256 | `0070ccbd2980765bb0fa5505029210a1439d918a3ff081f8979b3e953603d665` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-17 01:42:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33fbe2db834a1c9cc9d09dd64a17c78e` |
| SHA-1 | `8157ed2fecc61be1e5f313b38f89b094c5817fa3` |
| SHA-256 | `0070ccbd2980765bb0fa5505029210a1439d918a3ff081f8979b3e953603d665` |
| SHA3-384 | `972cf51586a9793b5a03b1d8446a8e66bfaf3878f694c191800e88282bad88983970080c908f85dbe1648c64222c7b99` |
| TLSH | `T17B664B42FA096FD5C92449338AB34EA127726D586B318752D744F2BFACB33460F56F88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:sy8Q/HifP91967+XLzfCmO3uUwxooAOt4GLRnvRC6T1+U5ceJE35Ej:HJ/HifPD9W+7zfCmO3uUwxF0r9Ej` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_060_0070ccbd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0070ccbd2980765bb0fa5505029210a1439d918a3ff081f8979b3e953603d665"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-17 01:42:20"
  condition:
    hash.sha256(0, filesize) == "0070ccbd2980765bb0fa5505029210a1439d918a3ff081f8979b3e953603d665"
}
```

### Sample 61: `5b56ba3080972c5d`

| Field | Value |
|---|---|
| SHA-256 | `5b56ba3080972c5d3227aafed771194be8b388b9986e21539aba1085d4fa51c3` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-17 01:42:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bed6d48c13e72d2f89cca51c40267358` |
| SHA-1 | `e584e73e305aea01a444ddadec0dcab8cd1b5d07` |
| SHA-256 | `5b56ba3080972c5d3227aafed771194be8b388b9986e21539aba1085d4fa51c3` |
| SHA3-384 | `daadd644685322c09e57561d649d8bef1670c445df9373be33b0c84e7a61012f2882f8901d95eac9ecaa8a8a852a66f5` |
| TLSH | `T10D953372FA33A69BCFF5297764DEC510D874EC0D2A049323CA8512589F62F66CD8CB19` |
| SSDEEP | `49152:Axnhoa2G3lX1KDFdsMsL5uJbsxUXOWZwqZZR1mm0eqmkvsYM:AxnObG3vKI5uJbQUXceCmk/M` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_061_5b56ba30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b56ba3080972c5d3227aafed771194be8b388b9986e21539aba1085d4fa51c3"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-17 01:42:04"
  condition:
    hash.sha256(0, filesize) == "5b56ba3080972c5d3227aafed771194be8b388b9986e21539aba1085d4fa51c3"
}
```

### Sample 62: `5520eed86b898406`

| Field | Value |
|---|---|
| SHA-256 | `5520eed86b898406e51945f52324f31c70f6ed80229384991e1b1939ceba80cb` |
| Family label | `unknown` |
| File name | `atomic.ppc64` |
| File type | `elf` |
| First seen | `2026-12-17 01:41:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec4768af7980f3fc45261a2b344cc00f` |
| SHA-1 | `6032a829344ed6020a35617e6305d4d4401b8f35` |
| SHA-256 | `5520eed86b898406e51945f52324f31c70f6ed80229384991e1b1939ceba80cb` |
| SHA3-384 | `23d76869159305b352879c45d0cc2eb68e52bb21d5ffbdb2f914f2e94ef62582bd8f9f286d433dea70bfd146e90b07de` |
| TLSH | `T1D5D35C8333402C13CB86B935895F5D23E72736CA57A0DBA56740A24EBDBA327D3167D8` |
| SSDEEP | `1536:trdn5LWO5vc7jOFtkZJ4N2l/4ybd6O6Qe/3p4zV/esa6Qa41PMpj7v20:xd5D52otMkcwvBZ4hesQh1017vz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_5520eed8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5520eed86b898406e51945f52324f31c70f6ed80229384991e1b1939ceba80cb"
    family = "unknown"
    file_name = "atomic.ppc64"
    file_type = "elf"
    first_seen = "2026-12-17 01:41:09"
  condition:
    hash.sha256(0, filesize) == "5520eed86b898406e51945f52324f31c70f6ed80229384991e1b1939ceba80cb"
}
```

### Sample 63: `58ddc2b303fc9e44`

| Field | Value |
|---|---|
| SHA-256 | `58ddc2b303fc9e44817e521145d8cb2c97963c0b7aa8d7e73cbb147a9cfb93eb` |
| Family label | `VisionBot` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-17 01:41:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad601a47d020223f5a2c84a9e55f011b` |
| SHA-1 | `6fc4998bd2abc9cab9676943d39bfa999314d138` |
| SHA-256 | `58ddc2b303fc9e44817e521145d8cb2c97963c0b7aa8d7e73cbb147a9cfb93eb` |
| SHA3-384 | `77dc73b2392ce7fc949fa52236c9ec59d2efedd995592bdffe9b97877a285fc050f5954d55f36dbfbd93742fb681da3e` |
| TLSH | `T1947607C1A991D24AC63D6D31EFE6EFDCE22B2E315CC85A4AC9D8F73E1CB214484B5560` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ykeJZ3l5kRBzVIYi5b+x/VqDAn3f+sZZdbUk8Blx30EBmJvgDa7w8aVp5rQjG/H/:JeJNl5kRB5In5b+ZPpvGa8VTd/nDjEO` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_063_58ddc2b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58ddc2b303fc9e44817e521145d8cb2c97963c0b7aa8d7e73cbb147a9cfb93eb"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-17 01:41:04"
  condition:
    hash.sha256(0, filesize) == "58ddc2b303fc9e44817e521145d8cb2c97963c0b7aa8d7e73cbb147a9cfb93eb"
}
```

### Sample 64: `f6645983701eb10e`

| Field | Value |
|---|---|
| SHA-256 | `f6645983701eb10ee7b4b322011fd53b98dd550fd14ed85fdc0d8af54f34afe5` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:40:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0e8a151a960ed1b54fc21288ccd8ea2` |
| SHA-1 | `2148a386750b3544ac236671ef5e6375c3c5c528` |
| SHA-256 | `f6645983701eb10ee7b4b322011fd53b98dd550fd14ed85fdc0d8af54f34afe5` |
| SHA3-384 | `973f6ba7afa485d53a1a928f4df384f7545112cfec65032e6331de8906587e37ba47e546cf4fcdc8c98686f45d856bab` |
| TLSH | `T1D1556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS7:SDjxB4m5n8XlaPWi+d+a4TjxQP4h` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_064_f6645983
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6645983701eb10ee7b4b322011fd53b98dd550fd14ed85fdc0d8af54f34afe5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:14"
  condition:
    hash.sha256(0, filesize) == "f6645983701eb10ee7b4b322011fd53b98dd550fd14ed85fdc0d8af54f34afe5"
}
```

### Sample 65: `bbdc8b19929902df`

| Field | Value |
|---|---|
| SHA-256 | `bbdc8b19929902dfc814a62375b8dd6ad5ac5b7f7b576ec01cebc60a21727ac6` |
| Family label | `VisionBot` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-17 01:40:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e48d90511fc24c3a0c9b93e9e84bc960` |
| SHA-1 | `163e0bb333f6c2443b2c101521fc8dca16bf3b45` |
| SHA-256 | `bbdc8b19929902dfc814a62375b8dd6ad5ac5b7f7b576ec01cebc60a21727ac6` |
| SHA3-384 | `97a50ec342c8ad5dd8f1783c4c4149e983a410edb543272d2f11fc4c0a0250772e48785af814b519eacc807975912ae3` |
| TLSH | `T14A7618137B6CEB0EC62421341DB1DAE827691C4945D79527B385F319EAF20BC8A6ECF1` |
| TELFHASH | `t185a0022346b5544da6680ab46d2cf3056bf0ed32d4780c1cbf191ecb515c414227e47a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Mt0+lrU20cWn8gdqRKGMbs/2q7hMj5n1dbVOSSgHDljj8/U4vsA9HHEt5Ey:PGO15SPM4z9nEjEy` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_065_bbdc8b19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbdc8b19929902dfc814a62375b8dd6ad5ac5b7f7b576ec01cebc60a21727ac6"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:11"
  condition:
    hash.sha256(0, filesize) == "bbdc8b19929902dfc814a62375b8dd6ad5ac5b7f7b576ec01cebc60a21727ac6"
}
```

### Sample 66: `661a283ade588de7`

| Field | Value |
|---|---|
| SHA-256 | `661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556` |
| Family label | `Mirai` |
| File name | `t2` |
| File type | `elf` |
| First seen | `2026-12-17 01:40:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a811d0ecff95e1a0591e111bd4a4124e` |
| SHA-1 | `680fdbaedd7763d88fcfeef62d93368f12980647` |
| SHA-256 | `661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556` |
| SHA3-384 | `62710e1a61e390fc3efc6f79af7bbb56b214b820e3826f77fcd99f89372be39cf2626ab8c6deba3dda2c965204e98a8c` |
| TLSH | `T17EF48D2BB2B2B17CD11BC03047DBCAB25531F47526222D7B26C4DA353E66DE1276DB22` |
| TELFHASH | `t12b91287008f924b0b6e7d801b312f1b99e3519f592ec3ab42735ad94efd5f811da2823` |
| SSDEEP | `12288:dvDMNghFYdmaYa674ud7HyA5WIx/3WTw/kaypMwRLHX:dQNg2FYawF/WTwRw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_661a283a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556"
    family = "Mirai"
    file_name = "t2"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:08"
  condition:
    hash.sha256(0, filesize) == "661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556"
}
```

### Sample 67: `712e2c8d26d78651`

| Field | Value |
|---|---|
| SHA-256 | `712e2c8d26d7865177ca6082a1971b05b7f6835cf934c4d65d2884387e040a0e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:40:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `476befca9c017f3f75ac072a390e1bff` |
| SHA-1 | `43bb4fad86fab2564b8447e79537d3a323f943d8` |
| SHA-256 | `712e2c8d26d7865177ca6082a1971b05b7f6835cf934c4d65d2884387e040a0e` |
| SHA3-384 | `8e4ecbf441dd237dfc6ccb0a41f644fe60da5239b565e5a951920a842fd3b29dfb1119fa12554b3300042566326225ff` |
| TLSH | `T1F0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS3:SDjxB4m5n8XlaPWi+d+a4TjxQP4t` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_067_712e2c8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "712e2c8d26d7865177ca6082a1971b05b7f6835cf934c4d65d2884387e040a0e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:05"
  condition:
    hash.sha256(0, filesize) == "712e2c8d26d7865177ca6082a1971b05b7f6835cf934c4d65d2884387e040a0e"
}
```

### Sample 68: `5ef26356dc93db3d`

| Field | Value |
|---|---|
| SHA-256 | `5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e` |
| Family label | `Mirai` |
| File name | `arm` |
| File type | `elf` |
| First seen | `2026-12-17 01:38:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a515fe89182829c713489c6e76a43264` |
| SHA-1 | `1f1999fa9c7da7c8f1bee72ae7e13912d151e669` |
| SHA-256 | `5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e` |
| SHA3-384 | `593b6dd121b56319d7da470ccb521e44cb4f48273797890ebadd11a1649e7cbb3f8573a2a99c93c0aac69086bd024281` |
| TLSH | `T1CCC3F745FD519B23C6C261BBFB4E428D7B2A1768D3EE720399156F21378B85B0E3B142` |
| TELFHASH | `t125e0cd6952a41ac8e7e056d7a589031593b72178110142096b5d6f955127c836632433` |
| SSDEEP | `1536:6VwxanszdOASys8ADRCrk7XD80J2nhngUQcNhUTelkrwywPoEvt9xqe+kr5OQ/Xy:6Oe2dOGAMw/8e6ZvUAdDFVzz8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_5ef26356
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-17 01:38:03"
  condition:
    hash.sha256(0, filesize) == "5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e"
}
```

### Sample 69: `473407f4d440aa48`

| Field | Value |
|---|---|
| SHA-256 | `473407f4d440aa4835fc151fb2d60accd549540eaaf15efe15c7bc1f1b5ef799` |
| Family label | `VisionBot` |
| File name | `10` |
| File type | `elf` |
| First seen | `2026-12-17 01:35:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ccc9573393fcc03edf0fe38c4b0c5113` |
| SHA-1 | `e75f7314625062671368b8928d29b07b0f0b08cd` |
| SHA-256 | `473407f4d440aa4835fc151fb2d60accd549540eaaf15efe15c7bc1f1b5ef799` |
| SHA3-384 | `78eae0ee1e0f0784e97d2d1fe96c3eb443168cdb4615af31c01965d3537d690717b4279bc784813bc676006288d5b488` |
| TLSH | `T1E7760851AEC32B6BD2CC037545ED626A62543E444AA5072323B4E7EC3E7773CDF9A848` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:OEekRk14krXcGNOCbCju1w4RXQ/fV88Sf8uxYl5cYbHRIMMXEg5EM:OnzcGgUCju1w4RXpgRLKEM` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_069_473407f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "473407f4d440aa4835fc151fb2d60accd549540eaaf15efe15c7bc1f1b5ef799"
    family = "VisionBot"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-17 01:35:10"
  condition:
    hash.sha256(0, filesize) == "473407f4d440aa4835fc151fb2d60accd549540eaaf15efe15c7bc1f1b5ef799"
}
```

### Sample 70: `40948fefd84a2d38`

| Field | Value |
|---|---|
| SHA-256 | `40948fefd84a2d38de2fdc8b49d788b29a09739e5e736a3590ae3a35af23ef73` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:35:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d3c4534d509fa1c0dbe572dce5abf206` |
| SHA-1 | `652fdfdb502983f50f96e55badcc42b907de8d0e` |
| SHA-256 | `40948fefd84a2d38de2fdc8b49d788b29a09739e5e736a3590ae3a35af23ef73` |
| SHA3-384 | `062cf2b32b1ba745acc6c403f0f86d0bffc4b8853bd0cc6fa1b3dd476e3a371bc87241150abc3700cf337207f9013f9c` |
| TLSH | `T14D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSW:SDjxB4m5n8XlaPWi+d+a4TjxQP4k` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_070_40948fef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40948fefd84a2d38de2fdc8b49d788b29a09739e5e736a3590ae3a35af23ef73"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:35:07"
  condition:
    hash.sha256(0, filesize) == "40948fefd84a2d38de2fdc8b49d788b29a09739e5e736a3590ae3a35af23ef73"
}
```

### Sample 71: `565e950045097b26`

| Field | Value |
|---|---|
| SHA-256 | `565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07` |
| Family label | `Mirai` |
| File name | `t7` |
| File type | `elf` |
| First seen | `2026-12-17 01:35:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `507389ae47ef57a4f17b6185d2b23ef8` |
| SHA-1 | `cb2d37a1e97f15fff314b912ea22e403f379c7ab` |
| SHA-256 | `565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07` |
| SHA3-384 | `02389f69c4302384743d494a51e064b1c38fcd2666cd9a5cbc71a357bab485322ed3449001203e1777a391f28afad1f9` |
| TLSH | `T187D46B623B11DFA5E355D23009F3CB515AD631A20AE240D672BCD7187E2162E2D6FFE8` |
| TELFHASH | `t1d231751c0a3813f0b3255c5e16ddff77d66721df7a276d234e11e86aab649824e14c1c` |
| SSDEEP | `12288:NsBV88JofsST6roS7LI2x1ftx4XWGPG4/kPtigpkZPA98d:N6V8qST6roS3D4XWGO4sPtYAu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_565e9500
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07"
    family = "Mirai"
    file_name = "t7"
    file_type = "elf"
    first_seen = "2026-12-17 01:35:04"
  condition:
    hash.sha256(0, filesize) == "565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07"
}
```

### Sample 72: `d578200ba1169e3e`

| Field | Value |
|---|---|
| SHA-256 | `d578200ba1169e3eb261003e25538d867ae6e3a9feaabbcea6a1d72406428ffa` |
| Family label | `VisionBot` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-17 01:32:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dca92f0f3dccd5fb9c4e3ff81cba479` |
| SHA-1 | `0446ee9a37e0cb43b2dccd6016d7a611324e2cae` |
| SHA-256 | `d578200ba1169e3eb261003e25538d867ae6e3a9feaabbcea6a1d72406428ffa` |
| SHA3-384 | `b00ebe585c174af7c8111aa8e66ed74f778a8a3cb1c6e2062d782e58a69ef4972b2385067ab17182d88073aa2c63ae4a` |
| TLSH | `T1B9667C55FC1D74A2DAC876352B6653843238BC489F81C7272628BB7CA9F6758CF23670` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:AL8fXEUBRmPWKP6PJlq93cIt8fU7jAYCQEe:AKXEeY96ym87jAYCpe` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_072_d578200b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d578200ba1169e3eb261003e25538d867ae6e3a9feaabbcea6a1d72406428ffa"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:21"
  condition:
    hash.sha256(0, filesize) == "d578200ba1169e3eb261003e25538d867ae6e3a9feaabbcea6a1d72406428ffa"
}
```

### Sample 73: `ea7f0a3a198b8ce6`

| Field | Value |
|---|---|
| SHA-256 | `ea7f0a3a198b8ce6bbc85b6f78df300252fad763688851a5f38a95419f4b038e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:32:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0796159a76254f597e848fe64b6532ed` |
| SHA-1 | `8e908e9840c6a8b0bf238a6027c2e546346b1ff9` |
| SHA-256 | `ea7f0a3a198b8ce6bbc85b6f78df300252fad763688851a5f38a95419f4b038e` |
| SHA3-384 | `a557cee4e93b48a442ab4c55114a2d17b1dfdac62ecdffa8a340c3c213f334d99c2284ec3e96b80e8ed2d15b6d912c5a` |
| TLSH | `T16A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSR:SDjxB4m5n8XlaPWi+d+a4TjxQP4X` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_073_ea7f0a3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea7f0a3a198b8ce6bbc85b6f78df300252fad763688851a5f38a95419f4b038e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:12"
  condition:
    hash.sha256(0, filesize) == "ea7f0a3a198b8ce6bbc85b6f78df300252fad763688851a5f38a95419f4b038e"
}
```

### Sample 74: `6f5a39fd5381850a`

| Field | Value |
|---|---|
| SHA-256 | `6f5a39fd5381850aed4c3bd8aa8c453cc60a50030e984205551093f99d875f77` |
| Family label | `VisionBot` |
| File name | `14` |
| File type | `elf` |
| First seen | `2026-12-17 01:32:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5251a2e25aaccc8fd71aab2c18b3911e` |
| SHA-1 | `f0bc6d55b855142c786146a222a1009a4932ce8f` |
| SHA-256 | `6f5a39fd5381850aed4c3bd8aa8c453cc60a50030e984205551093f99d875f77` |
| SHA3-384 | `0ee5bf5b4f4e8bf01009f2df614937c38d0bfd42aa04b4998dd0f685c7e77c9ea2491c6da7eba8e679a918ecf73d9b12` |
| TLSH | `T100666C0AFD64CB62C2A0037689F916991330AD036FCB4B13A335F77CBCB6694ED46695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:2ZufCR++fes5NWNV1fsJYe6M/de06CpZwS8p1E2Lgn0Eg5Em:nfyNqV1fsCpPg+Em` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_074_6f5a39fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f5a39fd5381850aed4c3bd8aa8c453cc60a50030e984205551093f99d875f77"
    family = "VisionBot"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:10"
  condition:
    hash.sha256(0, filesize) == "6f5a39fd5381850aed4c3bd8aa8c453cc60a50030e984205551093f99d875f77"
}
```

### Sample 75: `5818817432570f86`

| Field | Value |
|---|---|
| SHA-256 | `5818817432570f8617c60b5b4914fdc3429268a0347246e9a3a2a203800e2367` |
| Family label | `VisionBot` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-17 01:32:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `14d7a09295ec7539988b059f153be589` |
| SHA-1 | `b7ec2969a5bcd5e6d0658f4844ceb34c8506e4e8` |
| SHA-256 | `5818817432570f8617c60b5b4914fdc3429268a0347246e9a3a2a203800e2367` |
| SHA3-384 | `58b38683921833f7051bb4c57c18980252da04aa1648f34af5405d461c5b7eb3e9c66d0200e61a81325a17dcfe05637d` |
| TLSH | `T130953351CACF2ACC4C2E68BECCEA8ABAB9A400C7076A425F30BF45777B4091B7547557` |
| SSDEEP | `49152:+P1EMvks+xcD9bWlWXkc5qe6bl5CYNmV7aZWBm8:e1EAks+xzAUle6F0V7Bm8` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_075_58188174
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5818817432570f8617c60b5b4914fdc3429268a0347246e9a3a2a203800e2367"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:06"
  condition:
    hash.sha256(0, filesize) == "5818817432570f8617c60b5b4914fdc3429268a0347246e9a3a2a203800e2367"
}
```

### Sample 76: `10fccc9c3a61a092`

| Field | Value |
|---|---|
| SHA-256 | `10fccc9c3a61a092ab42ab6aef02554669495cbcf5532ec8cfc1ece66c51e3ce` |
| Family label | `Mirai` |
| File name | `sh4` |
| File type | `elf` |
| First seen | `2026-12-17 01:32:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d41e4f2d6184f542b6c79d0669d39c0` |
| SHA-1 | `f44a2edb468995d58364ccafa5930e256d632e04` |
| SHA-256 | `10fccc9c3a61a092ab42ab6aef02554669495cbcf5532ec8cfc1ece66c51e3ce` |
| SHA3-384 | `50c6b81b4eedaef7e49ccdbc3e5bf6f8e4b67aa1d391d55ae7cfd392061b7f47bb3216f67b718e9a7bd7ecc731f1dd13` |
| TLSH | `T142B35BB3DC756E58D668E5B4B0B58F782FA3A91181871FAE4877C2348043D8DF6163B8` |
| SSDEEP | `1536:KWbjpLZ9I71+ZCrKqbYvu7QgSEcvXNAyV7GWv3jO1/79ySGuhDc5x:j1I71+ZDqjaEcv9AKyW7myB8c5x` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_10fccc9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10fccc9c3a61a092ab42ab6aef02554669495cbcf5532ec8cfc1ece66c51e3ce"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:04"
  condition:
    hash.sha256(0, filesize) == "10fccc9c3a61a092ab42ab6aef02554669495cbcf5532ec8cfc1ece66c51e3ce"
}
```

### Sample 77: `e92ed2483ebf5e4d`

| Field | Value |
|---|---|
| SHA-256 | `e92ed2483ebf5e4d732dcf79458d8fca17f6f14441574fbddbb086d96a693c14` |
| Family label | `Mirai` |
| File name | `mips64` |
| File type | `elf` |
| First seen | `2026-12-17 01:30:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48dea72315cdd7e2c7c2a79366e260ac` |
| SHA-1 | `cbac17389a2adc58fb069f34995fe9f1a42e368b` |
| SHA-256 | `e92ed2483ebf5e4d732dcf79458d8fca17f6f14441574fbddbb086d96a693c14` |
| SHA3-384 | `0814dfcff091ecfba9e3aba671cc39973fec5913e8f5b0e53a70753d52e5bf4fe3b7ef41f147fa7b031fffa8bcad62ef` |
| TLSH | `T136150632B7E4AB5BC006377349F68E60CD99A85345A0464FD5D486480CE9FABFDDEAC0` |
| SSDEEP | `12288:EmtV0cg+PHpBDmQL8vYSpxlCTM2wzoQQuHWzwT+wiF:ESP8FbNioFli` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_e92ed248
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e92ed2483ebf5e4d732dcf79458d8fca17f6f14441574fbddbb086d96a693c14"
    family = "Mirai"
    file_name = "mips64"
    file_type = "elf"
    first_seen = "2026-12-17 01:30:05"
  condition:
    hash.sha256(0, filesize) == "e92ed2483ebf5e4d732dcf79458d8fca17f6f14441574fbddbb086d96a693c14"
}
```

### Sample 78: `308e695e8ae06e89`

| Field | Value |
|---|---|
| SHA-256 | `308e695e8ae06e892396a4123189cd512e1beb1231c625e5a3a117f3a4f89e7e` |
| Family label | `VisionBot` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-17 01:29:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `55e7fd7b146927c7f3784f3e94fa6af6` |
| SHA-1 | `9acd8118ffc251350308eb77b4041e5185ee221e` |
| SHA-256 | `308e695e8ae06e892396a4123189cd512e1beb1231c625e5a3a117f3a4f89e7e` |
| SHA3-384 | `d54e8540eae52c9be87fa817be13b6403d2dbf22f769485782c7cbfe0517c4184cb418fd7c5fb57491baded9f1c18c91` |
| TLSH | `T138660797B9D24942C4E83677B8BE81C433630EBA9B8756566D05FE383EBE1D90E34314` |
| TELFHASH | `t1afe0d8b59f4e238c57e14484574e06589dd93df817103b5c8f5e171a89e60db70c903a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:mXXP9xkm8UMUxUYBf/LrkM41omI4BH2Sjez+T0wBVEg5EY:mXXwPY9TmI4xez+wwxEY` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_078_308e695e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "308e695e8ae06e892396a4123189cd512e1beb1231c625e5a3a117f3a4f89e7e"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-17 01:29:21"
  condition:
    hash.sha256(0, filesize) == "308e695e8ae06e892396a4123189cd512e1beb1231c625e5a3a117f3a4f89e7e"
}
```

### Sample 79: `d45d149a10ae0017`

| Field | Value |
|---|---|
| SHA-256 | `d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea` |
| Family label | `VisionBot` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-17 01:29:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c390848a8669fee5710a7bffa001e372` |
| SHA-1 | `8f714f20832a01130e118f81757ec3a2a5dff8b3` |
| SHA-256 | `d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea` |
| SHA3-384 | `5ed3f51af3addc3477586c2971538740ee6138cfde0cb56ae1f21347294162825829ec9ffb3e7518f26d7b0650919c1f` |
| TLSH | `T1D195336DA4A89E124E7814DCBB1CB950FA333C1697A2A710DFCE1C52D84BBD53163DE2` |
| SSDEEP | `49152:11aTtHhzE3BgpwF5Xw8dnhbKvRlK/lK98IuOMu:TUA3BiwF5g8TelaK98IX` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_079_d45d149a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-17 01:29:04"
  condition:
    hash.sha256(0, filesize) == "d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea"
}
```

### Sample 80: `e9be4f2b47f76922`

| Field | Value |
|---|---|
| SHA-256 | `e9be4f2b47f76922438911810d7b0a935174439c49e9bb62e460ff5589870f83` |
| Family label | `unknown` |
| File name | `wdx_x64.sh` |
| File type | `sh` |
| First seen | `2026-12-17 01:28:11` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7331324cd6c733521b4f019a7cd4370e` |
| SHA-1 | `9a2b3b8ebb1e3228f1071e301df1c25433aea9ce` |
| SHA-256 | `e9be4f2b47f76922438911810d7b0a935174439c49e9bb62e460ff5589870f83` |
| SHA3-384 | `ca15b3c4cf3161dd23ac257528d97984137ca913dcd6306bfba1464aee6020b8fe7cd6bc20afe3d853c65e0ac56ef463` |
| TLSH | `T135F02DE2F86497647618007CB84B905058479CBF181A385476C6FCA86F5C739B1B933A` |
| SSDEEP | `6:hJX9WFm0AowkvrrO5lNPZdMGBoOmpk70cB4r6ocnDWJnyEWcDfTYHABhVZAgcnDU:v9CZAvKHkh17m2TBHET0sZGHMThEK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_e9be4f2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9be4f2b47f76922438911810d7b0a935174439c49e9bb62e460ff5589870f83"
    family = "unknown"
    file_name = "wdx_x64.sh"
    file_type = "sh"
    first_seen = "2026-12-17 01:28:11"
  condition:
    hash.sha256(0, filesize) == "e9be4f2b47f76922438911810d7b0a935174439c49e9bb62e460ff5589870f83"
}
```

### Sample 81: `627cbc539f1eea30`

| Field | Value |
|---|---|
| SHA-256 | `627cbc539f1eea3097cb1fbebe5b87e214ae2a3bda3de8b1f4ef989a4050a9d6` |
| Family label | `VisionBot` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-17 01:28:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4074363bdd509383163e102b9ced9a9c` |
| SHA-1 | `812f4cbaab3352af3bb10df4e82470b8e503b756` |
| SHA-256 | `627cbc539f1eea3097cb1fbebe5b87e214ae2a3bda3de8b1f4ef989a4050a9d6` |
| SHA3-384 | `ac3a5e2ef6901ddffb335e85c5dcdc8bafdda15fe65b1f4a2457210d7249299cea432ca3d1244cadf414cb596113d705` |
| TLSH | `T18F666C09FD54CFA1C3A0037A89B912885371AD026FC74717A234F77CBCBA6D4EE4A695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:yx1ZcKPIbZqKO9Hp2WXzACTdwe6LkSwS8p1EqZYp8sEg5E2:EZe0p9Hp2HGYbE2` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_081_627cbc53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "627cbc539f1eea3097cb1fbebe5b87e214ae2a3bda3de8b1f4ef989a4050a9d6"
    family = "VisionBot"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-17 01:28:07"
  condition:
    hash.sha256(0, filesize) == "627cbc539f1eea3097cb1fbebe5b87e214ae2a3bda3de8b1f4ef989a4050a9d6"
}
```

### Sample 82: `518eb4ebda3757cb`

| Field | Value |
|---|---|
| SHA-256 | `518eb4ebda3757cb0c6c1c4bcf0b83f2218f51a76664e150868078ad06574403` |
| Family label | `VisionBot` |
| File name | `l10` |
| File type | `elf` |
| First seen | `2026-12-17 01:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f6b99b0893cd76f7a2c6c7d75f451f2` |
| SHA-1 | `96eb5a2ce82d48eca4c0ac36edf0841ee9f11e47` |
| SHA-256 | `518eb4ebda3757cb0c6c1c4bcf0b83f2218f51a76664e150868078ad06574403` |
| SHA3-384 | `b3798d13b8ccf1aa562a4ff30a9cf71db3edb56230d6def78d26e9dec6855f8c5eb2a7785c3ce760d102daa3e71e347d` |
| TLSH | `T1F0762915EEC22B67C1DC03B845ED226662553E454AA5072323B4FBEC3A7773CDF5A888` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:DU2JyRaLg1qiU7qqcaiOdVPlyUHze1jodlI89JYk5glbHRSUsJEg5Ez:DX0YL0qiUz1i4PlQ8k2Ez` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_082_518eb4eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "518eb4ebda3757cb0c6c1c4bcf0b83f2218f51a76664e150868078ad06574403"
    family = "VisionBot"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-17 01:28:04"
  condition:
    hash.sha256(0, filesize) == "518eb4ebda3757cb0c6c1c4bcf0b83f2218f51a76664e150868078ad06574403"
}
```

### Sample 83: `161345cd81c68110`

| Field | Value |
|---|---|
| SHA-256 | `161345cd81c68110a949375efe5012a16d32b6388f4092b3611371ed84dfe185` |
| Family label | `unknown` |
| File name | `atomic.x86` |
| File type | `elf` |
| First seen | `2026-12-17 01:26:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76ee964943abd9b217e24bd06fee994d` |
| SHA-1 | `208a455b90ecfcdd265ed93a52ccc219d95f9134` |
| SHA-256 | `161345cd81c68110a949375efe5012a16d32b6388f4092b3611371ed84dfe185` |
| SHA3-384 | `12311d8f923944b67e8763cfbbf29cc6f0acc0df7c348f84d7c3142e0e2fafb835a09172d64b16f288745c6020b998b4` |
| TLSH | `T1C6A37D01F593D3F9FE479072021AE3669F399A250364CD4FFBD82E309572A511A9F2AC` |
| TELFHASH | `t1c82133469317c56eab9a459012fb111df5d67184bb654d20a581a63f5e539c61007d03` |
| SSDEEP | `3072:7gkIYx9WII3IjGQLcAPuAagDmUlkNFbmlzj29KbbzUn:ckIYx9WIajQcAagDmqOoznHi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_161345cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "161345cd81c68110a949375efe5012a16d32b6388f4092b3611371ed84dfe185"
    family = "unknown"
    file_name = "atomic.x86"
    file_type = "elf"
    first_seen = "2026-12-17 01:26:05"
  condition:
    hash.sha256(0, filesize) == "161345cd81c68110a949375efe5012a16d32b6388f4092b3611371ed84dfe185"
}
```

### Sample 84: `9fdd242cfb2aef1e`

| Field | Value |
|---|---|
| SHA-256 | `9fdd242cfb2aef1e8dbb81f568349f370360f0c20a9f7e2a65f071c90d95e1f6` |
| Family label | `VisionBot` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-17 01:25:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `59389e298fa95c890ef9c0f34b732e12` |
| SHA-1 | `676466b4437fad54613d730d2f24a68f0635d26b` |
| SHA-256 | `9fdd242cfb2aef1e8dbb81f568349f370360f0c20a9f7e2a65f071c90d95e1f6` |
| SHA3-384 | `8e951f312522142eaa06a5f42eb3f1f510fba55d86aac93eb4d1433898ee8af55743770b6d1705205e5e4713cf2d07cf` |
| TLSH | `T14D760A08AC843BEAC46C4B7454EECA5622B06D104BF1476661A5FFE8BC762797F47C8C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:CPOUZUMvwBIoQ5gr5TbzXd8uEcw1MBmSTnjJO4cOo7iEg5Eg:15T/yuEw9tpEg` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_084_9fdd242c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fdd242cfb2aef1e8dbb81f568349f370360f0c20a9f7e2a65f071c90d95e1f6"
    family = "VisionBot"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-17 01:25:10"
  condition:
    hash.sha256(0, filesize) == "9fdd242cfb2aef1e8dbb81f568349f370360f0c20a9f7e2a65f071c90d95e1f6"
}
```

### Sample 85: `3264bbf2f1d6b970`

| Field | Value |
|---|---|
| SHA-256 | `3264bbf2f1d6b970c658de6f2192cb934e300d95e9f4a8a3e73f440822694993` |
| Family label | `unknown` |
| File name | `atomic.x64` |
| File type | `elf` |
| First seen | `2026-12-17 01:25:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78ff7e60717d0d225c48201279e22c6b` |
| SHA-1 | `423e8ecdbb0c37734ae17532945098077c137ba9` |
| SHA-256 | `3264bbf2f1d6b970c658de6f2192cb934e300d95e9f4a8a3e73f440822694993` |
| SHA3-384 | `d7ecebe818af769571772cdc1aae94fdbabbd61a8fb39a3c6722c9a33140f467a89e0e684a246f7606690322ae78089d` |
| TLSH | `T1D0A35A03BAD254BCC585C170479EA233EB31B84A17247A9F73C46AB63EB5EA07F59350` |
| TELFHASH | `t160319849a3cc2a6667fa19538c095d3f0ca710d319862ec6a7bcdf052c2efe23625137` |
| SSDEEP | `1536:jFHrNzMrcN1z0QMShcd6hVS6xVQxN02RFe6QvCLPO0jX2zPPJjDlItN988hto1Mk:xLqQDz0fd6hw6KLFe6mIGzJDVzSh9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_3264bbf2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3264bbf2f1d6b970c658de6f2192cb934e300d95e9f4a8a3e73f440822694993"
    family = "unknown"
    file_name = "atomic.x64"
    file_type = "elf"
    first_seen = "2026-12-17 01:25:06"
  condition:
    hash.sha256(0, filesize) == "3264bbf2f1d6b970c658de6f2192cb934e300d95e9f4a8a3e73f440822694993"
}
```

### Sample 86: `29b5ca3cdf166dde`

| Field | Value |
|---|---|
| SHA-256 | `29b5ca3cdf166ddeb9f21f6cbd0d426b9baaf97a8348ef4c5510235c53cfad83` |
| Family label | `VisionBot` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-17 01:24:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `57a873bdd3b40583c49169a32e2bca1d` |
| SHA-1 | `b47220da64993e8c485e1093b823c47f53c275bd` |
| SHA-256 | `29b5ca3cdf166ddeb9f21f6cbd0d426b9baaf97a8348ef4c5510235c53cfad83` |
| SHA3-384 | `596bc8cac21d4f1b6e01d7c62d9f431d18d960c82f61be5001706d404a0ad7f1630c04ec7e34c2aa580b9fb666457148` |
| TLSH | `T1A3660897B9D24942C4E83637B8BE81C433631EB99B8B16566D05FE383EBE1D90E34714` |
| TELFHASH | `t1bae022579b0c23dc97e142a0c38802288de93af843507b9c8e5ea24a09439c63093019` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:fpsm6rpxsTk3FyXMxl5ruqDucW4zi/QcI4GknyGbYdYF7VEg5ER:xs5t6MT5yqixYcI4FbYdWrER` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_086_29b5ca3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29b5ca3cdf166ddeb9f21f6cbd0d426b9baaf97a8348ef4c5510235c53cfad83"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:29"
  condition:
    hash.sha256(0, filesize) == "29b5ca3cdf166ddeb9f21f6cbd0d426b9baaf97a8348ef4c5510235c53cfad83"
}
```

### Sample 87: `b5e424ab461b697a`

| Field | Value |
|---|---|
| SHA-256 | `b5e424ab461b697a271cc7918485eb0c6e70e7f1dbcc0a0610fb838a4e3ad3d9` |
| Family label | `unknown` |
| File name | `s` |
| File type | `sh` |
| First seen | `2026-12-17 01:24:13` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b413e4542f061578798f7defcb35eef` |
| SHA-1 | `bd4412cab596167fba7e0938bc4f4e6bd84fa730` |
| SHA-256 | `b5e424ab461b697a271cc7918485eb0c6e70e7f1dbcc0a0610fb838a4e3ad3d9` |
| SHA3-384 | `5814a56f240b22e5415b9bd00bc46469a7f13e172ab5246b385a9db27b9e42aa044d50b2410aabc6521b98f1409940b2` |
| TLSH | `T14841CEF5F831D823B94C503CA64E55B07C836C6F18A8764611C7DDB05A8C52CB42EFB8` |
| SSDEEP | `48:5cVZ/XNxlJ4FGnGxdCCv7P9Ui+dNSvCDcgyHU7NdW:5cVFXDlJ4IgT9UiBCD57vW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_b5e424ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5e424ab461b697a271cc7918485eb0c6e70e7f1dbcc0a0610fb838a4e3ad3d9"
    family = "unknown"
    file_name = "s"
    file_type = "sh"
    first_seen = "2026-12-17 01:24:13"
  condition:
    hash.sha256(0, filesize) == "b5e424ab461b697a271cc7918485eb0c6e70e7f1dbcc0a0610fb838a4e3ad3d9"
}
```

### Sample 88: `14c18e0cbe394702`

| Field | Value |
|---|---|
| SHA-256 | `14c18e0cbe394702c024384d57da5e3d618d9aa7161eea108885e098e2cda2c4` |
| Family label | `Mirai` |
| File name | `t5` |
| File type | `elf` |
| First seen | `2026-12-17 01:24:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b55f4b13099af637342a197eb040c4b2` |
| SHA-1 | `92d9e52cd41e2ad7b6750c9a6ecddbbc24d7ec23` |
| SHA-256 | `14c18e0cbe394702c024384d57da5e3d618d9aa7161eea108885e098e2cda2c4` |
| SHA3-384 | `7dfd55b2c4f9a7ace6d1916b9ab7bd384683d2b18152d206aa6adf5a98a9dec93b9088eae2639462f54614a7388b3c05` |
| TLSH | `T1D7A44A55F8809FA1C6C12976F64D86AC73134B79C3EBB20699245B343BE786B0F3B605` |
| TELFHASH | `t1a4e0e575f51529a43ac1c6b48267453a895d228cab547a97c96527ef0e40dc0192d933` |
| SSDEEP | `6144:yNe9e1SJGiHlQHXIvvR7bgYUyKwWFJ2BtwMQlqkMrzMWVyvoel0TyHdgpks20:ye9WSwfI3FbgbIkRldSMWzjUgpks20` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_14c18e0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14c18e0cbe394702c024384d57da5e3d618d9aa7161eea108885e098e2cda2c4"
    family = "Mirai"
    file_name = "t5"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:09"
  condition:
    hash.sha256(0, filesize) == "14c18e0cbe394702c024384d57da5e3d618d9aa7161eea108885e098e2cda2c4"
}
```

### Sample 89: `c2066f85d73e1943`

| Field | Value |
|---|---|
| SHA-256 | `c2066f85d73e194355aed8c0f635b228bd9b01130eeabcd58a533a6e47bfd7af` |
| Family label | `VisionBot` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-17 01:24:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bcd6eebd8c6c6f140a9113297b765457` |
| SHA-1 | `ca5506f3dd4acded567f16a4df9f806af70a2b04` |
| SHA-256 | `c2066f85d73e194355aed8c0f635b228bd9b01130eeabcd58a533a6e47bfd7af` |
| SHA3-384 | `4d6e8036de9d3e2fbd0fef9077c8c6cd3b00112465161f9874a6038edf7671097caac9890385c6d79bc4abdef75e6c7b` |
| TLSH | `T1A69533DAA4CF0302D9B22C3F45196E0030DB2FFA52E6D32747D41ABA580F9667D54B6B` |
| SSDEEP | `49152:wBg054cMTLLgx+v7juD2/VG9oWYQNTVdCBDRYU:ENhW70VcIT8iU` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_089_c2066f85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2066f85d73e194355aed8c0f635b228bd9b01130eeabcd58a533a6e47bfd7af"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:07"
  condition:
    hash.sha256(0, filesize) == "c2066f85d73e194355aed8c0f635b228bd9b01130eeabcd58a533a6e47bfd7af"
}
```

### Sample 90: `19562ad279d122cc`

| Field | Value |
|---|---|
| SHA-256 | `19562ad279d122cc674d68f98c2d491f062def0b1201ec6e40371840b9e7ba91` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-17 01:24:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6931efd5985e2dba25bfec5cd1dabf1f` |
| SHA-1 | `5649a20877c2e83ac4cb496bd5f4671f16614759` |
| SHA-256 | `19562ad279d122cc674d68f98c2d491f062def0b1201ec6e40371840b9e7ba91` |
| SHA3-384 | `a0d1b55cfe2fcefb7dd25dfbd10a7c0d4b187731cf72a46cfd23368bf271c728bdd1447564bf97fe4c171e68bd584b68` |
| TLSH | `T1C5F3965A6E228F7EF27CC73047F74A21976963DA23E1D684D2ACC1141F2425E641FBA8` |
| TELFHASH | `t110416e184a7413e4a3355c5e15adfb3be6a330df7e126d338e11e89aa769d834d10c0c` |
| SSDEEP | `3072:4Lq5ee2FnHnW0rXd3Ot/Fwtvh7fm4JbDg1w7u:4Lq5ee2VVrlE4vwGbk67u` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_19562ad2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19562ad279d122cc674d68f98c2d491f062def0b1201ec6e40371840b9e7ba91"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:04"
  condition:
    hash.sha256(0, filesize) == "19562ad279d122cc674d68f98c2d491f062def0b1201ec6e40371840b9e7ba91"
}
```

### Sample 91: `4463be78b7ad6e75`

| Field | Value |
|---|---|
| SHA-256 | `4463be78b7ad6e75db491bd8795dfc32185c6d286c140bb051bcb388b84a25ea` |
| Family label | `unknown` |
| File name | `file` |
| File type | `exe` |
| First seen | `2026-12-17 01:24:02` |
| Reporter | `Bitsight` |
| Tags | `dropped-by-phorpiex, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0cfb952e11e4a496548898fefc9a9e6a` |
| SHA-1 | `cceffbef35ceccbcd2f27671a8b678016dd96f49` |
| SHA-256 | `4463be78b7ad6e75db491bd8795dfc32185c6d286c140bb051bcb388b84a25ea` |
| SHA3-384 | `0217a62cf0cb3458903b720e43daddf0c47b782ad5f150321f74755bd1c56437dd4b51dc657849286e645932c5972896` |
| IMPHASH | `82ff4bb4f7c44a6098874d86ef9d1f24` |
| TLSH | `T1E9548D21B4CB126AF09F0CBB837250368C99BDB413965DC327956B6F5336AC35A3F41A` |
| SSDEEP | `6144:KnDdLR906RluG4N3R5LbM5QamSjqXVc7M+J3ZMpw1KCyCxCSQBSP:OR9LuG4N3R5LbMTOX8MSpMe1KyEp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_4463be78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4463be78b7ad6e75db491bd8795dfc32185c6d286c140bb051bcb388b84a25ea"
    family = "unknown"
    file_name = "file"
    file_type = "exe"
    first_seen = "2026-12-17 01:24:02"
  condition:
    hash.sha256(0, filesize) == "4463be78b7ad6e75db491bd8795dfc32185c6d286c140bb051bcb388b84a25ea"
}
```

### Sample 92: `29f3712df55d2987`

| Field | Value |
|---|---|
| SHA-256 | `29f3712df55d298700ca0ab1e192a6ee6e79bc6c8cc1b9d4b523a839a4bb77ba` |
| Family label | `VisionBot` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-17 01:22:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f60c7f97efa232304138335af2557d7e` |
| SHA-1 | `377085268c99ff7e4e60850041abc122aa7ea33d` |
| SHA-256 | `29f3712df55d298700ca0ab1e192a6ee6e79bc6c8cc1b9d4b523a839a4bb77ba` |
| SHA3-384 | `9c51c68b3ef00c5f84d5a64c0532cc9f69a24a5f75cc0d4d094d71b0314c641091adb68ec27a4d242e1f05f85c4c8dcc` |
| TLSH | `T18F66F697B8D24982C4E83677B8BE81C433630EB99BC756566D05FE383ABE1D90E34714` |
| TELFHASH | `t1b3d05eba8f4c279ca3e004804a0e12684ad53efc17507f198f4d12494aa60da30dd176` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:k9bz9wKhxaQOd859TgVsoZAEhk7AakRvbKYPe/+0L/kUEg5Ex:k9b+Khond80VsoZAqBR7e/+KtEx` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_092_29f3712d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29f3712df55d298700ca0ab1e192a6ee6e79bc6c8cc1b9d4b523a839a4bb77ba"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-17 01:22:26"
  condition:
    hash.sha256(0, filesize) == "29f3712df55d298700ca0ab1e192a6ee6e79bc6c8cc1b9d4b523a839a4bb77ba"
}
```

### Sample 93: `8198e67740fc17a7`

| Field | Value |
|---|---|
| SHA-256 | `8198e67740fc17a74b5688297806b97d37d1a98c97b3d304625ba82736b1739a` |
| Family label | `VisionBot` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-17 01:22:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1a65edc22008641d14d5073d64b0800d` |
| SHA-1 | `6ccb3fb464517ed4ace3def4e5358f2e5ef5072e` |
| SHA-256 | `8198e67740fc17a74b5688297806b97d37d1a98c97b3d304625ba82736b1739a` |
| SHA3-384 | `3e901298ccfdf5b9bb2b03646e1eeea81756d9ebd729578333c05305c1c705df0f7e3d0bf6e8cfb31377dc15cae3426e` |
| TLSH | `T15295330A8BBA745D4BC91036414A7842A9A3B30F279F63723E3FD7A1FD5EF560691213` |
| SSDEEP | `49152:Sm5r6tm8VVrZISF4Q4stUvyx9EsXhkVB18xXETEj3w8Ybr:S+rFkIm/4stUiEsX0B18xXE43w8Ybr` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_093_8198e677
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8198e67740fc17a74b5688297806b97d37d1a98c97b3d304625ba82736b1739a"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-17 01:22:07"
  condition:
    hash.sha256(0, filesize) == "8198e67740fc17a74b5688297806b97d37d1a98c97b3d304625ba82736b1739a"
}
```

### Sample 94: `d82ed4c11cee5cce`

| Field | Value |
|---|---|
| SHA-256 | `d82ed4c11cee5ccefd12555f2460fd0b34e00dcb38704684657af317c96e175c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-17 01:22:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ccbf0ab2cb4c408446601bad0a9d8786` |
| SHA-1 | `0e3c00ae91d20e0594e43b21d4f40af49437d02e` |
| SHA-256 | `d82ed4c11cee5ccefd12555f2460fd0b34e00dcb38704684657af317c96e175c` |
| SHA3-384 | `348275edf0d471192b0e938ff009cf3d3a54d31f8ea4b573107f02b1086af54f66cd8ac48ef5ba6624c26f95529a8caa` |
| TLSH | `T116556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSr:SDjxB4m5n8XlaPWi+d+a4TjxQP49` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_094_d82ed4c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d82ed4c11cee5ccefd12555f2460fd0b34e00dcb38704684657af317c96e175c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:22:04"
  condition:
    hash.sha256(0, filesize) == "d82ed4c11cee5ccefd12555f2460fd0b34e00dcb38704684657af317c96e175c"
}
```

### Sample 95: `359aa9610f16c14e`

| Field | Value |
|---|---|
| SHA-256 | `359aa9610f16c14e2c7d83ae0f776832154fa21ba87041eddc1d4730add3bd89` |
| Family label | `VisionBot` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-17 01:19:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2fbcf0f2638331ae864a4b9cb1d6a3ba` |
| SHA-1 | `a98b96496113a9ac77ef52fa7136f9d74c62647e` |
| SHA-256 | `359aa9610f16c14e2c7d83ae0f776832154fa21ba87041eddc1d4730add3bd89` |
| SHA3-384 | `786f81687dc47b87d8d12a48f43c64dd3d163932dca5e306af2a66924c616da1a1d22bbffcc0956b74a343e2ec601a5b` |
| TLSH | `T120953382B21B5B4FC5EE1237A730DFE8F0CC6449320601BBB7A2DA6652E769215D5337` |
| TELFHASH | `t129b011c32c82c32003c20a00f088200832e820f3a3ea22ac02c03a03a2a083ca00a300` |
| SSDEEP | `49152:8DpSTXXhpEnqVFhubHbV7gAc+siuhhLjM6+2zhz:8D0XXhfubHB7rruh0szF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_095_359aa961
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "359aa9610f16c14e2c7d83ae0f776832154fa21ba87041eddc1d4730add3bd89"
    family = "VisionBot"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-17 01:19:09"
  condition:
    hash.sha256(0, filesize) == "359aa9610f16c14e2c7d83ae0f776832154fa21ba87041eddc1d4730add3bd89"
}
```

### Sample 96: `f76a82636721ec99`

| Field | Value |
|---|---|
| SHA-256 | `f76a82636721ec990e6c440dc75c039a2aaf8cd62f7f17e1ec94f587b32a58c7` |
| Family label | `unknown` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-17 01:19:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96906a5ef107335f112b45c717d5aa6f` |
| SHA-1 | `a1d9ca3c73c1bfc9da016503a5856d4c5f54dd71` |
| SHA-256 | `f76a82636721ec990e6c440dc75c039a2aaf8cd62f7f17e1ec94f587b32a58c7` |
| SHA3-384 | `9d24893b545464a8e3c1a70a59353c92114d2e5a1ea2d703c38aa8e99d5202ebfa5b537e466dea1d814cf4e94afa3d56` |
| TLSH | `T19E5422EBBB025A06D64F40B24C6F350677EB83C091295C9DD6BECBD610F12E2694B89D` |
| SSDEEP | `6144:/d7f9RK9ld1lRzgroNZFo/G8W8iJDABgXpkrQwQiJOkqFZlv2CjWQmff:/hfmlBRzgwZu/TWVJDAlQfN5vTOn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_f76a8263
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f76a82636721ec990e6c440dc75c039a2aaf8cd62f7f17e1ec94f587b32a58c7"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-17 01:19:06"
  condition:
    hash.sha256(0, filesize) == "f76a82636721ec990e6c440dc75c039a2aaf8cd62f7f17e1ec94f587b32a58c7"
}
```

### Sample 97: `7523f958f1e825f3`

| Field | Value |
|---|---|
| SHA-256 | `7523f958f1e825f372e6e58184810f3c746ab10912b67695889f21e4adb6064d` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-17 01:19:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `805e36d22c2009af841414216712107d` |
| SHA-1 | `4048b23dcbdbe7ffa7b14855b9f62e8f1bc52521` |
| SHA-256 | `7523f958f1e825f372e6e58184810f3c746ab10912b67695889f21e4adb6064d` |
| SHA3-384 | `a4f0890a119631223bdbc6d3dfb5bcb721405ea9773a4c212072f3c135cb8b008af65fa3aaddb1a81ffb7509b9c52bee` |
| TLSH | `T181C3F755FD518B23CAC261BBFB4E428D7B261758D3EE720399256F31378B85B0E3A142` |
| TELFHASH | `t15ce0c2a487901ad9e7f45697e686131b87bb31b41282800da75aef55026fcd39722933` |
| SSDEEP | `1536:E4rBoIm34AZ6n1ADRee7FaYGVlEIZCBDLjULylt9wyw4I9tp0WbionFO/oMd6V:Eiej34T1AQexaYAyDP0ZQ6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_7523f958
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7523f958f1e825f372e6e58184810f3c746ab10912b67695889f21e4adb6064d"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-17 01:19:04"
  condition:
    hash.sha256(0, filesize) == "7523f958f1e825f372e6e58184810f3c746ab10912b67695889f21e4adb6064d"
}
```

### Sample 98: `87553d936d37e3f7`

| Field | Value |
|---|---|
| SHA-256 | `87553d936d37e3f701ac7869f46ae50d26875f4af7ac5f2495d918b02529c7b3` |
| Family label | `unknown` |
| File name | `atomic.aarch64` |
| File type | `elf` |
| First seen | `2026-12-17 01:17:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b86e70f5253d053cc076c2e2900fc58d` |
| SHA-1 | `88804d30a949449053bad8ff606f3d0e0843137a` |
| SHA-256 | `87553d936d37e3f701ac7869f46ae50d26875f4af7ac5f2495d918b02529c7b3` |
| SHA3-384 | `23a7652454f8310e2acd170b4618debce9f86842bfbc7bd5c628e8fae93b9df8ebbc277946497199353eb9c742294b48` |
| TLSH | `T122B39E849C2DFC62CBCAE0BE4D480D40722B78F415B8C76B2626914ED985EA45FE1F77` |
| SSDEEP | `1536:AyFyrNaGFSX7jBULSkrPZK/aYT+IX6jnANVxCCKJ/uAgnfYLvH8u+5ak:9qAY8jSNrPs/a8pCuCCupgfYDHV+5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_87553d93
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87553d936d37e3f701ac7869f46ae50d26875f4af7ac5f2495d918b02529c7b3"
    family = "unknown"
    file_name = "atomic.aarch64"
    file_type = "elf"
    first_seen = "2026-12-17 01:17:09"
  condition:
    hash.sha256(0, filesize) == "87553d936d37e3f701ac7869f46ae50d26875f4af7ac5f2495d918b02529c7b3"
}
```

### Sample 99: `a043678fceb1a4ef`

| Field | Value |
|---|---|
| SHA-256 | `a043678fceb1a4ef98b154994637c776e7cc368a55d2d2c6f6e011fa40a8163c` |
| Family label | `VisionBot` |
| File name | `7` |
| File type | `elf` |
| First seen | `2026-12-17 01:17:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30d21b2f3d19fe8d08961cb13772d7f7` |
| SHA-1 | `b20a061bdcf012e2f2aeda6fa47ec9aec6dca539` |
| SHA-256 | `a043678fceb1a4ef98b154994637c776e7cc368a55d2d2c6f6e011fa40a8163c` |
| SHA3-384 | `a5776a1a686d78f13e5118058dc47facd443d3f0eedbe21a7a6a01f2c73c2193f6caf106df3fe06a277c55be23069e4d` |
| TLSH | `T1227629136B6CEB0ED62421341DB1CAE427691C8A41D79527B386F31DE9F20BC59AECF1` |
| TELFHASH | `t158a00273099a5d8d65640eb45d2cf204aaf4dc57d1380d1cbf145dc7812d815235d4ba` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:XIZg1h61SABvv7uybxBh6sL1rj0gnEjEc:XIm61SABvv7uybxBh6sL1rznfc` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_099_a043678f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a043678fceb1a4ef98b154994637c776e7cc368a55d2d2c6f6e011fa40a8163c"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-17 01:17:07"
  condition:
    hash.sha256(0, filesize) == "a043678fceb1a4ef98b154994637c776e7cc368a55d2d2c6f6e011fa40a8163c"
}
```

### Sample 100: `a67965499423c1ae`

| Field | Value |
|---|---|
| SHA-256 | `a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c` |
| Family label | `unknown` |
| File name | `su9wyp.sh` |
| File type | `sh` |
| First seen | `2026-12-17 01:16:26` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a9155bd558ee6859b95c799656d81025` |
| SHA-1 | `ee6ec950d1b8f48334b5e73ab9b455a3fee97191` |
| SHA-256 | `a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c` |
| SHA3-384 | `5f75024f1873de4f817053ae8e2782b6f45067c8cb9cdb86f7e0bdbd0f0106b0d6f823edf5fd13ee6491dc196be4257a` |
| TLSH | `T121D1BCAFB22AD93A395FD83637A099CD8503B4C33C11DD4EB54CA850AF9B941B825738` |
| SSDEEP | `96:5Fin+uKBiqTamLrDCkxwqyWuIRJxQHPpHnUgGIGBKuedMD1ollP8atvSbPpJ0vCe:rin+uOCB3BWoMDC3j/Ce` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_a6796549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-17 01:16:26"
  condition:
    hash.sha256(0, filesize) == "a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c"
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
 * Generated: 2026-12-17T06:05:53.117030+00:00
 */

rule MalwareBazaar_unknown_001_85faaa7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85faaa7de3ae23bc2c253b3aa876993d36279a180de2432e3aa70dbe6e03041f"
    family = "unknown"
    file_name = "Multi Roblox Account.zip"
    file_type = "zip"
    first_seen = "2026-12-17 06:05:17"
  condition:
    hash.sha256(0, filesize) == "85faaa7de3ae23bc2c253b3aa876993d36279a180de2432e3aa70dbe6e03041f"
}

rule MalwareBazaar_Mirai_002_e8bfbde8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108"
    family = "Mirai"
    file_name = "e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:55"
  condition:
    hash.sha256(0, filesize) == "e8bfbde8e53e30e46a17d7cc85d9634351d8d2012fe1348304074f141351a108"
}

rule MalwareBazaar_Mirai_003_c2357d4d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265"
    family = "Mirai"
    file_name = "c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:49"
  condition:
    hash.sha256(0, filesize) == "c2357d4d6224112c3e4f3dc166d1b09b39dfec286000f0f220f6879210e83265"
}

rule MalwareBazaar_Mirai_004_b3d56aa5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f"
    family = "Mirai"
    file_name = "b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:43"
  condition:
    hash.sha256(0, filesize) == "b3d56aa5ed70f2db3ad7d936788eb344fa9c7fa06ba9afda020c57fae209102f"
}

rule MalwareBazaar_Mirai_005_939e3548
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873"
    family = "Mirai"
    file_name = "939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:38"
  condition:
    hash.sha256(0, filesize) == "939e3548bccdc8a2d786749329534d15a79aab30bac811ef78b118f4c37ac873"
}

rule MalwareBazaar_Mirai_006_7c354dd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe"
    family = "Mirai"
    file_name = "7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:32"
  condition:
    hash.sha256(0, filesize) == "7c354dd552bf16e9647aa5e49e2a93f5503041d019ec9d8a49910fb3f2d784fe"
}

rule MalwareBazaar_Mirai_007_4984c570
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e"
    family = "Mirai"
    file_name = "4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:26"
  condition:
    hash.sha256(0, filesize) == "4984c5700447e618273d53a6eafcd72e71f203b67157bd8a3821f9f6ff80414e"
}

rule MalwareBazaar_Mirai_008_49109f77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d"
    family = "Mirai"
    file_name = "49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:21"
  condition:
    hash.sha256(0, filesize) == "49109f77235dcac06627e9c5657089a0b71395b9658ee1ef1677c18e60814b9d"
}

rule MalwareBazaar_Mirai_009_213192a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec"
    family = "Mirai"
    file_name = "213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:15"
  condition:
    hash.sha256(0, filesize) == "213192a7fdbd06574380100d633e6e14574528ca50fa8f7feccb039e7fba0aec"
}

rule MalwareBazaar_Mirai_010_00759046
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83"
    family = "Mirai"
    file_name = "007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83"
    file_type = "elf"
    first_seen = "2026-12-17 06:00:09"
  condition:
    hash.sha256(0, filesize) == "007590463af38e4b0d679cf6e45bdf52b2aec1f7b42ae72e6598b68c6770ae83"
}

rule MalwareBazaar_Mirai_011_35052d84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85"
    family = "Mirai"
    file_name = "35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85"
    file_type = "elf"
    first_seen = "2026-12-17 05:53:41"
  condition:
    hash.sha256(0, filesize) == "35052d84dda4eba003cb4258201ffc3ee978bff6ef822b8b32451c658f004d85"
}

rule MalwareBazaar_Mirai_012_1b7ad5c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365"
    family = "Mirai"
    file_name = "1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365"
    file_type = "elf"
    first_seen = "2026-12-17 05:53:36"
  condition:
    hash.sha256(0, filesize) == "1b7ad5c0868ecd4b63f9988720c8a5712a8261fbd4f07ad600224e95dfe14365"
}

rule MalwareBazaar_Mirai_013_bf17e159
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313"
    family = "Mirai"
    file_name = "bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313"
    file_type = "elf"
    first_seen = "2026-12-17 05:53:32"
  condition:
    hash.sha256(0, filesize) == "bf17e15925b3188506355ca2978375c8a83949c08afe1c39ef5c8ebf60209313"
}

rule MalwareBazaar_unknown_014_a3e70db0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d"
    family = "unknown"
    file_name = "a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d"
    file_type = "sh"
    first_seen = "2026-12-17 05:52:38"
  condition:
    hash.sha256(0, filesize) == "a3e70db028ace9fa60a2d9a390128d67c1972f08e62aeb7801691c6298c0808d"
}

rule MalwareBazaar_unknown_015_4bb1b786
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74"
    family = "unknown"
    file_name = "4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74"
    file_type = "sh"
    first_seen = "2026-12-17 05:52:35"
  condition:
    hash.sha256(0, filesize) == "4bb1b7867bc9c0db17c6c2d0495da502c5bc16f2aede46e6fafa2600854e9a74"
}

rule MalwareBazaar_Mirai_016_32939cc0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32939cc0eab14caddfe164c74a21ad1cd053445f7a94dd5ef106d25a0d97625f"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-17 05:41:15"
  condition:
    hash.sha256(0, filesize) == "32939cc0eab14caddfe164c74a21ad1cd053445f7a94dd5ef106d25a0d97625f"
}

rule MalwareBazaar_Mirai_017_4edd8a8e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4edd8a8ec2f63c484518aa44097aacac39f04115162250d7b5e0501e77cc20d9"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-17 05:41:03"
  condition:
    hash.sha256(0, filesize) == "4edd8a8ec2f63c484518aa44097aacac39f04115162250d7b5e0501e77cc20d9"
}

rule MalwareBazaar_Meterpreter_018_419c5aea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "419c5aea5acf08cfd9a912b58edc7fd576d6b3cbbfe7e0dcdddafb2a81a5b941"
    family = "Meterpreter"
    file_name = "09eed5725bef7393c9cc82e02b2ceed6.exe"
    file_type = "exe"
    first_seen = "2026-12-17 05:30:10"
  condition:
    hash.sha256(0, filesize) == "419c5aea5acf08cfd9a912b58edc7fd576d6b3cbbfe7e0dcdddafb2a81a5b941"
}

rule MalwareBazaar_unknown_019_b5dccc12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5dccc12b7f45a10e3dce85ceeb4edc01f0fdfeab8f2940c75b834685bad694b"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-17 05:24:42"
  condition:
    hash.sha256(0, filesize) == "b5dccc12b7f45a10e3dce85ceeb4edc01f0fdfeab8f2940c75b834685bad694b"
}

rule MalwareBazaar_VShell_020_83d55830
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056"
    family = "VShell"
    file_name = "094343031f4d5d44a2dba815f619d917.exe"
    file_type = "exe"
    first_seen = "2026-12-17 04:35:13"
  condition:
    hash.sha256(0, filesize) == "83d5583050897137be57444688607c25c3a340ad40851a75578e468321be4056"
}

rule MalwareBazaar_Mirai_021_a56324ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba"
    family = "Mirai"
    file_name = "ppc440"
    file_type = "elf"
    first_seen = "2026-12-17 04:09:04"
  condition:
    hash.sha256(0, filesize) == "a56324ee63e11478ed79f6534e4d47347fe09cb96f93b076713afe0e87f4baba"
}

rule MalwareBazaar_unknown_022_bcf3aac1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab"
    family = "unknown"
    file_name = "roblox-tools.zip"
    file_type = "zip"
    first_seen = "2026-12-17 04:06:41"
  condition:
    hash.sha256(0, filesize) == "bcf3aac1371c9423c6d1f6ba63da789f7aba5dca6fd4ef9df86b8ab5ffaeedab"
}

rule MalwareBazaar_Mirai_023_0799e1d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-17 03:54:04"
  condition:
    hash.sha256(0, filesize) == "0799e1d600b18f9a67e04fcba6d8520efe9b4ff2d5b57ede0847fdb75cf42fe4"
}

rule MalwareBazaar_unknown_024_f65ff7f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e"
    family = "unknown"
    file_name = "bot_arm5.u"
    file_type = "elf"
    first_seen = "2026-12-17 03:42:15"
  condition:
    hash.sha256(0, filesize) == "f65ff7f9a35cd054ed86bbc4df97cfe7802c448349016008a0c213ef918ff52e"
}

rule MalwareBazaar_unknown_025_d4796c79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4796c795317b8a20d32a06fef27d04eb7153e75df439ff75a38a0e9e1529f74"
    family = "unknown"
    file_name = "bot_arm5.u"
    file_type = "elf"
    first_seen = "2026-12-17 03:42:05"
  condition:
    hash.sha256(0, filesize) == "d4796c795317b8a20d32a06fef27d04eb7153e75df439ff75a38a0e9e1529f74"
}

rule MalwareBazaar_Mirai_026_6ea3bb1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed"
    family = "Mirai"
    file_name = "6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed"
    file_type = "elf"
    first_seen = "2026-12-17 03:41:08"
  condition:
    hash.sha256(0, filesize) == "6ea3bb1e5694786d9f94e505b4fae3c8f3a6c38a13efb610e5b200dfe31258ed"
}

rule MalwareBazaar_DDoSAgent_027_ffcb35e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9"
    family = "DDoSAgent"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-17 03:17:57"
  condition:
    hash.sha256(0, filesize) == "ffcb35e0019a2c80d06608721844773ffb05fd562a2dbafed7e04b60cfc75bf9"
}

rule MalwareBazaar_DDoSAgent_028_19b30855
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff"
    family = "DDoSAgent"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-17 03:17:49"
  condition:
    hash.sha256(0, filesize) == "19b30855324e89da408a3929ba7b454797d21184a4bb594e0daf4176050f30ff"
}

rule MalwareBazaar_unknown_029_009f501c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f"
    family = "unknown"
    file_name = "009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f"
    file_type = "elf"
    first_seen = "2026-12-17 03:12:31"
  condition:
    hash.sha256(0, filesize) == "009f501cfaebe3556afe601ee4ab38968839ca998b8881a174aa0c14500ddb9f"
}

rule MalwareBazaar_Mirai_030_5b80f4cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8"
    family = "Mirai"
    file_name = "5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8"
    file_type = "elf"
    first_seen = "2026-12-17 02:38:46"
  condition:
    hash.sha256(0, filesize) == "5b80f4ccb7cd3057e0a922716a38f51aa6f83d50063c5d5b59d60a2b80456af8"
}

rule MalwareBazaar_unknown_031_7e77ac72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e77ac72de83a458e90c8317aea7f5871fbbfc46acdf7e45112eb9b0c5ab9fef"
    family = "unknown"
    file_name = "file"
    file_type = "exe"
    first_seen = "2026-12-17 02:23:10"
  condition:
    hash.sha256(0, filesize) == "7e77ac72de83a458e90c8317aea7f5871fbbfc46acdf7e45112eb9b0c5ab9fef"
}

rule MalwareBazaar_unknown_032_548b94fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "548b94fcf87e72f10f553c691b6030210ad8d8e67f6195f25f752ba5f164030a"
    family = "unknown"
    file_name = "wordpress.a64"
    file_type = "elf"
    first_seen = "2026-12-17 02:03:10"
  condition:
    hash.sha256(0, filesize) == "548b94fcf87e72f10f553c691b6030210ad8d8e67f6195f25f752ba5f164030a"
}

rule MalwareBazaar_unknown_033_6303acdf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6303acdf8ee695c5d7dfe76e524004ac36727097e8859eb98c7b11051c05e52a"
    family = "unknown"
    file_name = "wordpress.i686"
    file_type = "elf"
    first_seen = "2026-12-17 02:03:04"
  condition:
    hash.sha256(0, filesize) == "6303acdf8ee695c5d7dfe76e524004ac36727097e8859eb98c7b11051c05e52a"
}

rule MalwareBazaar_unknown_034_48f07549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48f0754998c9371c6c1b207ff29bf4ad156fc464e441024b0f59af5f06e767b7"
    family = "unknown"
    file_name = "wordpress.x86_64"
    file_type = "elf"
    first_seen = "2026-12-17 02:02:57"
  condition:
    hash.sha256(0, filesize) == "48f0754998c9371c6c1b207ff29bf4ad156fc464e441024b0f59af5f06e767b7"
}

rule MalwareBazaar_unknown_035_8c4066f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c4066f3cb89e7bdbcc45170849a0caff73ad4d9787637195238d54c4979e6bc"
    family = "unknown"
    file_name = "dmips"
    file_type = "elf"
    first_seen = "2026-12-17 02:02:51"
  condition:
    hash.sha256(0, filesize) == "8c4066f3cb89e7bdbcc45170849a0caff73ad4d9787637195238d54c4979e6bc"
}

rule MalwareBazaar_unknown_036_a2148458
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a21484580a3084b25a6ad722e7ce1e4a40d5e931a5315eff16da6913fe8e7822"
    family = "unknown"
    file_name = "q4w8z.w64o"
    file_type = "exe"
    first_seen = "2026-12-17 02:02:45"
  condition:
    hash.sha256(0, filesize) == "a21484580a3084b25a6ad722e7ce1e4a40d5e931a5315eff16da6913fe8e7822"
}

rule MalwareBazaar_unknown_037_197d8ac3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b"
    family = "unknown"
    file_name = "w32"
    file_type = "exe"
    first_seen = "2026-12-17 02:02:12"
  condition:
    hash.sha256(0, filesize) == "197d8ac30ee42dc19a2bb0966dae0206266f1041151140c291e0bb86ac498d2b"
}

rule MalwareBazaar_unknown_038_d2a442be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80"
    family = "unknown"
    file_name = "servd.ps1"
    file_type = "ps1"
    first_seen = "2026-12-17 02:02:05"
  condition:
    hash.sha256(0, filesize) == "d2a442be9df41be25b2b471719568e22043d91c04720d1f2de8b7e2747743e80"
}

rule MalwareBazaar_unknown_039_ddaf9f46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"
    family = "unknown"
    file_name = "wdcore.dll"
    file_type = "exe"
    first_seen = "2026-12-17 02:01:58"
  condition:
    hash.sha256(0, filesize) == "ddaf9f4664713b272f78f1d9adc97e0600dd054a04976ae8bcf92081670773cf"
}

rule MalwareBazaar_unknown_040_6a47ec27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"
    family = "unknown"
    file_name = "Svc.exe"
    file_type = "exe"
    first_seen = "2026-12-17 02:01:46"
  condition:
    hash.sha256(0, filesize) == "6a47ec2760e8984be11038e2ef76224215c839a11468a7dae459049eac7d94e1"
}

rule MalwareBazaar_unknown_041_2cd36646
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cd36646cfdd0362dc88a6b867415d9767c7d9ec30b00fbaefc0d257f07cb22e"
    family = "unknown"
    file_name = "FACEIT_Installer64.exe"
    file_type = "exe"
    first_seen = "2026-12-17 01:57:07"
  condition:
    hash.sha256(0, filesize) == "2cd36646cfdd0362dc88a6b867415d9767c7d9ec30b00fbaefc0d257f07cb22e"
}

rule MalwareBazaar_Prometei_042_08a1dd39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08a1dd3966cbb1b53c3b98f0a5b8e4653803e1b26d24dc0a9e329b1c34f3f41e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:57:04"
  condition:
    hash.sha256(0, filesize) == "08a1dd3966cbb1b53c3b98f0a5b8e4653803e1b26d24dc0a9e329b1c34f3f41e"
}

rule MalwareBazaar_VisionBot_043_3da49df0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3da49df09c84618dac46063b4a1f0188a71469c41a03d1d710ed7ce8faad4a60"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-17 01:55:22"
  condition:
    hash.sha256(0, filesize) == "3da49df09c84618dac46063b4a1f0188a71469c41a03d1d710ed7ce8faad4a60"
}

rule MalwareBazaar_DDoSAgent_044_57fa937d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57fa937d0d77695ff4c35e87bfe7501ee21e2b2bdc2f72f5399448d3a6d39b10"
    family = "DDoSAgent"
    file_name = "bot_mips"
    file_type = "elf"
    first_seen = "2026-12-17 01:54:07"
  condition:
    hash.sha256(0, filesize) == "57fa937d0d77695ff4c35e87bfe7501ee21e2b2bdc2f72f5399448d3a6d39b10"
}

rule MalwareBazaar_VisionBot_045_070cda08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "070cda080886748024039c883252ec0b4faa33bc938e78ef8614519879b2c934"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-17 01:54:04"
  condition:
    hash.sha256(0, filesize) == "070cda080886748024039c883252ec0b4faa33bc938e78ef8614519879b2c934"
}

rule MalwareBazaar_Prometei_046_8bead50f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bead50fabce5a790a76f1c4017056367df0a321493d37f923656471e50213f8"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:53:04"
  condition:
    hash.sha256(0, filesize) == "8bead50fabce5a790a76f1c4017056367df0a321493d37f923656471e50213f8"
}

rule MalwareBazaar_unknown_047_a62a452e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a62a452e80d9aea7a2fcf7fb99ab8d1bc71799d796fce84ecfed315d693cb324"
    family = "unknown"
    file_name = "gaytav74.exe"
    file_type = "exe"
    first_seen = "2026-12-17 01:52:34"
  condition:
    hash.sha256(0, filesize) == "a62a452e80d9aea7a2fcf7fb99ab8d1bc71799d796fce84ecfed315d693cb324"
}

rule MalwareBazaar_DDoSAgent_048_f7906865
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f79068659a7cc13397244f0008c2a0486b1ae42a7a0ccfff96eb2ed256730d00"
    family = "DDoSAgent"
    file_name = "bot_mipsel"
    file_type = "elf"
    first_seen = "2026-12-17 01:50:10"
  condition:
    hash.sha256(0, filesize) == "f79068659a7cc13397244f0008c2a0486b1ae42a7a0ccfff96eb2ed256730d00"
}

rule MalwareBazaar_unknown_049_cb674309
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb674309ab2f912a3f32e2a31efcb5438563a6428f28a9b6129afb618866ca41"
    family = "unknown"
    file_name = "bot_arm64"
    file_type = "elf"
    first_seen = "2026-12-17 01:50:06"
  condition:
    hash.sha256(0, filesize) == "cb674309ab2f912a3f32e2a31efcb5438563a6428f28a9b6129afb618866ca41"
}

rule MalwareBazaar_unknown_050_db9a44d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db9a44d3af933bcb6127bbd3ce92b2d6088ede95459ff82e82babd6ffc707578"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:53"
  condition:
    hash.sha256(0, filesize) == "db9a44d3af933bcb6127bbd3ce92b2d6088ede95459ff82e82babd6ffc707578"
}

rule MalwareBazaar_unknown_051_8b130555
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b1305558fedf0463119240bc616127d9cbaf3ce6eff3a8fb8bde9e8a93bed8e"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:52"
  condition:
    hash.sha256(0, filesize) == "8b1305558fedf0463119240bc616127d9cbaf3ce6eff3a8fb8bde9e8a93bed8e"
}

rule MalwareBazaar_unknown_052_6e117567
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:48"
  condition:
    hash.sha256(0, filesize) == "6e117567e4a4781237570583f548ab348b0e84e1e9395d92bf69fb65577c77d1"
}

rule MalwareBazaar_unknown_053_afc89cbb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afc89cbb3fceec22e2f1ee21691e5fd9e0ac393b580fa669fcf6f7c84eca2ff9"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:46"
  condition:
    hash.sha256(0, filesize) == "afc89cbb3fceec22e2f1ee21691e5fd9e0ac393b580fa669fcf6f7c84eca2ff9"
}

rule MalwareBazaar_unknown_054_140596a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "140596a73fb397752bbfd8fac8c72d299239bab652e5e0f3583474ffeaf8fba9"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:42"
  condition:
    hash.sha256(0, filesize) == "140596a73fb397752bbfd8fac8c72d299239bab652e5e0f3583474ffeaf8fba9"
}

rule MalwareBazaar_unknown_055_228c62bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "228c62bfce88937314a864c6e6044bd61e421fb87daf1901de355317aa7d764c"
    family = "unknown"
    file_name = "k"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:40"
  condition:
    hash.sha256(0, filesize) == "228c62bfce88937314a864c6e6044bd61e421fb87daf1901de355317aa7d764c"
}

rule MalwareBazaar_Mirai_056_51f8d367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-17 01:49:04"
  condition:
    hash.sha256(0, filesize) == "51f8d367d4089d08e72d0ac1129f1d0295558aa4e0bbab452138cfd2b9a0561d"
}

rule MalwareBazaar_VisionBot_057_20dff67f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20dff67fb993bb554d00af940b04d14067c120f0e3872cc140429b94f7a4d57d"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-17 01:45:27"
  condition:
    hash.sha256(0, filesize) == "20dff67fb993bb554d00af940b04d14067c120f0e3872cc140429b94f7a4d57d"
}

rule MalwareBazaar_VisionBot_058_8bde9b51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bde9b511abcece5b8599f456ee698014924fdb46937dd972539d05a88a9f955"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-17 01:45:05"
  condition:
    hash.sha256(0, filesize) == "8bde9b511abcece5b8599f456ee698014924fdb46937dd972539d05a88a9f955"
}

rule MalwareBazaar_Mirai_059_c7033dd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c"
    family = "Mirai"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-17 01:43:05"
  condition:
    hash.sha256(0, filesize) == "c7033dd96f1657efd59b1f035faddd6309e1f111c173b0b1c57f83e4758e111c"
}

rule MalwareBazaar_VisionBot_060_0070ccbd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0070ccbd2980765bb0fa5505029210a1439d918a3ff081f8979b3e953603d665"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-17 01:42:20"
  condition:
    hash.sha256(0, filesize) == "0070ccbd2980765bb0fa5505029210a1439d918a3ff081f8979b3e953603d665"
}

rule MalwareBazaar_VisionBot_061_5b56ba30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b56ba3080972c5d3227aafed771194be8b388b9986e21539aba1085d4fa51c3"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-17 01:42:04"
  condition:
    hash.sha256(0, filesize) == "5b56ba3080972c5d3227aafed771194be8b388b9986e21539aba1085d4fa51c3"
}

rule MalwareBazaar_unknown_062_5520eed8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5520eed86b898406e51945f52324f31c70f6ed80229384991e1b1939ceba80cb"
    family = "unknown"
    file_name = "atomic.ppc64"
    file_type = "elf"
    first_seen = "2026-12-17 01:41:09"
  condition:
    hash.sha256(0, filesize) == "5520eed86b898406e51945f52324f31c70f6ed80229384991e1b1939ceba80cb"
}

rule MalwareBazaar_VisionBot_063_58ddc2b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58ddc2b303fc9e44817e521145d8cb2c97963c0b7aa8d7e73cbb147a9cfb93eb"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-17 01:41:04"
  condition:
    hash.sha256(0, filesize) == "58ddc2b303fc9e44817e521145d8cb2c97963c0b7aa8d7e73cbb147a9cfb93eb"
}

rule MalwareBazaar_Prometei_064_f6645983
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6645983701eb10ee7b4b322011fd53b98dd550fd14ed85fdc0d8af54f34afe5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:14"
  condition:
    hash.sha256(0, filesize) == "f6645983701eb10ee7b4b322011fd53b98dd550fd14ed85fdc0d8af54f34afe5"
}

rule MalwareBazaar_VisionBot_065_bbdc8b19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbdc8b19929902dfc814a62375b8dd6ad5ac5b7f7b576ec01cebc60a21727ac6"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:11"
  condition:
    hash.sha256(0, filesize) == "bbdc8b19929902dfc814a62375b8dd6ad5ac5b7f7b576ec01cebc60a21727ac6"
}

rule MalwareBazaar_Mirai_066_661a283a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556"
    family = "Mirai"
    file_name = "t2"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:08"
  condition:
    hash.sha256(0, filesize) == "661a283ade588de76a0b2a9449d9d3c9893d0668936121404f474885253eb556"
}

rule MalwareBazaar_Prometei_067_712e2c8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "712e2c8d26d7865177ca6082a1971b05b7f6835cf934c4d65d2884387e040a0e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:40:05"
  condition:
    hash.sha256(0, filesize) == "712e2c8d26d7865177ca6082a1971b05b7f6835cf934c4d65d2884387e040a0e"
}

rule MalwareBazaar_Mirai_068_5ef26356
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-17 01:38:03"
  condition:
    hash.sha256(0, filesize) == "5ef26356dc93db3d87b89be67cf5ba50817ef22d85b71d558b58a6bad6a5c31e"
}

rule MalwareBazaar_VisionBot_069_473407f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "473407f4d440aa4835fc151fb2d60accd549540eaaf15efe15c7bc1f1b5ef799"
    family = "VisionBot"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-17 01:35:10"
  condition:
    hash.sha256(0, filesize) == "473407f4d440aa4835fc151fb2d60accd549540eaaf15efe15c7bc1f1b5ef799"
}

rule MalwareBazaar_Prometei_070_40948fef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40948fefd84a2d38de2fdc8b49d788b29a09739e5e736a3590ae3a35af23ef73"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:35:07"
  condition:
    hash.sha256(0, filesize) == "40948fefd84a2d38de2fdc8b49d788b29a09739e5e736a3590ae3a35af23ef73"
}

rule MalwareBazaar_Mirai_071_565e9500
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07"
    family = "Mirai"
    file_name = "t7"
    file_type = "elf"
    first_seen = "2026-12-17 01:35:04"
  condition:
    hash.sha256(0, filesize) == "565e950045097b26ad6058b1f180dfe54ae2e1e3cce026310e52adc3d5454e07"
}

rule MalwareBazaar_VisionBot_072_d578200b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d578200ba1169e3eb261003e25538d867ae6e3a9feaabbcea6a1d72406428ffa"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:21"
  condition:
    hash.sha256(0, filesize) == "d578200ba1169e3eb261003e25538d867ae6e3a9feaabbcea6a1d72406428ffa"
}

rule MalwareBazaar_Prometei_073_ea7f0a3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea7f0a3a198b8ce6bbc85b6f78df300252fad763688851a5f38a95419f4b038e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:12"
  condition:
    hash.sha256(0, filesize) == "ea7f0a3a198b8ce6bbc85b6f78df300252fad763688851a5f38a95419f4b038e"
}

rule MalwareBazaar_VisionBot_074_6f5a39fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f5a39fd5381850aed4c3bd8aa8c453cc60a50030e984205551093f99d875f77"
    family = "VisionBot"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:10"
  condition:
    hash.sha256(0, filesize) == "6f5a39fd5381850aed4c3bd8aa8c453cc60a50030e984205551093f99d875f77"
}

rule MalwareBazaar_VisionBot_075_58188174
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5818817432570f8617c60b5b4914fdc3429268a0347246e9a3a2a203800e2367"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:06"
  condition:
    hash.sha256(0, filesize) == "5818817432570f8617c60b5b4914fdc3429268a0347246e9a3a2a203800e2367"
}

rule MalwareBazaar_Mirai_076_10fccc9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10fccc9c3a61a092ab42ab6aef02554669495cbcf5532ec8cfc1ece66c51e3ce"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-17 01:32:04"
  condition:
    hash.sha256(0, filesize) == "10fccc9c3a61a092ab42ab6aef02554669495cbcf5532ec8cfc1ece66c51e3ce"
}

rule MalwareBazaar_Mirai_077_e92ed248
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e92ed2483ebf5e4d732dcf79458d8fca17f6f14441574fbddbb086d96a693c14"
    family = "Mirai"
    file_name = "mips64"
    file_type = "elf"
    first_seen = "2026-12-17 01:30:05"
  condition:
    hash.sha256(0, filesize) == "e92ed2483ebf5e4d732dcf79458d8fca17f6f14441574fbddbb086d96a693c14"
}

rule MalwareBazaar_VisionBot_078_308e695e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "308e695e8ae06e892396a4123189cd512e1beb1231c625e5a3a117f3a4f89e7e"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-17 01:29:21"
  condition:
    hash.sha256(0, filesize) == "308e695e8ae06e892396a4123189cd512e1beb1231c625e5a3a117f3a4f89e7e"
}

rule MalwareBazaar_VisionBot_079_d45d149a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-17 01:29:04"
  condition:
    hash.sha256(0, filesize) == "d45d149a10ae0017c30aa38c9b8a6ad2e88e5faf7d305525ab17ec9dc09bc3ea"
}

rule MalwareBazaar_unknown_080_e9be4f2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9be4f2b47f76922438911810d7b0a935174439c49e9bb62e460ff5589870f83"
    family = "unknown"
    file_name = "wdx_x64.sh"
    file_type = "sh"
    first_seen = "2026-12-17 01:28:11"
  condition:
    hash.sha256(0, filesize) == "e9be4f2b47f76922438911810d7b0a935174439c49e9bb62e460ff5589870f83"
}

rule MalwareBazaar_VisionBot_081_627cbc53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "627cbc539f1eea3097cb1fbebe5b87e214ae2a3bda3de8b1f4ef989a4050a9d6"
    family = "VisionBot"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-17 01:28:07"
  condition:
    hash.sha256(0, filesize) == "627cbc539f1eea3097cb1fbebe5b87e214ae2a3bda3de8b1f4ef989a4050a9d6"
}

rule MalwareBazaar_VisionBot_082_518eb4eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "518eb4ebda3757cb0c6c1c4bcf0b83f2218f51a76664e150868078ad06574403"
    family = "VisionBot"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-17 01:28:04"
  condition:
    hash.sha256(0, filesize) == "518eb4ebda3757cb0c6c1c4bcf0b83f2218f51a76664e150868078ad06574403"
}

rule MalwareBazaar_unknown_083_161345cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "161345cd81c68110a949375efe5012a16d32b6388f4092b3611371ed84dfe185"
    family = "unknown"
    file_name = "atomic.x86"
    file_type = "elf"
    first_seen = "2026-12-17 01:26:05"
  condition:
    hash.sha256(0, filesize) == "161345cd81c68110a949375efe5012a16d32b6388f4092b3611371ed84dfe185"
}

rule MalwareBazaar_VisionBot_084_9fdd242c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fdd242cfb2aef1e8dbb81f568349f370360f0c20a9f7e2a65f071c90d95e1f6"
    family = "VisionBot"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-17 01:25:10"
  condition:
    hash.sha256(0, filesize) == "9fdd242cfb2aef1e8dbb81f568349f370360f0c20a9f7e2a65f071c90d95e1f6"
}

rule MalwareBazaar_unknown_085_3264bbf2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3264bbf2f1d6b970c658de6f2192cb934e300d95e9f4a8a3e73f440822694993"
    family = "unknown"
    file_name = "atomic.x64"
    file_type = "elf"
    first_seen = "2026-12-17 01:25:06"
  condition:
    hash.sha256(0, filesize) == "3264bbf2f1d6b970c658de6f2192cb934e300d95e9f4a8a3e73f440822694993"
}

rule MalwareBazaar_VisionBot_086_29b5ca3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29b5ca3cdf166ddeb9f21f6cbd0d426b9baaf97a8348ef4c5510235c53cfad83"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:29"
  condition:
    hash.sha256(0, filesize) == "29b5ca3cdf166ddeb9f21f6cbd0d426b9baaf97a8348ef4c5510235c53cfad83"
}

rule MalwareBazaar_unknown_087_b5e424ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5e424ab461b697a271cc7918485eb0c6e70e7f1dbcc0a0610fb838a4e3ad3d9"
    family = "unknown"
    file_name = "s"
    file_type = "sh"
    first_seen = "2026-12-17 01:24:13"
  condition:
    hash.sha256(0, filesize) == "b5e424ab461b697a271cc7918485eb0c6e70e7f1dbcc0a0610fb838a4e3ad3d9"
}

rule MalwareBazaar_Mirai_088_14c18e0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14c18e0cbe394702c024384d57da5e3d618d9aa7161eea108885e098e2cda2c4"
    family = "Mirai"
    file_name = "t5"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:09"
  condition:
    hash.sha256(0, filesize) == "14c18e0cbe394702c024384d57da5e3d618d9aa7161eea108885e098e2cda2c4"
}

rule MalwareBazaar_VisionBot_089_c2066f85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2066f85d73e194355aed8c0f635b228bd9b01130eeabcd58a533a6e47bfd7af"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:07"
  condition:
    hash.sha256(0, filesize) == "c2066f85d73e194355aed8c0f635b228bd9b01130eeabcd58a533a6e47bfd7af"
}

rule MalwareBazaar_Mirai_090_19562ad2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19562ad279d122cc674d68f98c2d491f062def0b1201ec6e40371840b9e7ba91"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-17 01:24:04"
  condition:
    hash.sha256(0, filesize) == "19562ad279d122cc674d68f98c2d491f062def0b1201ec6e40371840b9e7ba91"
}

rule MalwareBazaar_unknown_091_4463be78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4463be78b7ad6e75db491bd8795dfc32185c6d286c140bb051bcb388b84a25ea"
    family = "unknown"
    file_name = "file"
    file_type = "exe"
    first_seen = "2026-12-17 01:24:02"
  condition:
    hash.sha256(0, filesize) == "4463be78b7ad6e75db491bd8795dfc32185c6d286c140bb051bcb388b84a25ea"
}

rule MalwareBazaar_VisionBot_092_29f3712d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29f3712df55d298700ca0ab1e192a6ee6e79bc6c8cc1b9d4b523a839a4bb77ba"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-17 01:22:26"
  condition:
    hash.sha256(0, filesize) == "29f3712df55d298700ca0ab1e192a6ee6e79bc6c8cc1b9d4b523a839a4bb77ba"
}

rule MalwareBazaar_VisionBot_093_8198e677
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8198e67740fc17a74b5688297806b97d37d1a98c97b3d304625ba82736b1739a"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-17 01:22:07"
  condition:
    hash.sha256(0, filesize) == "8198e67740fc17a74b5688297806b97d37d1a98c97b3d304625ba82736b1739a"
}

rule MalwareBazaar_Prometei_094_d82ed4c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d82ed4c11cee5ccefd12555f2460fd0b34e00dcb38704684657af317c96e175c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-17 01:22:04"
  condition:
    hash.sha256(0, filesize) == "d82ed4c11cee5ccefd12555f2460fd0b34e00dcb38704684657af317c96e175c"
}

rule MalwareBazaar_VisionBot_095_359aa961
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "359aa9610f16c14e2c7d83ae0f776832154fa21ba87041eddc1d4730add3bd89"
    family = "VisionBot"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-17 01:19:09"
  condition:
    hash.sha256(0, filesize) == "359aa9610f16c14e2c7d83ae0f776832154fa21ba87041eddc1d4730add3bd89"
}

rule MalwareBazaar_unknown_096_f76a8263
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f76a82636721ec990e6c440dc75c039a2aaf8cd62f7f17e1ec94f587b32a58c7"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-17 01:19:06"
  condition:
    hash.sha256(0, filesize) == "f76a82636721ec990e6c440dc75c039a2aaf8cd62f7f17e1ec94f587b32a58c7"
}

rule MalwareBazaar_Mirai_097_7523f958
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7523f958f1e825f372e6e58184810f3c746ab10912b67695889f21e4adb6064d"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-17 01:19:04"
  condition:
    hash.sha256(0, filesize) == "7523f958f1e825f372e6e58184810f3c746ab10912b67695889f21e4adb6064d"
}

rule MalwareBazaar_unknown_098_87553d93
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87553d936d37e3f701ac7869f46ae50d26875f4af7ac5f2495d918b02529c7b3"
    family = "unknown"
    file_name = "atomic.aarch64"
    file_type = "elf"
    first_seen = "2026-12-17 01:17:09"
  condition:
    hash.sha256(0, filesize) == "87553d936d37e3f701ac7869f46ae50d26875f4af7ac5f2495d918b02529c7b3"
}

rule MalwareBazaar_VisionBot_099_a043678f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a043678fceb1a4ef98b154994637c776e7cc368a55d2d2c6f6e011fa40a8163c"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-17 01:17:07"
  condition:
    hash.sha256(0, filesize) == "a043678fceb1a4ef98b154994637c776e7cc368a55d2d2c6f6e011fa40a8163c"
}

rule MalwareBazaar_unknown_100_a6796549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-17 01:16:26"
  condition:
    hash.sha256(0, filesize) == "a67965499423c1ae65fdc13960bc1cb851376a6ed1c97ad3cee5f9d606e1b46c"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
