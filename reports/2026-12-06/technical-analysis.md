# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-06

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 661 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 661 |
| Unique family labels | 7 |
| Unique file types | 6 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 48 |
| Mirai | 37 |
| CoinMiner | 9 |
| Ngioweb | 2 |
| AMOS | 2 |
| Gafgyt | 1 |
| WARDENStealer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 73 |
| exe | 12 |
| js | 6 |
| macho | 5 |
| sh | 3 |
| gz | 1 |

## Per-Sample Analysis

### Sample 1: `76ead2b7aeae0c38`

| Field | Value |
|---|---|
| SHA-256 | `76ead2b7aeae0c3865ea28797d61e5be5d23b5e034f06c0ee7725433673cc74f` |
| Family label | `unknown` |
| File name | `macho_76ead2b7aeae.bin` |
| File type | `macho` |
| First seen | `2026-12-06 07:45:41` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89c75456541ccd4113eb30c000e7daa8` |
| SHA-1 | `a8b40087bfd787f52f7fc22d36f118b531cb28bc` |
| SHA-256 | `76ead2b7aeae0c3865ea28797d61e5be5d23b5e034f06c0ee7725433673cc74f` |
| SHA3-384 | `1c728e7abb78700f7d3d76b3db0f3101ba1d7e4f2d554640f8299dd5f68404e118e8b2a63e873ec9f28b128f228844d4` |
| TLSH | `T14D3612808F5B9197D95941739CDE5B1446703590CE48DDE82312A2AACE3B3E373AB4FE` |
| SSDEEP | `49152:LJuFSaw+YpEUhnkPvR4k/X3Yg2NhjvZ5Gh1uJCMzYlMDj5UOfo1y8hnWZL9MEPXt:MexzWujjaW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_76ead2b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "76ead2b7aeae0c3865ea28797d61e5be5d23b5e034f06c0ee7725433673cc74f"
    family = "unknown"
    file_name = "macho_76ead2b7aeae.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:45:41"
  condition:
    hash.sha256(0, filesize) == "76ead2b7aeae0c3865ea28797d61e5be5d23b5e034f06c0ee7725433673cc74f"
}
```

### Sample 2: `8af00a0d32a12389`

| Field | Value |
|---|---|
| SHA-256 | `8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be` |
| Family label | `unknown` |
| File name | `8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be` |
| File type | `exe` |
| First seen | `2026-12-06 07:43:47` |
| Reporter | `chka` |
| Tags | `exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `59897df371a48cfb29e61bb60d8ef07a` |
| SHA-1 | `c179c98599b165ebb4b7b3537569dbc1f08b486f` |
| SHA-256 | `8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be` |
| SHA3-384 | `cb3bc564a3ba9f8570369f967065085e55ee8d47fc82fde62780df204dc7b1ffcfd12fd760bd4eaf81181bd2e24b41b1` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T124E53315F880D072E039183619F986B5B03DBD325B6556DFB3E93A381E342E42739A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqM:RLGSThOfTCiFBXmfFs+JMM` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_8af00a0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be"
    family = "unknown"
    file_name = "8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be"
    file_type = "exe"
    first_seen = "2026-12-06 07:43:47"
  condition:
    hash.sha256(0, filesize) == "8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be"
}
```

### Sample 3: `18f8a9d3f8121358`

| Field | Value |
|---|---|
| SHA-256 | `18f8a9d3f81213587e4afa1b4462763deacee6597bdaf86ea51479721f605d16` |
| Family label | `unknown` |
| File name | `macho_18f8a9d3f812.bin` |
| File type | `macho` |
| First seen | `2026-12-06 07:43:39` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bdffb41a4b5054d0b1e6eccfc73814dc` |
| SHA-1 | `93a6a57111f5e9ad7259909539b177b075e4527c` |
| SHA-256 | `18f8a9d3f81213587e4afa1b4462763deacee6597bdaf86ea51479721f605d16` |
| SHA3-384 | `d45ba91e90538a13b0a4ab5a90c954727b6c820c25629f8ddb2c58412f33a967377c3956c30e947f5fb395b9c68c19e6` |
| TLSH | `T15B562320AFFA09B7E8B871312CED1F5F10B06BA15D4869F952709A471CB3BC3625F961` |
| SSDEEP | `49152:M3mblAbJH4N8Vz9Tj2GLzXVLZ4DLhn3xFEo1Lvz77MgHNfk7J7IxQnD9TdGQjXXJ:J+61Lvz7ggBkXV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_18f8a9d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18f8a9d3f81213587e4afa1b4462763deacee6597bdaf86ea51479721f605d16"
    family = "unknown"
    file_name = "macho_18f8a9d3f812.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:43:39"
  condition:
    hash.sha256(0, filesize) == "18f8a9d3f81213587e4afa1b4462763deacee6597bdaf86ea51479721f605d16"
}
```

### Sample 4: `b9970a00880376e4`

| Field | Value |
|---|---|
| SHA-256 | `b9970a00880376e4f4ea49cb763f27589d30b7a66fbfc9dcaae8b622b239fadc` |
| Family label | `Mirai` |
| File name | `linux_arm` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `80e54196906fac11d9a1fb1f800e4b5c` |
| SHA-1 | `72e256806fb1a5d2474f9f11fc99bc02669c1957` |
| SHA-256 | `b9970a00880376e4f4ea49cb763f27589d30b7a66fbfc9dcaae8b622b239fadc` |
| SHA3-384 | `06c08b317e41995538ef6504fbbbf9bb34c311e059c015ea11537e81413e6f89d315515b07d38a080ea09a7b3b72d5cb` |
| TLSH | `T134F14356BAEBCD73CCAD233907678714337588D2AF42AB13610C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtKWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7S4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_b9970a00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9970a00880376e4f4ea49cb763f27589d30b7a66fbfc9dcaae8b622b239fadc"
    family = "Mirai"
    file_name = "linux_arm"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:27"
  condition:
    hash.sha256(0, filesize) == "b9970a00880376e4f4ea49cb763f27589d30b7a66fbfc9dcaae8b622b239fadc"
}
```

### Sample 5: `c874ac2d77a9ad17`

| Field | Value |
|---|---|
| SHA-256 | `c874ac2d77a9ad17bbed3e35d51f62909093088c6c5df01757170b737baceeab` |
| Family label | `unknown` |
| File name | `chisel_mips` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:24` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3193891a5fc53bdc9a6e9d86e3ff6714` |
| SHA-1 | `042f2d13a78cec0ce391d3e8c9f56d78ad03478b` |
| SHA-256 | `c874ac2d77a9ad17bbed3e35d51f62909093088c6c5df01757170b737baceeab` |
| SHA3-384 | `dc0c80625c730b35e2ea4495df43282567579d2790aabd1fcac280119e2ddee51bd2b0f8ce71327c180f68a23aa0c3de` |
| TLSH | `T1F8A6F8177A6CDB0FC628213459B2C9946B791C4A46DBA427F341F309EAF20BD496ECF1` |
| TELFHASH | `t120a0022341d51bc465c74541d92eb3739876d9934e0e304cb9985d0f29bfc91012d427` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:/leqZrC1Iby/3MOq0xRQ9yrJNoeYyB5NHgCAJR9mmSphC+/gzZP6rhcSngnwJnfi:B4dR/gOn2HsGZLf6TRs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_c874ac2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c874ac2d77a9ad17bbed3e35d51f62909093088c6c5df01757170b737baceeab"
    family = "unknown"
    file_name = "chisel_mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:24"
  condition:
    hash.sha256(0, filesize) == "c874ac2d77a9ad17bbed3e35d51f62909093088c6c5df01757170b737baceeab"
}
```

### Sample 6: `666b74d3c0cac811`

| Field | Value |
|---|---|
| SHA-256 | `666b74d3c0cac811d65ec4ed69e8905d303e4690b093e3ee98c9086a3a1d07a7` |
| Family label | `Mirai` |
| File name | `main_mpsl2` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce730eebfdd30407079c41ad6fe5fad9` |
| SHA-1 | `f2c8e59ae5aa91e19566b264cc5d72bb8ec13bb1` |
| SHA-256 | `666b74d3c0cac811d65ec4ed69e8905d303e4690b093e3ee98c9086a3a1d07a7` |
| SHA3-384 | `85b45804e513ddb0dda0450bf2e0e110ab671496efada1c6073af873df1afe1acd1f95e30d0ec3fa8e48f442f6f11597` |
| TLSH | `T1FE155C02BF805FEBC4AFCD30492EC31705EDE8D296D1662971FC4B8CBA5975A4AD7488` |
| TELFHASH | `t148116b3147a125169ba2ce5468ee6763722ed91bdb09ad33d832840d21050f9e627c4f` |
| SSDEEP | `12288:ctadoj+I0S2/GGPEHUxhcvWgpKCaEHWBZawyDcV8WVTKJW7sOXfcAR6dL6HdEa+7:AeDhRolsfIp7DP+CPv3lJEcDR+P` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_666b74d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "666b74d3c0cac811d65ec4ed69e8905d303e4690b093e3ee98c9086a3a1d07a7"
    family = "Mirai"
    file_name = "main_mpsl2"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:21"
  condition:
    hash.sha256(0, filesize) == "666b74d3c0cac811d65ec4ed69e8905d303e4690b093e3ee98c9086a3a1d07a7"
}
```

### Sample 7: `45b6f597b6fdcad7`

| Field | Value |
|---|---|
| SHA-256 | `45b6f597b6fdcad7e304eb5c3ce66c6ff665128db074cc0caee0457cbfc69ea5` |
| Family label | `unknown` |
| File name | `chisel_armv7` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:18` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `994b7024c69cec5d8938b84626ca285e` |
| SHA-1 | `fc1de8cb53126ff0884264a96bf47a55e58896a2` |
| SHA-256 | `45b6f597b6fdcad7e304eb5c3ce66c6ff665128db074cc0caee0457cbfc69ea5` |
| SHA3-384 | `7cd04e029951c34c54d91c79fd6d3e34c3766830e7bca35ece3e38de97c1d8a1daaa0f00bda195a85a5383b2e8829fe3` |
| TLSH | `T156861987B9924A83C5E43676FCBD80C432A31EB99B8766665D04FE383EBE1D90D35314` |
| TELFHASH | `t1451129a7da594bcc1bd8d3c8abce216c45e934f9071023fdcd5c635b5a83491724d916` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:i96dC41ra/NBOhaWiE/efBxIx3YnpDerhcXaPcfDyBtFCq4K:S6dn1ENBuaPmeVa8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_45b6f597
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45b6f597b6fdcad7e304eb5c3ce66c6ff665128db074cc0caee0457cbfc69ea5"
    family = "unknown"
    file_name = "chisel_armv7"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:18"
  condition:
    hash.sha256(0, filesize) == "45b6f597b6fdcad7e304eb5c3ce66c6ff665128db074cc0caee0457cbfc69ea5"
}
```

### Sample 8: `c7aaa68894227d9a`

| Field | Value |
|---|---|
| SHA-256 | `c7aaa68894227d9a1d236320cf80e68a0f27cdf1357408eb8459364596c4b907` |
| Family label | `Mirai` |
| File name | `main_musl_mpsl` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `981f4ea027692472e2d2229a12fed9b7` |
| SHA-1 | `aaa2a297230e63a7cb25d6c241e65a37c1e2eb92` |
| SHA-256 | `c7aaa68894227d9a1d236320cf80e68a0f27cdf1357408eb8459364596c4b907` |
| SHA3-384 | `40b53fc2bb4914d9b10995c04d5db668e7f7e9f7b41fb59e0e1669013acf98d003abd4366bb963822523dc213ebad820` |
| TLSH | `T1BFF32B49BE645FEBC05FCE70062E831716DDA48A93F5633E727CCE8C399A24949D3894` |
| TELFHASH | `t12b3110314a720817d6e2d95098ea1761e20dc916ae51ef33ce36c18d54150aee707c5f` |
| SSDEEP | `3072:qPPNmUSTmxfzxpyPvHS9hzMQw//RgWPSz6/cUvUTN:MPNmHyzx8y9t5GR06/cNR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_c7aaa688
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7aaa68894227d9a1d236320cf80e68a0f27cdf1357408eb8459364596c4b907"
    family = "Mirai"
    file_name = "main_musl_mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:15"
  condition:
    hash.sha256(0, filesize) == "c7aaa68894227d9a1d236320cf80e68a0f27cdf1357408eb8459364596c4b907"
}
```

### Sample 9: `3b9b8b0356c19c44`

| Field | Value |
|---|---|
| SHA-256 | `3b9b8b0356c19c44e2f47eeb41f24d0fa009929178e63093c800c273141d8ad3` |
| Family label | `Mirai` |
| File name | `main_dbg2` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2348b3fb436fad305901aa49ba3f60e6` |
| SHA-1 | `3fb0026ac06e028950721dbf3fa0093f95af5320` |
| SHA-256 | `3b9b8b0356c19c44e2f47eeb41f24d0fa009929178e63093c800c273141d8ad3` |
| SHA3-384 | `2b50790724650c6f270643bac83072c3d2e3f4e9e3e381341df05205f818582dfc8801d2bf99907d95f3b0e5b5e53249` |
| TLSH | `T1D2F31A4AEEA41EEBC05FCE70462EC30715DEA89A92F4633E3278DD8C759E24549D3894` |
| SSDEEP | `3072:gZRxQR3NbIxROeBzfLBM2SWeKebnzyx5x6v/182e7/HphTKh:gbxQRNbI5zDBM2vgnAnA1W/HpEh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_3b9b8b03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b9b8b0356c19c44e2f47eeb41f24d0fa009929178e63093c800c273141d8ad3"
    family = "Mirai"
    file_name = "main_dbg2"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:12"
  condition:
    hash.sha256(0, filesize) == "3b9b8b0356c19c44e2f47eeb41f24d0fa009929178e63093c800c273141d8ad3"
}
```

### Sample 10: `6042a84529958a04`

| Field | Value |
|---|---|
| SHA-256 | `6042a84529958a04a2d46384139da3ef016bf9498e791cd5e34dfecec2baa1d2` |
| Family label | `unknown` |
| File name | `chisel_armv5` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a0127ceefa809769afd428e9eb2dc3cd` |
| SHA-1 | `3f90fd241e9422cc447b5ccdcb87d72507f37e6f` |
| SHA-256 | `6042a84529958a04a2d46384139da3ef016bf9498e791cd5e34dfecec2baa1d2` |
| SHA3-384 | `307c378131bee17b79dbb407f50072355fb7de5e9f17e2f5a5cada27a88ef4d24211cc2a6264846db079cc7fdd3e82f9` |
| TLSH | `T170861987B9924983C5E82677FCBD80C832A31EB99B8716665D04FE383EBE5D90D35314` |
| TELFHASH | `t1131136b3cea647dc26e48388c58f505e8aec357a0b5057eace58935f5487681b25e423` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:NYEZoYWA31VHXkgTz/6YJvB+AMbDBx4eJpJjEDerhcyaXlDLDWCq4:VZP3Hp//bJvtMbAgpda9/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_6042a845
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6042a84529958a04a2d46384139da3ef016bf9498e791cd5e34dfecec2baa1d2"
    family = "unknown"
    file_name = "chisel_armv5"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:09"
  condition:
    hash.sha256(0, filesize) == "6042a84529958a04a2d46384139da3ef016bf9498e791cd5e34dfecec2baa1d2"
}
```

### Sample 11: `8d11bd36a91f28e3`

| Field | Value |
|---|---|
| SHA-256 | `8d11bd36a91f28e3e85d53e90608b14c8805f99b8cb9a2550e904f0884ba2c35` |
| Family label | `unknown` |
| File name | `linux_arm` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad402436dd1e4dee7bbcf42fd3114929` |
| SHA-1 | `6c79fa5253c321a5544db883238a050c2024eddb` |
| SHA-256 | `8d11bd36a91f28e3e85d53e90608b14c8805f99b8cb9a2550e904f0884ba2c35` |
| SHA3-384 | `440879e79aed1a1d5f9c0b922c681c49cf08d25510ae414406084856d61c59fea0b53677d86ef7f0c0bd0abf32987100` |
| TLSH | `T1E9E13482BDD6CE3BCCA9627A1673C6203372C951AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs9Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvIg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_8d11bd36
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d11bd36a91f28e3e85d53e90608b14c8805f99b8cb9a2550e904f0884ba2c35"
    family = "unknown"
    file_name = "linux_arm"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:06"
  condition:
    hash.sha256(0, filesize) == "8d11bd36a91f28e3e85d53e90608b14c8805f99b8cb9a2550e904f0884ba2c35"
}
```

### Sample 12: `cfe3624729109823`

| Field | Value |
|---|---|
| SHA-256 | `cfe36247291098231c8ec93e686ee048635d7f14df26409cd2e4e6f0a5fd5e95` |
| Family label | `Mirai` |
| File name | `main_mpsl3` |
| File type | `elf` |
| First seen | `2026-12-06 07:43:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf28eab3ab6fc1538a6a63b200890afc` |
| SHA-1 | `0071cc0e2d15de2f69af56124c4221e70cfa088f` |
| SHA-256 | `cfe36247291098231c8ec93e686ee048635d7f14df26409cd2e4e6f0a5fd5e95` |
| SHA3-384 | `8eba3a50d1e2787a6b3dd39395b070d7937f79970061a11d9584a4300e0442879e664281d138485d269b33d69907ebc0` |
| TLSH | `T15D055B03EF405FEBC4AFCD70492EC30705DDA8D756D5A62972FC4A8CBA5A65A0BD3488` |
| SSDEEP | `12288:7VylGj5Icy9/+SPkHURh0f+IJqa9rHWBZawPvcVcWVDKJ2jApXfUAR6dr6HdEq+t:2KOSLYovVfoN4KSApxe` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_cfe36247
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfe36247291098231c8ec93e686ee048635d7f14df26409cd2e4e6f0a5fd5e95"
    family = "Mirai"
    file_name = "main_mpsl3"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:03"
  condition:
    hash.sha256(0, filesize) == "cfe36247291098231c8ec93e686ee048635d7f14df26409cd2e4e6f0a5fd5e95"
}
```

### Sample 13: `fd3a251fe6ecf05a`

| Field | Value |
|---|---|
| SHA-256 | `fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc` |
| Family label | `unknown` |
| File name | `fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc` |
| File type | `exe` |
| First seen | `2026-12-06 07:42:47` |
| Reporter | `chka` |
| Tags | `exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb83906295bbe17a63f190033e1996fb` |
| SHA-1 | `f6622c422561b88a13ae2cf6a4f44ab6e090ebfe` |
| SHA-256 | `fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc` |
| SHA3-384 | `73b9d3dd39e7c205d7a669c4dd5b67b4dd4a40e69ca5b290116070ffff437090d71357b399437e93409b8f0b75981215` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T18EE53316F8C0D072E039183619F986B5B03DBD32176556DFB3A93A381E342E42779A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqa:RLGSThOfTCiFBXmfFs+JMa` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_fd3a251f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc"
    family = "unknown"
    file_name = "fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc"
    file_type = "exe"
    first_seen = "2026-12-06 07:42:47"
  condition:
    hash.sha256(0, filesize) == "fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc"
}
```

### Sample 14: `6672f1f9c6458f60`

| Field | Value |
|---|---|
| SHA-256 | `6672f1f9c6458f601f2f2f680bd8bb78a98710df52083abfe7e1f705ccacd634` |
| Family label | `unknown` |
| File name | `getchisel.sh` |
| File type | `sh` |
| First seen | `2026-12-06 07:41:58` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6281f8e71d4954c8335aa45812600291` |
| SHA-1 | `5be2ebcefe8356aa4d7c3ad12458725696e64ab9` |
| SHA-256 | `6672f1f9c6458f601f2f2f680bd8bb78a98710df52083abfe7e1f705ccacd634` |
| SHA3-384 | `ae081bb0673a48e278f3b3f89788f4f607aa00efd0254ff60bca7568d795618cdbcceb87e0d0bf6ab39eacf6ca42864d` |
| TLSH | `T126F02EE6774450653AFBB5C8915B280CB4E7A6D45D37FD18753055D0D80D946628B42C` |
| SSDEEP | `12:UuFU6RFrecf2IiBArdenvVdnjywWVHFJij:UIzRFV3DdenDjywGHM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_6672f1f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6672f1f9c6458f601f2f2f680bd8bb78a98710df52083abfe7e1f705ccacd634"
    family = "unknown"
    file_name = "getchisel.sh"
    file_type = "sh"
    first_seen = "2026-12-06 07:41:58"
  condition:
    hash.sha256(0, filesize) == "6672f1f9c6458f601f2f2f680bd8bb78a98710df52083abfe7e1f705ccacd634"
}
```

### Sample 15: `92818267e9fbfa19`

| Field | Value |
|---|---|
| SHA-256 | `92818267e9fbfa1938e5b9f968cf9112f29f1d6d31ff5fdb1707e46f16dd6226` |
| Family label | `unknown` |
| File name | `s.sh` |
| File type | `sh` |
| First seen | `2026-12-06 07:41:53` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8b5f156131f0252d629843d4084f1b3` |
| SHA-1 | `4ca8dfa5ba40a46c9c6831f836ba222eea0606ad` |
| SHA-256 | `92818267e9fbfa1938e5b9f968cf9112f29f1d6d31ff5fdb1707e46f16dd6226` |
| SHA3-384 | `28c635a5c1ea4f3a8fb76c11241db1ab7cb1c530533096e776d10f2815762c82926ee6b9a80609b8559dc3fc96e5e6e6` |
| TLSH | `T19121FEE1FAB1ED32B208C43CFE88A165A68B593F1A292587C0939D30652E6CA7000F10` |
| SSDEEP | `24:HTT9gVLFXaFWga7+o5EwKHs50rlfXzUCl3v:HOHaFWN7FYGO/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_92818267
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92818267e9fbfa1938e5b9f968cf9112f29f1d6d31ff5fdb1707e46f16dd6226"
    family = "unknown"
    file_name = "s.sh"
    file_type = "sh"
    first_seen = "2026-12-06 07:41:53"
  condition:
    hash.sha256(0, filesize) == "92818267e9fbfa1938e5b9f968cf9112f29f1d6d31ff5fdb1707e46f16dd6226"
}
```

### Sample 16: `dd9b9f10634d724e`

| Field | Value |
|---|---|
| SHA-256 | `dd9b9f10634d724edb74b6f634b35665acc82c10ca1ed1364337b3e84b3f5da5` |
| Family label | `Ngioweb` |
| File name | `main_armel` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:51` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Ngioweb` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b574fe4ae4f1b9f7277d3d7dc1bbf34` |
| SHA-1 | `24cd65d038eae98cf581c4ac32d0840dba5db67b` |
| SHA-256 | `dd9b9f10634d724edb74b6f634b35665acc82c10ca1ed1364337b3e84b3f5da5` |
| SHA3-384 | `7692dade29b4b08ecb267196143d33ac79c3702e58e05fd3b94712b7f6ce0f331035acc42654e81dc9478d04651bc041` |
| TLSH | `T190B309A5F890CF62CAD5267AFB5E428C33130B78D3D93102DD159F3567EB95A0E3A902` |
| TELFHASH | `t149e0d816ff65574c6bf25094d2e6c906fef432dd432471068f54f22f2843f123619621` |
| SSDEEP | `3072:s36iZOEnVItugx9YMbbwaxsrV6y08qi7diXKzP:s3h/nVIbAMnPx2VpjTzP` |

#### Technical Assessment

- The sample is tracked as `Ngioweb` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Ngioweb_016_dd9b9f10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd9b9f10634d724edb74b6f634b35665acc82c10ca1ed1364337b3e84b3f5da5"
    family = "Ngioweb"
    file_name = "main_armel"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:51"
  condition:
    hash.sha256(0, filesize) == "dd9b9f10634d724edb74b6f634b35665acc82c10ca1ed1364337b3e84b3f5da5"
}
```

### Sample 17: `d589ebf8db990118`

| Field | Value |
|---|---|
| SHA-256 | `d589ebf8db9901182598ba342b8a1f34756c2a93cde5c28ff17d11320a3184de` |
| Family label | `unknown` |
| File name | `macho_d589ebf8db99.bin` |
| File type | `macho` |
| First seen | `2026-12-06 07:41:50` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1519e83d5cb9440686761f4e9ef53303` |
| SHA-1 | `9c29e23f909d4f31f4b079d4a81e7dccaed002a3` |
| SHA-256 | `d589ebf8db9901182598ba342b8a1f34756c2a93cde5c28ff17d11320a3184de` |
| SHA3-384 | `e7df4f99678c89f332a91c52f0b3cb885327c335aa72c939b4e88736a76c3859150bf8569a34439e67931613e2a7f0fd` |
| TLSH | `T1FF4623975E7B221AF8BA4171781A0F0D355062590E0CF6F6A734D2423E3BBE356F7226` |
| SSDEEP | `49152:Wnc2x3fbXOAlpvGpKr5163cMrWCgTuQYlMBLcq14gjC8Mg4to6qTZ3epKj1BYFcY:Ofbj14A7sT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_d589ebf8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d589ebf8db9901182598ba342b8a1f34756c2a93cde5c28ff17d11320a3184de"
    family = "unknown"
    file_name = "macho_d589ebf8db99.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:41:50"
  condition:
    hash.sha256(0, filesize) == "d589ebf8db9901182598ba342b8a1f34756c2a93cde5c28ff17d11320a3184de"
}
```

### Sample 18: `bfebe6a1b99d6579`

| Field | Value |
|---|---|
| SHA-256 | `bfebe6a1b99d65797d0ba3903c6f39480cf7cbc474479e35e0753800a62516fa` |
| Family label | `Mirai` |
| File name | `main_mips3` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:48` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2de00e840fecd3ee30bbe0496ff1c34c` |
| SHA-1 | `c9e01667e12754b39b90828439d88ad793639650` |
| SHA-256 | `bfebe6a1b99d65797d0ba3903c6f39480cf7cbc474479e35e0753800a62516fa` |
| SHA3-384 | `89eda88d5e656669207df03d932e4f48fff6e19fa1c0e76eab6817dcbdf75cc17b0315caa9e0ebdc1876fed66545d392` |
| TLSH | `T163056B373B11CF65E365D27009F3C6A05AD521A21EF28085B2BCD718BE2166D2D5FEE8` |
| TELFHASH | `t1a351b198093817e493656c5d4aadff36d5a330ef7e1a1c338a10e85ea72aa838d10c1d` |
| SSDEEP | `24576:fO8V6FVs37bSWEq1igASY/Y4/y554r5GGtI5f+UknXRL:e/s37bSWEq1DYwz554rPtikF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_bfebe6a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bfebe6a1b99d65797d0ba3903c6f39480cf7cbc474479e35e0753800a62516fa"
    family = "Mirai"
    file_name = "main_mips3"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:48"
  condition:
    hash.sha256(0, filesize) == "bfebe6a1b99d65797d0ba3903c6f39480cf7cbc474479e35e0753800a62516fa"
}
```

### Sample 19: `800332942b91cb23`

| Field | Value |
|---|---|
| SHA-256 | `800332942b91cb23d455d37f2bfa13fa5fda2dc1d9bf0773d0592ac35bf731d1` |
| Family label | `Mirai` |
| File name | `linux_amd64` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:46` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fb3c06d50f41915d70e3148bf3654423` |
| SHA-1 | `861b971f552058712316c670b3133fb370518091` |
| SHA-256 | `800332942b91cb23d455d37f2bfa13fa5fda2dc1d9bf0773d0592ac35bf731d1` |
| SHA3-384 | `f22b05def0f16717face99a8d63299e4a0641eff52541eca896bbbf0df689584cdeb14180dd8716fa04fb2674e6a5cb2` |
| TLSH | `T10F125147A2D1CE7FC8E813384467122472BBD47ADFA29713060C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf55lTTej6TNJ9VXNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTVTTfTpVjdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_80033294
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "800332942b91cb23d455d37f2bfa13fa5fda2dc1d9bf0773d0592ac35bf731d1"
    family = "Mirai"
    file_name = "linux_amd64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:46"
  condition:
    hash.sha256(0, filesize) == "800332942b91cb23d455d37f2bfa13fa5fda2dc1d9bf0773d0592ac35bf731d1"
}
```

### Sample 20: `ca82aeef952085d7`

| Field | Value |
|---|---|
| SHA-256 | `ca82aeef952085d7267c650a2c3697a1a45c578e37ec99357beef61373c568f5` |
| Family label | `unknown` |
| File name | `chisel_armv6` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:43` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f08697a0b2b282ca1bad12fc83f650b` |
| SHA-1 | `5dbc7a8b6cd5d4fb22f5ec4785ea1f0013a4c4a1` |
| SHA-256 | `ca82aeef952085d7267c650a2c3697a1a45c578e37ec99357beef61373c568f5` |
| SHA3-384 | `12a03bffff4a878cd8a314c314aacf9bac99893249baedc78164d4a75f4ef388e9cf6c3f4e5a966ac1d192f6bacc9698` |
| TLSH | `T15E861987B9924983C5E42676FCBE80C432A31EB99B8766665D04FE3C3EBE1D90D35314` |
| TELFHASH | `t1eb1176b60b944acc17f8d348868e222e49f935bb070002f9ce2c6b4b59c3941739c512` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:0bM88yBVg4IrURfrJck5wSnzVlTRHCljjyBRt3uDerhcwaW7xPQSv5Cq4Q:kMa7gJr4frJck5wSzbRHCljoaqoSc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_ca82aeef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca82aeef952085d7267c650a2c3697a1a45c578e37ec99357beef61373c568f5"
    family = "unknown"
    file_name = "chisel_armv6"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:43"
  condition:
    hash.sha256(0, filesize) == "ca82aeef952085d7267c650a2c3697a1a45c578e37ec99357beef61373c568f5"
}
```

### Sample 21: `292bf707fbef42d5`

| Field | Value |
|---|---|
| SHA-256 | `292bf707fbef42d58758f00ab48f940e120303dd060b22a1ebcaff352c469ea7` |
| Family label | `Mirai` |
| File name | `main_sf1` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54a00937de33290863a3df9dc763fe66` |
| SHA-1 | `7805393086bb914de0dae8ec6b847ba5744fb2c4` |
| SHA-256 | `292bf707fbef42d58758f00ab48f940e120303dd060b22a1ebcaff352c469ea7` |
| SHA3-384 | `ca6b0aa4f304e4d4a58faca327de3b6d285675b2c6b9e60f4a5f6ed611b1eacae279e6a2c2881fc0f55a8359828dd92e` |
| TLSH | `T14004094AFEA41EEBC05FCE70461D831715EEA89A92F4633E727CCD8C399E60549D3894` |
| SSDEEP | `3072:T4RxerXspalvBPvBviBsKRwM1LVU/eKDp6GZyvVSSY0Ou:TUxebspalPviBsKRwwUndyvVnLN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_292bf707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "292bf707fbef42d58758f00ab48f940e120303dd060b22a1ebcaff352c469ea7"
    family = "Mirai"
    file_name = "main_sf1"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:40"
  condition:
    hash.sha256(0, filesize) == "292bf707fbef42d58758f00ab48f940e120303dd060b22a1ebcaff352c469ea7"
}
```

### Sample 22: `144f56a6726663c4`

| Field | Value |
|---|---|
| SHA-256 | `144f56a6726663c497e508af4191deea1e07b65592a7cacc369c5c4c120e652c` |
| Family label | `Gafgyt` |
| File name | `main_aarch64` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e3b9fd015772236a7128b62a5d3ee6f` |
| SHA-1 | `8127b3328061534366538b222bb058d4e7211211` |
| SHA-256 | `144f56a6726663c497e508af4191deea1e07b65592a7cacc369c5c4c120e652c` |
| SHA3-384 | `2afc67c54d30fa0b5d5bb79b00c6fdbcbf65d6275fcdb8e9b00ec7f51b61f9a1fa5747f17d9aeec39d511e1390feca62` |
| TLSH | `T131F48D59FE4F3D41E2CBE33CDF4983E1A22BB5A1D71351723982024DD4C69E88BB165A` |
| SSDEEP | `12288:3ga2giIT8slgOsceER3NbodbT043T5BNCkAF7+GJ45K4ss5F5+2CuSdA:QRIfeERmH5Hs+LhK` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_022_144f56a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "144f56a6726663c497e508af4191deea1e07b65592a7cacc369c5c4c120e652c"
    family = "Gafgyt"
    file_name = "main_aarch64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:37"
  condition:
    hash.sha256(0, filesize) == "144f56a6726663c497e508af4191deea1e07b65592a7cacc369c5c4c120e652c"
}
```

### Sample 23: `804275ffc54f5442`

| Field | Value |
|---|---|
| SHA-256 | `804275ffc54f5442365c99d7f6e47f67b6ae8e02ec363633d60bf51dc72ab0d4` |
| Family label | `Mirai` |
| File name | `main_m2` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00b9792df3f5f85195df859d6f6ac44e` |
| SHA-1 | `821747ff15293f947405d2b24161f00aacf0db48` |
| SHA-256 | `804275ffc54f5442365c99d7f6e47f67b6ae8e02ec363633d60bf51dc72ab0d4` |
| SHA3-384 | `0f9ca1cde02719b7011e66e5ca7a1973397a91a82328779381eb823cbbcff9c58e49cc9cf69ffeb4abf54ef7bc726f18` |
| TLSH | `T1ABF31A4AAEA41FEBC01FCE70462DC30715DDA49A92F5733E7278CE8C35AE60549D3898` |
| SSDEEP | `3072:nRYqAv/BnWQmrlvhHs/h1H/cW7Yx2HGRMbWKzez:nRY/nWt5HadNYpRMba` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_804275ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "804275ffc54f5442365c99d7f6e47f67b6ae8e02ec363633d60bf51dc72ab0d4"
    family = "Mirai"
    file_name = "main_m2"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:34"
  condition:
    hash.sha256(0, filesize) == "804275ffc54f5442365c99d7f6e47f67b6ae8e02ec363633d60bf51dc72ab0d4"
}
```

### Sample 24: `65205a5b47955fd5`

| Field | Value |
|---|---|
| SHA-256 | `65205a5b47955fd5f1748ad83bb4c3d45b89666467602925fe20350ca510ef8c` |
| Family label | `unknown` |
| File name | `chisel_mipsle` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:30` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83eeb518c282e8bb2ec3de09d0462b68` |
| SHA-1 | `226d2b4b79974e4d1a7e872e1942b5bb6a6eb9fd` |
| SHA-256 | `65205a5b47955fd5f1748ad83bb4c3d45b89666467602925fe20350ca510ef8c` |
| SHA3-384 | `2096ed2ca572a9b4c3f4687bc57c9e693e62f165a256cafbe4ba0e8dd7a457d1052ff0ea3f6c7483c44294bb94d6f589` |
| TLSH | `T1E1A6D905ADC42BAAC06C4F7491EACD5622B41D144AF24B7522A4FFECBC762787F4789C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:zVBQq8xGh7dg91SrkmeH8ItA6P6rhc9nXuqJvfkozFVZtP1qTvWTKxyiKY:0q5sn+ukW+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_65205a5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65205a5b47955fd5f1748ad83bb4c3d45b89666467602925fe20350ca510ef8c"
    family = "unknown"
    file_name = "chisel_mipsle"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:30"
  condition:
    hash.sha256(0, filesize) == "65205a5b47955fd5f1748ad83bb4c3d45b89666467602925fe20350ca510ef8c"
}
```

### Sample 25: `bbc0b314bbc2c3dd`

| Field | Value |
|---|---|
| SHA-256 | `bbc0b314bbc2c3ddd146eca4bc6ce9bc6c9bb8abcab9c0d941d2bf5b014a6d3b` |
| Family label | `Mirai` |
| File name | `main_mips2` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18d4e6f846406eb9233dce5ebf187471` |
| SHA-1 | `5cfa8a2584eac2c0e15a71abd91c2a83d14d4764` |
| SHA-256 | `bbc0b314bbc2c3ddd146eca4bc6ce9bc6c9bb8abcab9c0d941d2bf5b014a6d3b` |
| SHA3-384 | `8f7cb9e07586cc4c962c38817d7992d93761fc405b3a1b51072d84f35e9203ac2ab4ceaf232bae72bfceee32fcccce39` |
| TLSH | `T113157C323720CF65D355D67009F3C6515AE521A21BE28086B2ACC72CBE2166D6E5FFF8` |
| TELFHASH | `t148116b3147a125169ba2ce5468ee6763722ed91bdb09ad33d832840d21050f9e627c4f` |
| SSDEEP | `24576:vF8VgFVM37bS2kq1RyN0Q9f3n5v4ymGjN/rJMPm1klJEcDR+P4:z/M37bS2kq1TQN35v4ybNumulJEcDx` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_bbc0b314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbc0b314bbc2c3ddd146eca4bc6ce9bc6c9bb8abcab9c0d941d2bf5b014a6d3b"
    family = "Mirai"
    file_name = "main_mips2"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:26"
  condition:
    hash.sha256(0, filesize) == "bbc0b314bbc2c3ddd146eca4bc6ce9bc6c9bb8abcab9c0d941d2bf5b014a6d3b"
}
```

### Sample 26: `703720299e146194`

| Field | Value |
|---|---|
| SHA-256 | `703720299e1461947a60adae254644975db8492cb4cd9e710170e21f3c73dd93` |
| Family label | `Mirai` |
| File name | `nw_update1` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab2a14f7cfe607558b40446fac04c8ff` |
| SHA-1 | `86c1bf28323396744374b3bccda8f9b3df6dbc15` |
| SHA-256 | `703720299e1461947a60adae254644975db8492cb4cd9e710170e21f3c73dd93` |
| SHA3-384 | `307145668d095ba6b10790cd488656232dba309eabb75e1078814e1689c9d154c6f82b3a6dcf254249134771a68b555d` |
| TLSH | `T140C3F666F841DE92CAC1167AFB4E424C772317A8D3DE72029E14AB34369A96F0F3B505` |
| TELFHASH | `t1f9c08056f7570f2cd3d697110445052afdf4356507113a040740fedb5307f55f119434` |
| SSDEEP | `3072:aABRqkxE48y359f/9ElvfZZ9tVxJX6wov:aABf6yHEVfZZ9rOwo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_70372029
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "703720299e1461947a60adae254644975db8492cb4cd9e710170e21f3c73dd93"
    family = "Mirai"
    file_name = "nw_update1"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:24"
  condition:
    hash.sha256(0, filesize) == "703720299e1461947a60adae254644975db8492cb4cd9e710170e21f3c73dd93"
}
```

### Sample 27: `0ae3b2ffe188542e`

| Field | Value |
|---|---|
| SHA-256 | `0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9` |
| Family label | `Mirai` |
| File name | `linux_arm64` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `972e0e63b44a1a7eb55cb5b76de701ba` |
| SHA-1 | `69c93eacb328c9a8018c2e595632b70b2ed605fa` |
| SHA-256 | `0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9` |
| SHA3-384 | `2a975c07e09cff3bf61e076292d1ffa81e658120b1debdd04074fb0a5cdb953591da92c584d2412b3963b27a8e5ed3d1` |
| TLSH | `T11D220D27F3D4DDFFC8AA5335899307713223C83ADB828383691C56593F9A29D1E65A84` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:M7obxnzM5qu7ZVqMOUx+sAz9lmWIy/q1f7q1aiBINQ2yMBxTlnbuXI:M0xi7Zeu+sAz9sg+fagQ23jTl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_0ae3b2ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9"
    family = "Mirai"
    file_name = "linux_arm64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:24"
  condition:
    hash.sha256(0, filesize) == "0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9"
}
```

### Sample 28: `8417fbcd05a93f4c`

| Field | Value |
|---|---|
| SHA-256 | `8417fbcd05a93f4c6ca1b971cb8fd7ba4702c283c1fdde47b8dce22affc6dba8` |
| Family label | `unknown` |
| File name | `chisel_arm64` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:21` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b1133f19ac207edbf4ba22520aeb591` |
| SHA-1 | `e14b2d65bd9480b9429bb8f32ddaf16bf178923a` |
| SHA-256 | `8417fbcd05a93f4c6ca1b971cb8fd7ba4702c283c1fdde47b8dce22affc6dba8` |
| SHA3-384 | `99b5ab2e008550570a73b68b1c524a1b324b90630ab429fbda564a44daf11af7f4c517f1561173879a57a113f28b0120` |
| TLSH | `T1DAB66B59BC5D7462D6ED75742F2212987238B8488F82C7275608BB3CBEF3758CF62261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:P4QdqQ/rIYyYXfNCib91Om/2cEGAA249uPEQ:RqQkPY3JL2DMQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_8417fbcd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8417fbcd05a93f4c6ca1b971cb8fd7ba4702c283c1fdde47b8dce22affc6dba8"
    family = "unknown"
    file_name = "chisel_arm64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:21"
  condition:
    hash.sha256(0, filesize) == "8417fbcd05a93f4c6ca1b971cb8fd7ba4702c283c1fdde47b8dce22affc6dba8"
}
```

### Sample 29: `5d03a1d012064f19`

| Field | Value |
|---|---|
| SHA-256 | `5d03a1d012064f195a7bdfe27f8e93a3933c6d6d6f7ca04d7371d074510722b5` |
| Family label | `Mirai` |
| File name | `main_mpsl` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `610aba870275ab8cee7d024e6a2dbfc7` |
| SHA-1 | `523f868720524e93b905df2bcdae762d19f11813` |
| SHA-256 | `5d03a1d012064f195a7bdfe27f8e93a3933c6d6d6f7ca04d7371d074510722b5` |
| SHA3-384 | `aac476574abb426fce952b580c9809c6ec2e121960dd932eb8cfe34d2cac59c76167d1e5b63246f6e65c29fec354d175` |
| TLSH | `T13FF45B06EF800FEBC4AFCD30852E864B25ED99C706C1E679A1FC898CFA5D6595ED3448` |
| SSDEEP | `12288:AWb3zkaGc002P+uR4I+g6ibNqrNM3IkVt6+dcc5zK7Ce2N/TWgDCNt7i6Jcv3EMu:gtKHpg2dOq1WRJA4iBXpD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_5d03a1d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d03a1d012064f195a7bdfe27f8e93a3933c6d6d6f7ca04d7371d074510722b5"
    family = "Mirai"
    file_name = "main_mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:17"
  condition:
    hash.sha256(0, filesize) == "5d03a1d012064f195a7bdfe27f8e93a3933c6d6d6f7ca04d7371d074510722b5"
}
```

### Sample 30: `31c9ed06f7374f02`

| Field | Value |
|---|---|
| SHA-256 | `31c9ed06f7374f02cc6e5002b2c5984714312701c61fbffb4a1319bbb9e51ba3` |
| Family label | `Mirai` |
| File name | `main_arm7` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4b499a1e60592abeda3fbd37431c65cc` |
| SHA-1 | `9d1c16212c5e02457cefe1e167c8beaebb4b4e8b` |
| SHA-256 | `31c9ed06f7374f02cc6e5002b2c5984714312701c61fbffb4a1319bbb9e51ba3` |
| SHA3-384 | `f4d317002df2356af1565efb57bf247e1f52c50eb7a0ba1454a3e7d8e2b7dcad51bf8686e7852b0e7905e1467879ca0b` |
| TLSH | `T150A4E169F3063E06CCD7C5756C8A85C55699E85B33F293063B43AABA38297734F34389` |
| SSDEEP | `12288:pPu+lNSwOf15PlXRrZLvq8Gr1F4Z8pxrS3u:zgvPlXV1ih4KY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_31c9ed06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31c9ed06f7374f02cc6e5002b2c5984714312701c61fbffb4a1319bbb9e51ba3"
    family = "Mirai"
    file_name = "main_arm7"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:15"
  condition:
    hash.sha256(0, filesize) == "31c9ed06f7374f02cc6e5002b2c5984714312701c61fbffb4a1319bbb9e51ba3"
}
```

### Sample 31: `cfc1bd214be459d0`

| Field | Value |
|---|---|
| SHA-256 | `cfc1bd214be459d0ba6fc8ab846f1a27b7ee7d43c6961428c71d26767ca31c78` |
| Family label | `Mirai` |
| File name | `mpsl` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `673d0bf57eed9b5f365a158a06527343` |
| SHA-1 | `5ae8dc638fc8597973efa66bce4c798a25cfbb3f` |
| SHA-256 | `cfc1bd214be459d0ba6fc8ab846f1a27b7ee7d43c6961428c71d26767ca31c78` |
| SHA3-384 | `3ff1254bf15e4909dd5a8dc819f59b6efc0dce42b218bb3308f593fd7b2d141820ad8bfae0e989af44a4163e8304dc0f` |
| TLSH | `T11264D50ABB615EF7C89FCD3706E69B1224CDF44621A47B3A7638DB5CB90A54B09D3C60` |
| TELFHASH | `t193915021953d19d99f23cd1864bd6ba3251be42a2295ef26ff25cccc040e46cf219c0f` |
| SSDEEP | `6144:Cjyukus+OchVo3+wNsizRzt9Vba84DYr2vGqGG7Zkr+KzbDAAztT:C2ukusGW+GLzttCY6vGqGG7ZkrjzbDAq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_cfc1bd21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfc1bd214be459d0ba6fc8ab846f1a27b7ee7d43c6961428c71d26767ca31c78"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:12"
  condition:
    hash.sha256(0, filesize) == "cfc1bd214be459d0ba6fc8ab846f1a27b7ee7d43c6961428c71d26767ca31c78"
}
```

### Sample 32: `25056c20e1483a44`

| Field | Value |
|---|---|
| SHA-256 | `25056c20e1483a4413639632242362dadc9101227d4135ad62ab4ae75a5508b2` |
| Family label | `Mirai` |
| File name | `main_mips` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `abcabf4596305396fb10cee706d7a018` |
| SHA-1 | `ce50708f3d087e31642b2c898fab3b936e6b1fc2` |
| SHA-256 | `25056c20e1483a4413639632242362dadc9101227d4135ad62ab4ae75a5508b2` |
| SHA3-384 | `0e8f974bd3a9cd5ba0b3dbe09115d957c7a976f84a92eb4bc8f713b05eec3b1a7ece150e71ce72cebc600f2f46dbafce` |
| TLSH | `T1F3F47D2237618F64E365D67005F38B51AA9521A30FF254C2A27CD220BE51B6D6C6FFF8` |
| TELFHASH | `t14151be1c0a7813b0a2656d4d09edff36d6a330df7e265c238e10e86eab69e439d10c1c` |
| SSDEEP | `12288:sOM9PCbRyjw4dsnuLlFqrdbM8famRdSkKxGdb1l2yAd33em+G8pg4r2UnbFy:S9KX4dsnuLlspb/DKxGdb1l2y+3em+1Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_032_25056c20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25056c20e1483a4413639632242362dadc9101227d4135ad62ab4ae75a5508b2"
    family = "Mirai"
    file_name = "main_mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:09"
  condition:
    hash.sha256(0, filesize) == "25056c20e1483a4413639632242362dadc9101227d4135ad62ab4ae75a5508b2"
}
```

### Sample 33: `89cb5f7b92c915ba`

| Field | Value |
|---|---|
| SHA-256 | `89cb5f7b92c915baa43dfe579c69cb7ea2391ef2c3c2c443b44b7a64f9573c76` |
| Family label | `unknown` |
| File name | `nw_update1` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0f6e7c14a38bad2c3332d23ff9ac9acf` |
| SHA-1 | `6563a745c6c1a4d7e5491efbb4dd21542047e535` |
| SHA-256 | `89cb5f7b92c915baa43dfe579c69cb7ea2391ef2c3c2c443b44b7a64f9573c76` |
| SHA3-384 | `dad22e41bd82f9614ccfe65661282a0e14af01ee8be8b8e2cf02f58f82c1f49217f3d831cada194e8d5fd020a9a95c53` |
| TLSH | `T10D330174EEC93F79C6D52C32EA2A8126AF920F33936E21661754E2FC67C20E3556C491` |
| SSDEEP | `768:4oQWmMFI6WGRkxcpx0vRrUKiHlhHv2nwFh5p3nDEXxhaD/e+Vyhq3UirE:4WfhfgvRr8lpA8h5hDoK/JVy/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_89cb5f7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89cb5f7b92c915baa43dfe579c69cb7ea2391ef2c3c2c443b44b7a64f9573c76"
    family = "unknown"
    file_name = "nw_update1"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:06"
  condition:
    hash.sha256(0, filesize) == "89cb5f7b92c915baa43dfe579c69cb7ea2391ef2c3c2c443b44b7a64f9573c76"
}
```

### Sample 34: `f4249d06405dd9bf`

| Field | Value |
|---|---|
| SHA-256 | `f4249d06405dd9bfaca388669e1c6919c8892d23b9990c2269d6db84bf9236f0` |
| Family label | `Mirai` |
| File name | `main_dbg3` |
| File type | `elf` |
| First seen | `2026-12-06 07:41:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b52830cadcb985e9b45adb55994520af` |
| SHA-1 | `45471192567393c434b9a5e9062e1d8e7f6f9832` |
| SHA-256 | `f4249d06405dd9bfaca388669e1c6919c8892d23b9990c2269d6db84bf9236f0` |
| SHA3-384 | `fe0e2ce0dea0eae55152861d71fb25224130c5e2c17691ed05005565e5f1f622d35876fa328503c4880c7f06ee93e7e5` |
| TLSH | `T152F31946EE901EEBC45FCE70862DC30715DA98DA92E5733E327C898C796E64646D38C8` |
| SSDEEP | `3072:N5us55aURkBUeoEnqzOiCW35xNr0rCL6N/NudROKjFgC:N5us55aUeBU+T5Wvp+CINud7j` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_f4249d06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f4249d06405dd9bfaca388669e1c6919c8892d23b9990c2269d6db84bf9236f0"
    family = "Mirai"
    file_name = "main_dbg3"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:03"
  condition:
    hash.sha256(0, filesize) == "f4249d06405dd9bfaca388669e1c6919c8892d23b9990c2269d6db84bf9236f0"
}
```

### Sample 35: `9ab55c8495998236`

| Field | Value |
|---|---|
| SHA-256 | `9ab55c8495998236fdc635bc83153b2ff1cd314ada1e0cf889194b12eb247211` |
| Family label | `AMOS` |
| File name | `macho_9ab55c849599.bin` |
| File type | `macho` |
| First seen | `2026-12-06 07:39:48` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c88e1da1eaa91bfcb514da0303a8d8d` |
| SHA-1 | `1726589840cf1c44a4382703ccdf4377c03b6b7f` |
| SHA-256 | `9ab55c8495998236fdc635bc83153b2ff1cd314ada1e0cf889194b12eb247211` |
| SHA3-384 | `1c64ebe3b061862b2bde250d8db4354063bb5a64aaca21aa7144affe1bf6d7e371af1caa3241d443a94391e768b26417` |
| TLSH | `T1BD462300166F0663D828D6399C715FA965F02D82590CBEF927B2FF2A7D377026A93335` |
| SSDEEP | `49152:KZGkLz1FptHvz51k+LdBuAkN0QhWiKdukljZNpxDTLuorrRugl:KnLHb` |

#### Technical Assessment

- The sample is tracked as `AMOS` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AMOS_035_9ab55c84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ab55c8495998236fdc635bc83153b2ff1cd314ada1e0cf889194b12eb247211"
    family = "AMOS"
    file_name = "macho_9ab55c849599.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:39:48"
  condition:
    hash.sha256(0, filesize) == "9ab55c8495998236fdc635bc83153b2ff1cd314ada1e0cf889194b12eb247211"
}
```

### Sample 36: `9137388d5c4bfb84`

| Field | Value |
|---|---|
| SHA-256 | `9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04` |
| Family label | `unknown` |
| File name | `9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04` |
| File type | `gz` |
| First seen | `2026-12-06 07:39:43` |
| Reporter | `chka` |
| Tags | `archive, gz, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cedfda6974371b8afb7c022a3f654a72` |
| SHA-1 | `b40c92a5db68c1c5048da9ab16f82c8f4ab44a24` |
| SHA-256 | `9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04` |
| SHA3-384 | `5ce5aea50d8e9578cbc6872db4a08862739481fe606c106b64f39f1769eeb95f328de028fe7f64830116f5c938b45e35` |
| TLSH | `T14F4833A227864BC663C0528C91CD0C3323969A24A7D7DEAA5077C553DC5BC5BBB8CFD2` |
| SSDEEP | `3145728:mAbtUiInasJzPDPtrFmcQcjQH2FB12ZRPm4BalJ/:mbRFP9QcjQHcP4m48/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_9137388d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04"
    family = "unknown"
    file_name = "9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04"
    file_type = "gz"
    first_seen = "2026-12-06 07:39:43"
  condition:
    hash.sha256(0, filesize) == "9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04"
}
```

### Sample 37: `0879b64aabcea496`

| Field | Value |
|---|---|
| SHA-256 | `0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9` |
| Family label | `Mirai` |
| File name | `0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:31` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai, Torii, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad664e3ac446ab971d98d9bba96cf7ca` |
| SHA-1 | `b3ea3dcb53b5986fe9a534a356e9131dfa6d096d` |
| SHA-256 | `0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9` |
| SHA3-384 | `d7877857698d5883162fa5d51371aec7f623891ec8c4d9255f66d260e724b7ef770e8fe9dbe21b37736ae94b0d452226` |
| TLSH | `T18DF35B82DA93D0F1EA450C743067B3379A319A354139EF93FFB4BD31A966B11605BA2C` |
| TELFHASH | `t1d4413ab3266927ea33e4da02831a3b00ee15d13b6d5434770b6319dc22fae416775dbb` |
| SSDEEP | `3072:smB5MQnm45BNmMsFM4wcfW9r9vTf7gqrGC4SRjt35h4c2vqVxkOy:smB5M0m41/49VkhvTfbrft3brTkOy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_0879b64a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9"
    family = "Mirai"
    file_name = "0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:31"
  condition:
    hash.sha256(0, filesize) == "0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9"
}
```

### Sample 38: `22fe67bc4ff5c5b6`

| Field | Value |
|---|---|
| SHA-256 | `22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92` |
| Family label | `Mirai` |
| File name | `22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:23` |
| Reporter | `chka` |
| Tags | `elf, honeypot, Mirai, Torii, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b43aa099a2e5bf48646d8b522e2b936e` |
| SHA-1 | `634bb3dbfcebd0cbfa5b02c4b507ff0dde4a881f` |
| SHA-256 | `22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92` |
| SHA3-384 | `302c4d0b0c8a5b1189868dbf23abdef8f1f026078cd8630f56e4b4888c9358ce29a521cc25fa3a27aeea11adade6f796` |
| TLSH | `T11EA34C89AA83EAF7E8821AB101B75F314532FD3E162ECA82D378B8F15F125C5B11175C` |
| TELFHASH | `t10c210e21573116216a61cd64acee67b3152987276348af33de35c4cc680e0e9e636c0f` |
| SSDEEP | `3072:STZMZQb7PHft2V0Zoj5zNBRAOVYqPgqmZRI:6us/vthqPgqmZRI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_22fe67bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92"
    family = "Mirai"
    file_name = "22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:23"
  condition:
    hash.sha256(0, filesize) == "22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92"
}
```

### Sample 39: `1f26b7ea2a15b953`

| Field | Value |
|---|---|
| SHA-256 | `1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958` |
| Family label | `Ngioweb` |
| File name | `1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:18` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot, Ngioweb` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ebb8f4c16a204d72b6bf6d7534bf9a41` |
| SHA-1 | `4994b8a2b4ba7d5bcab9f9d53d13590bfabacdf5` |
| SHA-256 | `1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958` |
| SHA3-384 | `6f31641e6de471d9b519d2a31fd929cb162eb3e3589ee409958dd4d2a71d45da81aa896b1f8b197a52489095d82e6018` |
| TLSH | `T1BD630855F880DE61C6C5257AFB5E529C33630B78D2EE32028D21AF7127F795A4F3A902` |
| SSDEEP | `1536:WdEmFPEIotoHLknOMW9Z0yy70AphJk6b4jSBux+F8ZzfaUGy15xS45bXojFIrUV:WdEMfrJT7mJB8j39ZzfYwT1l0` |

#### Technical Assessment

- The sample is tracked as `Ngioweb` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Ngioweb_039_1f26b7ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958"
    family = "Ngioweb"
    file_name = "1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:18"
  condition:
    hash.sha256(0, filesize) == "1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958"
}
```

### Sample 40: `457d638da9b446b0`

| Field | Value |
|---|---|
| SHA-256 | `457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d` |
| Family label | `unknown` |
| File name | `457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:14` |
| Reporter | `chka` |
| Tags | `elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `134394f26de2747a7bb6a067e156497e` |
| SHA-1 | `2f2d9f28b8c89299ab51ae6957bae3f583113539` |
| SHA-256 | `457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d` |
| SHA3-384 | `08a6bec1f3d5a2a01578ecd8c618c0b839a989bf0fcd78c1edf1cce08cea76ef14d586bac83ee917161e5689a35d07d7` |
| TLSH | `T13D61CEC5C7569C9FCA8D6B151229399F9CFC8622CDD803C197BCC841A5FEEAB3438194` |
| SSDEEP | `96:waFZDEz6ZeB1oe71uWBGMUv5XXke8ZIVpEEJfx:9Ze1jGJ50m` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_457d638d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d"
    family = "unknown"
    file_name = "457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:14"
  condition:
    hash.sha256(0, filesize) == "457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d"
}
```

### Sample 41: `012d718ddc7f208d`

| Field | Value |
|---|---|
| SHA-256 | `012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a` |
| Family label | `unknown` |
| File name | `012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:11` |
| Reporter | `chka` |
| Tags | `elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cfed16a0bcde100d80a3910c374b584c` |
| SHA-1 | `b6e35513786a3b8adaae59196837d3d6a31c91dc` |
| SHA-256 | `012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a` |
| SHA3-384 | `3ae544271570bcc48b859049ef482459e419cb976cdda6f254d0fb4d86cee786d7b496bbfef52de7f754e63a4107806b` |
| TLSH | `T1785113C5C7428C9FC68DAB790628355E9CFC8621CCD943C19BBDC981E2AFA9F3038191` |
| SSDEEP | `48:wa3dxnUpzzbBWpzmI/iiIfGMq39/I+LJYX9qX2qT88RLSiXaDMVKKEuX4u0UPp:wa3ry/bWCBGMU1NLJYty2OVpEuhnPp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_012d718d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a"
    family = "unknown"
    file_name = "012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:11"
  condition:
    hash.sha256(0, filesize) == "012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a"
}
```

### Sample 42: `44735f6304e1cd83`

| Field | Value |
|---|---|
| SHA-256 | `44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e` |
| Family label | `unknown` |
| File name | `44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:07` |
| Reporter | `chka` |
| Tags | `elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c349a377d19822d9d8677705d158e03f` |
| SHA-1 | `49c0fe699c8512f2e2f8f127f11a9c7a45a1dd54` |
| SHA-256 | `44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e` |
| SHA3-384 | `8a72577a7494d5a2201eb8d3ecf5a836b36dd7d10a19fed426b41ddc071c1b2073a6c84807323cdc0af20f24d65ccf6f` |
| TLSH | `T18761CEC5C7469C9FCA8D5B151229399E9CFC8622CDD803C1A7BCC841A6FEEAB3438194` |
| SSDEEP | `96:waFZDEz6ZeB1oe71u2BGMU1NLJYty2OVpEuhnPp:9Ze1hGPNZB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_44735f63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
    family = "unknown"
    file_name = "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:07"
  condition:
    hash.sha256(0, filesize) == "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
}
```

### Sample 43: `813a98857e220c83`

| Field | Value |
|---|---|
| SHA-256 | `813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e` |
| Family label | `unknown` |
| File name | `813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e` |
| File type | `sh` |
| First seen | `2026-12-06 07:39:04` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7fe3d36943ab6b73e823f98efaf1f727` |
| SHA-1 | `ccda4d6e0253ae028ea09f8f324451099b7d2c04` |
| SHA-256 | `813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e` |
| SHA3-384 | `22d7cb6d8768c5bc7fd75044796cc1eabe63dc2aa79becf985e602135e20103afcdd1420bd78c09285a06e8743e7df30` |
| TLSH | `T1070289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jVFZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jXCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_813a9885
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e"
    family = "unknown"
    file_name = "813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e"
    file_type = "sh"
    first_seen = "2026-12-06 07:39:04"
  condition:
    hash.sha256(0, filesize) == "813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e"
}
```

### Sample 44: `71ab500c83481efe`

| Field | Value |
|---|---|
| SHA-256 | `71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8` |
| Family label | `unknown` |
| File name | `71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8` |
| File type | `elf` |
| First seen | `2026-12-06 07:39:00` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f26ae809320e7355231cbe35074f54d` |
| SHA-1 | `46bd9646c2c18b2808497766fb299f0f0e5c346c` |
| SHA-256 | `71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8` |
| SHA3-384 | `2f76c01b6facf24dfb3ee43222b7497e0de1b3cbdf9430c110531c52ad364bf6328762bbddb4cf98cdfecba27b51d9f8` |
| TLSH | `T1AF512FD447A42C1EC09F9A3A634D3AA78CFC8B65E3E025C51B8FD686A84D7D744F8891` |
| SSDEEP | `48:F+kkxqkiv/gLEwErfIGFIW4l7J8fWXvw9xWCH1:FAUXRkGFrwnYqu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_71ab500c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8"
    family = "unknown"
    file_name = "71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:00"
  condition:
    hash.sha256(0, filesize) == "71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8"
}
```

### Sample 45: `ee9c30050f953650`

| Field | Value |
|---|---|
| SHA-256 | `ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122` |
| Family label | `Mirai` |
| File name | `ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122` |
| File type | `elf` |
| First seen | `2026-12-06 07:38:56` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e2387cd0c1501880d7a0a06cfbcf424` |
| SHA-1 | `eadf0c62dfc5f618470e2de82c15058f80c40d63` |
| SHA-256 | `ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122` |
| SHA3-384 | `88fbda1f25cd95ae6401e85fa0b9d15f5e9f03bf8b69fb86d1ae50f6a0fbf2ba6590323b7f7421497de14decd9549b75` |
| TLSH | `T1E443950D7A319FEDFBAD923947B35F209659339522E1C288E1ACE9011FB020D645F7A9` |
| TELFHASH | `t15a01cd58043802f093804cdebbecff38e0a140df9a252e378d00ea9beb21a458d00d2c` |
| SSDEEP | `768:ghstxQpUfYhSMwM+6LxGBNc1Ep+PpXuH3HQNHgbJO+Pp1Gp7p7pKpu5rFplpnpVh:JxQbhSMwYuXH7u5nQ9LnJHaWvy1uW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_ee9c3005
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122"
    family = "Mirai"
    file_name = "ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122"
    file_type = "elf"
    first_seen = "2026-12-06 07:38:56"
  condition:
    hash.sha256(0, filesize) == "ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122"
}
```

### Sample 46: `79b78c29f96ff08a`

| Field | Value |
|---|---|
| SHA-256 | `79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2` |
| Family label | `unknown` |
| File name | `79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2` |
| File type | `elf` |
| First seen | `2026-12-06 07:38:52` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d451a74980c016a0d356282768d54099` |
| SHA-1 | `35c6588fbe72b697b6ea1466bd26da9e3e176f28` |
| SHA-256 | `79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2` |
| SHA3-384 | `2d7b7dcef3dbb784a18da7cd2cf78b2c85e2ec90a0282ac122b8837a7d3cda191f50ad737d8f0772c077c2e1c0592af7` |
| TLSH | `T1ADF53393B151E22BE02ED5306D99538163BDB02BC784EF83BA66379F1F6D1504F86239` |
| SSDEEP | `49152:PfWzh6Qkpi7Lfyd0TNBKD3B2TC4uwIStuNKZBbfYgZK0SsncdlDxkTQckWlHtJVK:uQRi7L2wptu2x1K0SscrsHlHtHiG9Y` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_79b78c29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2"
    family = "unknown"
    file_name = "79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2"
    file_type = "elf"
    first_seen = "2026-12-06 07:38:52"
  condition:
    hash.sha256(0, filesize) == "79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2"
}
```

### Sample 47: `1a24f4435d1d2f18`

| Field | Value |
|---|---|
| SHA-256 | `1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad` |
| Family label | `Mirai` |
| File name | `1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad` |
| File type | `elf` |
| First seen | `2026-12-06 07:38:47` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74acd9f101f27603d04af30de877b44f` |
| SHA-1 | `ff722e7668b9acbbf528b47aa1dc43b2198adf57` |
| SHA-256 | `1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad` |
| SHA3-384 | `c11ff3016aeac8106a532c50f1c647f6ae83bcd296a9f765c502069e9da92dab7e34c90bc8adc41e2ccb2fc151ce11e0` |
| TLSH | `T100230903EF818EA7C85FDF7607EB0B11348FB8560BA117257238E8B8774A5895DA3E14` |
| TELFHASH | `t15ce0285352b301456e318c745438cbd20503c6352358b7b1ae1ec3e80c332051003f0f` |
| SSDEEP | `768:IDD/emkrLAwy1NYkyduUx7SXiu5eC7debRC+lCXs4I2IdFt2Wq4wRmmXwFUcTaT:IDD/x8UWpn7kz7dWRC+lD43VRmmXwFUv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_1a24f443
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad"
    family = "Mirai"
    file_name = "1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad"
    file_type = "elf"
    first_seen = "2026-12-06 07:38:47"
  condition:
    hash.sha256(0, filesize) == "1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad"
}
```

### Sample 48: `903bbad03ab949be`

| Field | Value |
|---|---|
| SHA-256 | `903bbad03ab949bea940012ebed04e9bd3be86d6c2680e8077e76d41ebd96d38` |
| Family label | `AMOS` |
| File name | `macho_903bbad03ab9.bin` |
| File type | `macho` |
| First seen | `2026-12-06 07:38:06` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b3be829d975804eb54f0ae55434a02c` |
| SHA-1 | `0f901442d107ae0e16061abaed49057efdd57c5c` |
| SHA-256 | `903bbad03ab949bea940012ebed04e9bd3be86d6c2680e8077e76d41ebd96d38` |
| SHA3-384 | `19ea4f48f49c72dac3c6f41ded90297fd3770e2390dac7e97c0634d0f7c4b64fa6b45dcdf1655e622a5891ecf2518bad` |
| TLSH | `T1976623508E5BA1ABD54D0033ACAF4F1D44B02485C848EDEA5393F3ABEE3675376538B9` |
| SSDEEP | `49152:TTbC+DgPGmz/qkWdROwMCxvg7l9ZjZclKUHC71hYgMHoABIOqE+41Msrg5LOAPGj:TMsrg5G` |

#### Technical Assessment

- The sample is tracked as `AMOS` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AMOS_048_903bbad0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "903bbad03ab949bea940012ebed04e9bd3be86d6c2680e8077e76d41ebd96d38"
    family = "AMOS"
    file_name = "macho_903bbad03ab9.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:38:06"
  condition:
    hash.sha256(0, filesize) == "903bbad03ab949bea940012ebed04e9bd3be86d6c2680e8077e76d41ebd96d38"
}
```

### Sample 49: `062357e3418c2768`

| Field | Value |
|---|---|
| SHA-256 | `062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da` |
| Family label | `CoinMiner` |
| File name | `062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da` |
| File type | `exe` |
| First seen | `2026-12-06 07:37:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `982bb3c3941134d5aa1b90a983a1e8cd` |
| SHA-1 | `7f5a03300ef61d7a8b0bd3086b18bff88c9aa372` |
| SHA-256 | `062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da` |
| SHA3-384 | `c62e7fe2538d5691bd21258024da78d4848467f76edc54580c2e5fe5d8a4df5803e7dd3ea0e38bb164edbfad5353efa7` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T1DED53355F880D072E039143619F98AB5B038BC315B6596DFB3A93A381E342E42779EDF` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkx:RLGSThOfTCiFBXmfFs+JP` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_049_062357e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da"
    family = "CoinMiner"
    file_name = "062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da"
    file_type = "exe"
    first_seen = "2026-12-06 07:37:47"
  condition:
    hash.sha256(0, filesize) == "062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da"
}
```

### Sample 50: `e438fb2753bb5505`

| Field | Value |
|---|---|
| SHA-256 | `e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee` |
| Family label | `CoinMiner` |
| File name | `e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee` |
| File type | `exe` |
| First seen | `2026-12-06 07:31:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1893f49d3796108490583e698705d9a9` |
| SHA-1 | `b9f29fa6b91085e37e28dfb6de15158a1edd083b` |
| SHA-256 | `e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee` |
| SHA3-384 | `b4c8a77d184c13ae3cf6efdad1972f9fd6bcb29eae749577f16cfa029d37068787e11576470a2c424648b00844694c98` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T175E53316F8C0D072E039183619F986B5B03DBD32176556DFB3A93A381E342E42779A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqg:RLGSThOfTCiFBXmfFs+JMg` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_050_e438fb27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee"
    family = "CoinMiner"
    file_name = "e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee"
    file_type = "exe"
    first_seen = "2026-12-06 07:31:47"
  condition:
    hash.sha256(0, filesize) == "e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee"
}
```

### Sample 51: `bc87163717adb8cc`

| Field | Value |
|---|---|
| SHA-256 | `bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf` |
| Family label | `CoinMiner` |
| File name | `bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf` |
| File type | `exe` |
| First seen | `2026-12-06 07:26:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b6aa9a79665d1ac145647aa1dbb502d` |
| SHA-1 | `1ac48f6a72bcc1527ee44f0b0aa21ee3c682c76d` |
| SHA-256 | `bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf` |
| SHA3-384 | `afa4d35bf531a1ae9784c0e364dc30d01ae920e293c2603fba68a480248c1014da8ce16dd4673a2c34ce95f66849b515` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T12FE53316F8C0D072E039183619F986B5B03DBD325B6456DFB3A93A341E342E42739A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqY3E:RLGSThOfTCiFBXmfFs+JMp` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_051_bc871637
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf"
    family = "CoinMiner"
    file_name = "bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf"
    file_type = "exe"
    first_seen = "2026-12-06 07:26:47"
  condition:
    hash.sha256(0, filesize) == "bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf"
}
```

### Sample 52: `8bb58ac80bc0ce81`

| Field | Value |
|---|---|
| SHA-256 | `8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de` |
| Family label | `CoinMiner` |
| File name | `8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de` |
| File type | `exe` |
| First seen | `2026-12-06 07:25:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62e7aeaacd43acfa18bcb6fb99b5b390` |
| SHA-1 | `cd4586f8ffe7809cc1afe47a2fa7d8b42b87ceda` |
| SHA-256 | `8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de` |
| SHA3-384 | `58e275de269b73f18c2fa5766034305797396a18daeaf567630559c779345f1b7fda6b3754a4b3205c3a36859c2f84a6` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T189D53315F880D072E039147619F98AB5B038BC315B6556DFB3E93A381E342E42779ADF` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkd:RLGSThOfTCiFBXmfFs+J/` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_052_8bb58ac8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de"
    family = "CoinMiner"
    file_name = "8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de"
    file_type = "exe"
    first_seen = "2026-12-06 07:25:47"
  condition:
    hash.sha256(0, filesize) == "8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de"
}
```

### Sample 53: `3cdfe320bb5eadb6`

| Field | Value |
|---|---|
| SHA-256 | `3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d` |
| Family label | `unknown` |
| File name | `3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d.bin` |
| File type | `js` |
| First seen | `2026-12-06 07:25:43` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f12b8600551c2be9da7d28909e7e1c5` |
| SHA-1 | `96bacf4e78494ce0047bf1cdcace20a18b98fffd` |
| SHA-256 | `3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d` |
| SHA3-384 | `a0f275d7d24cf412fa50d21158907d562472b0db61c2f1a6fcd90fbfb4d5f9981091f67dc8fed0da7c4b77c8ad2e6ec3` |
| TLSH | `T148E25382BFC4B59113475BBFB61B70C4D26B199A7584048BF21CB8A4F7E6216E5F1A30` |
| SSDEEP | `768:UTXp2DFSIDkGjmvq/U2JQYliSjR3fFmnhavg/7Ti5MpbI9EYojkZhpzQkMNZPYKr:A2D5fWYbuPfOgio` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_3cdfe320
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d"
    family = "unknown"
    file_name = "3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:25:43"
  condition:
    hash.sha256(0, filesize) == "3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d"
}
```

### Sample 54: `720788662518234c`

| Field | Value |
|---|---|
| SHA-256 | `720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99` |
| Family label | `unknown` |
| File name | `720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99.bin` |
| File type | `js` |
| First seen | `2026-12-06 07:25:00` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a12c451cce7b2e6f38e57cdd2cb151a` |
| SHA-1 | `297c2a62383947e744a718df1ff54e091fe11767` |
| SHA-256 | `720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99` |
| SHA3-384 | `728cd661f42c213a2ef7763e24615daa0a864259e63655e91b09bc38bebaa41c9a0d83835593f637ffd326d8f63bdbc5` |
| TLSH | `T17FE295913BC064666343AABBBA1BF0D4E61B08B93A8D484BF614FC44F562627D7F1930` |
| SSDEEP | `768:1hoZv10pkjlkpKiBns126OxGIoQPIRWXNPP9D5MA1lsUrI6gqyleP1ure9fUIq0H:1h+1ApDfeyzuqU2WNif` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_72078866
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99"
    family = "unknown"
    file_name = "720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:25:00"
  condition:
    hash.sha256(0, filesize) == "720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99"
}
```

### Sample 55: `fb54d75ff56f23ab`

| Field | Value |
|---|---|
| SHA-256 | `fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3` |
| Family label | `unknown` |
| File name | `fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3.bin` |
| File type | `js` |
| First seen | `2026-12-06 07:24:56` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e7d9289c87e92f0150f53ce6312bc936` |
| SHA-1 | `c99c7154e2c4ac7946cd3c62aa798f057dcf71c1` |
| SHA-256 | `fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3` |
| SHA3-384 | `ee64bee1ba8a908f662b7fc166c4632935f1bb0f01d82e82af1b59be7d999d8936fd893bdd1c0d24ff30eda224482207` |
| TLSH | `T1DDE286813BC064666343AABBBA1BF1D4E65B0CB93A8D488BF614FC44F561627D7F1930` |
| SSDEEP | `768:fZv10pkjlkpKiBns126OxGIoQPIRWXNPP9D5MA1lsUrI6gqyleP1ure9fUIq08Pm:t1ApDfeyzuqU2WNif` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_fb54d75f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3"
    family = "unknown"
    file_name = "fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:24:56"
  condition:
    hash.sha256(0, filesize) == "fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3"
}
```

### Sample 56: `e081e7be371b124e`

| Field | Value |
|---|---|
| SHA-256 | `e081e7be371b124e6b1190ed906f709bffe770f9aa5a14941093e6025b62ff40` |
| Family label | `Mirai` |
| File name | `Fantazy.arm7` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7880633ce1635021c2e765d987992170` |
| SHA-1 | `27e205e6e775344b432e47abae9263f48e35c725` |
| SHA-256 | `e081e7be371b124e6b1190ed906f709bffe770f9aa5a14941093e6025b62ff40` |
| SHA3-384 | `c9fcaa37d89621c09a288574a0b6eea06bb2296e660e36d2ee77d3fd98b4f6aaf8712e2bfecdb07cb637985a9272e2f9` |
| TLSH | `T19EE33B86FA409E13C4C61776FAAF514E3322E754E3DB33028D185FB43F8AA5E4E56606` |
| TELFHASH | `t11321bb765720462a6a61cc6489ed63b2122c97076389bb33df35848c65190aee63ac5f` |
| SSDEEP | `3072:12c0kd+uQhimopwIdO21MP3d22L4kFCUeYdzcNVsyXa10uM/9ynr:1x0kd+u6imop9b+4kFCU7tcPXa1tM/9E` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_e081e7be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e081e7be371b124e6b1190ed906f709bffe770f9aa5a14941093e6025b62ff40"
    family = "Mirai"
    file_name = "Fantazy.arm7"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:36"
  condition:
    hash.sha256(0, filesize) == "e081e7be371b124e6b1190ed906f709bffe770f9aa5a14941093e6025b62ff40"
}
```

### Sample 57: `19d42e7e10458c9b`

| Field | Value |
|---|---|
| SHA-256 | `19d42e7e10458c9b55fabf6da30e0930512f758aacba7458a0b348a89e855836` |
| Family label | `Mirai` |
| File name | `Fantazy.x86_64` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `539cb7a64503bba38319930d4a439d69` |
| SHA-1 | `405581581ca7e90ead7e1b7884746e7064b70073` |
| SHA-256 | `19d42e7e10458c9b55fabf6da30e0930512f758aacba7458a0b348a89e855836` |
| SHA3-384 | `594e35b7a19122a505f5edec58c97bfa6626b2263173227e56cbede7c4002436792941ab875f11886743bdc1226812b0` |
| TLSH | `T164732907A98589FDC088E07983BF7276C556B07D233AB1D777C8BF1A2905E601F1E46A` |
| TELFHASH | `t19a1126b0b8541c3011e79374730ad1f865122e3532e271d18637e9f2ce2f7926da302a` |
| SSDEEP | `1536:eqmVqtU3qq2igwDEI3wyc4ui22UOdStUsXRuirDQo4Q:eBqm6q2XwDEIyndOdsUshPXQo4Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_19d42e7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19d42e7e10458c9b55fabf6da30e0930512f758aacba7458a0b348a89e855836"
    family = "Mirai"
    file_name = "Fantazy.x86_64"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:34"
  condition:
    hash.sha256(0, filesize) == "19d42e7e10458c9b55fabf6da30e0930512f758aacba7458a0b348a89e855836"
}
```

### Sample 58: `3437a1568691688d`

| Field | Value |
|---|---|
| SHA-256 | `3437a1568691688d82b28c4103ae3a873b74d40ccf7c8e4014bf1ad59c6335e4` |
| Family label | `Mirai` |
| File name | `Fantazy.arm5` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `feb9da2debedf2a054429e1c45a3fbfa` |
| SHA-1 | `904c1c95af0f03b29a72e7c984625f0c521a9329` |
| SHA-256 | `3437a1568691688d82b28c4103ae3a873b74d40ccf7c8e4014bf1ad59c6335e4` |
| SHA3-384 | `57822798de00588eb8593053be49061066fa9e3c20a4d76822d69cf41c53184639a12fc00ebf8ad5a3bd824796b15330` |
| TLSH | `T179630986BC80AB29D3C0177BED6F109E3300B7D8D1DA3246DC145BA47B8ED6B0D56B56` |
| TELFHASH | `t119e07d00fc75875c5cd79a749ddd07b49900220250574b00cf10d6f0c83f444e308d5e` |
| SSDEEP | `1536:qWOl2YLnwC+HrA/+qAZRKbeGTJCXfU2/gWeXPy:qTlBLnwCRqSTJ6M2YW6y` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_3437a156
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3437a1568691688d82b28c4103ae3a873b74d40ccf7c8e4014bf1ad59c6335e4"
    family = "Mirai"
    file_name = "Fantazy.arm5"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:31"
  condition:
    hash.sha256(0, filesize) == "3437a1568691688d82b28c4103ae3a873b74d40ccf7c8e4014bf1ad59c6335e4"
}
```

### Sample 59: `ddcfd8b4b2f08443`

| Field | Value |
|---|---|
| SHA-256 | `ddcfd8b4b2f084435d1045f012ff8afa8b28b987c4f03fdc69e86a132a258481` |
| Family label | `Mirai` |
| File name | `Fantazy.i686` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0817c7c57c2b4fb1d35d8ea6476a707e` |
| SHA-1 | `3f5ba9a06b29bd79e268263821e6bd622bdc0572` |
| SHA-256 | `ddcfd8b4b2f084435d1045f012ff8afa8b28b987c4f03fdc69e86a132a258481` |
| SHA3-384 | `0b7d9ee9702ee2aea9a0acf4fa39ea6643df492b8577c7045a764601c93b2c4ff455963797a8832cc4311c3b37caf344` |
| TLSH | `T15C733B85F9C745F6C9178934A1ABF23FCA31E5794070A66DDF8D6F32DA27B01910228E` |
| TELFHASH | `t16e1191ba27664dd837d05812f24b97307e19ab6b10107ab755f3253812a7991437bd34` |
| SSDEEP | `1536:Kt+qZs87flIJGrw7VODopsKqhGRbkzdit5mWxvigkRMSl4Q:Kt+grLqJGrw7EDop4hGRRvxqgkRzl4Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_ddcfd8b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddcfd8b4b2f084435d1045f012ff8afa8b28b987c4f03fdc69e86a132a258481"
    family = "Mirai"
    file_name = "Fantazy.i686"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:29"
  condition:
    hash.sha256(0, filesize) == "ddcfd8b4b2f084435d1045f012ff8afa8b28b987c4f03fdc69e86a132a258481"
}
```

### Sample 60: `4f1cb697e0e2aa4f`

| Field | Value |
|---|---|
| SHA-256 | `4f1cb697e0e2aa4fbceba98b7fa9128efac7799f2034fe095d5fab17b91fb9dc` |
| Family label | `Mirai` |
| File name | `Fantazy.arm6` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5cc40a0edef49643294676b303e81d68` |
| SHA-1 | `fd1ba0d6283576fa06c9752eac9ae2237f6fb2df` |
| SHA-256 | `4f1cb697e0e2aa4fbceba98b7fa9128efac7799f2034fe095d5fab17b91fb9dc` |
| SHA3-384 | `f475b34888ccaf48dec2d8370aebb859940926457deb383f6b16796a093ee1c26bd13b7f39f980368f03b6781ce1502b` |
| TLSH | `T195831986BC419E11C6C50377FE2F108E331267A8E2EE7312CD145FA4778E96B0E6B656` |
| TELFHASH | `t1e9117a8446a80fdf57e00199838c649e7a4632077f463893866e714e82979dab418c7a` |
| SSDEEP | `1536:dtngSQcGAUlSsu93oYkjCIm5kTOAfVdOU31MrOWIcnSLKGz3IQiK4zQ14Uy:YSQciMsudXL5kddO21Mr3RSl4zQ14Uy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_4f1cb697
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f1cb697e0e2aa4fbceba98b7fa9128efac7799f2034fe095d5fab17b91fb9dc"
    family = "Mirai"
    file_name = "Fantazy.arm6"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:26"
  condition:
    hash.sha256(0, filesize) == "4f1cb697e0e2aa4fbceba98b7fa9128efac7799f2034fe095d5fab17b91fb9dc"
}
```

### Sample 61: `1e0a86d60514c007`

| Field | Value |
|---|---|
| SHA-256 | `1e0a86d60514c0073b5f6c4f13541cb53de39256895005168db919862897db97` |
| Family label | `Mirai` |
| File name | `Fantazy.m68k` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `91dab6c83552e776a9ea8754c9a5b5f4` |
| SHA-1 | `d12f622b7a1bab0a5f168566f4c2b32026bdff78` |
| SHA-256 | `1e0a86d60514c0073b5f6c4f13541cb53de39256895005168db919862897db97` |
| SHA3-384 | `a156ad661fab4ca2a5484153b15485951814af8a2085b2f0de78e44cfa4f1edff82d6cfa6d6bc231620576eaaad04de9` |
| TLSH | `T13F634C98B4018FBCF84BD9FA41264A0EF52162019E530F27F627FE937EA2096DD47D46` |
| SSDEEP | `1536:iZwihkfoTErZ8gpgotfM/C4hLQedvBJviB85vW:HSkf4YZ8gpgeM/CksUJ6UvW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_061_1e0a86d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e0a86d60514c0073b5f6c4f13541cb53de39256895005168db919862897db97"
    family = "Mirai"
    file_name = "Fantazy.m68k"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:24"
  condition:
    hash.sha256(0, filesize) == "1e0a86d60514c0073b5f6c4f13541cb53de39256895005168db919862897db97"
}
```

### Sample 62: `8f82a4fcdddeec04`

| Field | Value |
|---|---|
| SHA-256 | `8f82a4fcdddeec048f0d086cc339b02de5f6ff0640c23dd6136835e954c638a5` |
| Family label | `Mirai` |
| File name | `Fantazy.arc` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `93102f6d0e41b6084a150e850ce7a3b2` |
| SHA-1 | `04bb61b367913d2813497305ab4852a73b6844ec` |
| SHA-256 | `8f82a4fcdddeec048f0d086cc339b02de5f6ff0640c23dd6136835e954c638a5` |
| SHA3-384 | `0aa74c8d9c392b300f930a3b9e3611d301407437caa48261e03379da63f9ad93fc59f356225f29c2bc21440d48b31c7d` |
| TLSH | `T168733A753A46F63CE9A590B8F44329D525220A083FDDD5E36C83603ABF70B89716CE5A` |
| TELFHASH | `t16be02600ec6a8a6c5cdb9e749d9c07bca900620254578710df14d6e0c83f454a319b5f` |
| SSDEEP | `1536:PUQbFv0B4ahtuOtXG3gDMtQVBIVCCfy0K9unKVn:PUQb10B4bO9XDpuhKVn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_8f82a4fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f82a4fcdddeec048f0d086cc339b02de5f6ff0640c23dd6136835e954c638a5"
    family = "Mirai"
    file_name = "Fantazy.arc"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:21"
  condition:
    hash.sha256(0, filesize) == "8f82a4fcdddeec048f0d086cc339b02de5f6ff0640c23dd6136835e954c638a5"
}
```

### Sample 63: `10c9bd0a571acf38`

| Field | Value |
|---|---|
| SHA-256 | `10c9bd0a571acf38679e6fe7ab61a33c1e6612a573c0cbb25405c21e2ca7f1b9` |
| Family label | `Mirai` |
| File name | `Fantazy.spc` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61d214c44d29fca14a2299bbd9f3cd26` |
| SHA-1 | `4146384a7d733bc7c94a4b867419bca107ab9f77` |
| SHA-256 | `10c9bd0a571acf38679e6fe7ab61a33c1e6612a573c0cbb25405c21e2ca7f1b9` |
| SHA3-384 | `55765c97f22ad93f83aeb272b76f454a24e49fe4286414bdacc78060a7f00f5e13fa6a14da3ab18a9a4660b718aa6dd7` |
| TLSH | `T1FB732814AD7D2E27C0D8927E12F7CB16F2E5360E24B0822D7D390F8EFB54680A5467B6` |
| SSDEEP | `1536:5KQNOSqbiHK6SJzoscvk4ct9cgCwaSQ4llr1wr:JNPsZncQcgpT1wr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_10c9bd0a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10c9bd0a571acf38679e6fe7ab61a33c1e6612a573c0cbb25405c21e2ca7f1b9"
    family = "Mirai"
    file_name = "Fantazy.spc"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:18"
  condition:
    hash.sha256(0, filesize) == "10c9bd0a571acf38679e6fe7ab61a33c1e6612a573c0cbb25405c21e2ca7f1b9"
}
```

### Sample 64: `72198330a0e04e82`

| Field | Value |
|---|---|
| SHA-256 | `72198330a0e04e8279d02eebd9c0d04746c9ca616e539290da42f6b7efdfdc0f` |
| Family label | `Mirai` |
| File name | `Fantazy.mips` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aeb35e6722694f5636052970c5d84c03` |
| SHA-1 | `4e3934d60f4cd927646fb79b070fb0a0812f0280` |
| SHA-256 | `72198330a0e04e8279d02eebd9c0d04746c9ca616e539290da42f6b7efdfdc0f` |
| SHA3-384 | `7dea5b14fe4c2f48ed701ab501199ed99a048ec68aeafaf5abf49426ffccdb011c3faf72258cc2ae9d0e3c2873c920d9` |
| TLSH | `T1DC93524D3E314F7DFBAC82398BB75B209209339626E1C584C1ACFE021D7479A745B7A6` |
| TELFHASH | `t1a601145c483803f5d3815edd6bedff35e4a185df99266f378d00ea5a9b256428e01c2c` |
| SSDEEP | `1536:hGu+bg2tT9UjlmGTyUBfufDfs2n6vHVJURG95NSByQ7:gueg2tTyYGTyUB2Ddn6vHVJURG95EByY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_72198330
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72198330a0e04e8279d02eebd9c0d04746c9ca616e539290da42f6b7efdfdc0f"
    family = "Mirai"
    file_name = "Fantazy.mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:16"
  condition:
    hash.sha256(0, filesize) == "72198330a0e04e8279d02eebd9c0d04746c9ca616e539290da42f6b7efdfdc0f"
}
```

### Sample 65: `593e0f68221e12d0`

| Field | Value |
|---|---|
| SHA-256 | `593e0f68221e12d0d881286b598244beca633fe88498d1c7c7bac87b1282dbec` |
| Family label | `Mirai` |
| File name | `Fantazy.mpsl` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c10e7c0893f62e3a9c5225a767de4f6` |
| SHA-1 | `18e8c41867e0b6d4c83f5cd5d1655da9055d36f4` |
| SHA-256 | `593e0f68221e12d0d881286b598244beca633fe88498d1c7c7bac87b1282dbec` |
| SHA3-384 | `623b49dff8d0e5ada4f9d9b342a47fb25408bddb66bea4564130c32d7e221a44668bb318d948d90037e3b09f80b5e8e0` |
| TLSH | `T182A3821ABF604EF3ECAFDC77499A2B45248D141A21897B78BD70D814F64E24F19E38B1` |
| SSDEEP | `1536:Gb7/BCaYLJcXPzyf7j+DAaBRiA1HDBZ9N7XhyO:ELAaYeXyni9DB7yO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_593e0f68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "593e0f68221e12d0d881286b598244beca633fe88498d1c7c7bac87b1282dbec"
    family = "Mirai"
    file_name = "Fantazy.mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:13"
  condition:
    hash.sha256(0, filesize) == "593e0f68221e12d0d881286b598244beca633fe88498d1c7c7bac87b1282dbec"
}
```

### Sample 66: `dfa13737dc5de19d`

| Field | Value |
|---|---|
| SHA-256 | `dfa13737dc5de19d4062e97e75047852fc47f3a83feeccd41011187b3abd2a75` |
| Family label | `Mirai` |
| File name | `Fantazy.i486` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e5ea45d0f777442d08f85f4091c9019` |
| SHA-1 | `2e46148f6dcbe67e4c0fbc5fe67be025ac9a40cd` |
| SHA-256 | `dfa13737dc5de19d4062e97e75047852fc47f3a83feeccd41011187b3abd2a75` |
| SHA3-384 | `cc247b51d91fc150edce3c406331833ac46bf872b798ad3547a78dd1ff694f3c79761845278a9e692fe296d742132363` |
| TLSH | `T183735C4AE78BF9F0CD410678306BEB35D93698323234DFF7E7D4B557AA56212A04226C` |
| TELFHASH | `t15c2100f60ab418e4b7d08942c10d4b706e9dab3b281076a307f3653422afe83903bc39` |
| SSDEEP | `1536:7NKUBf1J2hoQYjSwScT8oARNpz7bvVS9AAkn8:7N11CYeloARNpz77k9kn8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_dfa13737
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dfa13737dc5de19d4062e97e75047852fc47f3a83feeccd41011187b3abd2a75"
    family = "Mirai"
    file_name = "Fantazy.i486"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:11"
  condition:
    hash.sha256(0, filesize) == "dfa13737dc5de19d4062e97e75047852fc47f3a83feeccd41011187b3abd2a75"
}
```

### Sample 67: `518cc8099aa4faac`

| Field | Value |
|---|---|
| SHA-256 | `518cc8099aa4faac2f5a50e3354e66ee133893ac05ef6e4ed9ac2f17c197252a` |
| Family label | `Mirai` |
| File name | `Fantazy.ppc` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33c9dc42c8e2acd162a93071f1bc4096` |
| SHA-1 | `129dd7934cc926ef8df8753db1a04f4ff526b27d` |
| SHA-256 | `518cc8099aa4faac2f5a50e3354e66ee133893ac05ef6e4ed9ac2f17c197252a` |
| SHA3-384 | `2335600c888ec6a8a8c778a49f511ff34cf8d4eea07536cf30cec3274f6d719200ba636e02a81d03a5850b5ce83ad56c` |
| TLSH | `T154635B0077588E07E59A1EF9283F17E4C3BEED4011F4F4846A0EEB1A4235E73599AF99` |
| SSDEEP | `1536:pe9WQCWO7hcoey/Gjdp1l4oPBt4ZEubYCyR:pYQyrr4pbFyR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_518cc809
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "518cc8099aa4faac2f5a50e3354e66ee133893ac05ef6e4ed9ac2f17c197252a"
    family = "Mirai"
    file_name = "Fantazy.ppc"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:08"
  condition:
    hash.sha256(0, filesize) == "518cc8099aa4faac2f5a50e3354e66ee133893ac05ef6e4ed9ac2f17c197252a"
}
```

### Sample 68: `004818fd8058cb9d`

| Field | Value |
|---|---|
| SHA-256 | `004818fd8058cb9d8626e72bb104448ff4b1e130a03ceff0bc4e5701cb212f29` |
| Family label | `Mirai` |
| File name | `Fantazy.x86` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b4d042508ab5921d75bedb7742544ee` |
| SHA-1 | `ae6766cac792a5da5706fa439a0ca97d87a0b3ef` |
| SHA-256 | `004818fd8058cb9d8626e72bb104448ff4b1e130a03ceff0bc4e5701cb212f29` |
| SHA3-384 | `990339b0f1f58033946f13e5ed3d4f03ada681364fa2c776d79c474683587ec55887981f16bfeca809ee1681b0e6074b` |
| TLSH | `T1B4634BC8A4D3F9F0DC150A3D747AAB725A77E13B2139ED9FD7A81966A901302D4023AD` |
| TELFHASH | `t1661129fb1a6d4deca3d49c42c09f6d503e5aa73b15a032571623483822bfd4650bbe39` |
| SSDEEP | `1536:mOhjXtM7ayXRulHeEqPZTSyLKi8eKBJ3jw0hq3Q4:mkXO7ayUJeEmZTScK9eKBFEQq3Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_004818fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "004818fd8058cb9d8626e72bb104448ff4b1e130a03ceff0bc4e5701cb212f29"
    family = "Mirai"
    file_name = "Fantazy.x86"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:06"
  condition:
    hash.sha256(0, filesize) == "004818fd8058cb9d8626e72bb104448ff4b1e130a03ceff0bc4e5701cb212f29"
}
```

### Sample 69: `0ebe9016f68c482e`

| Field | Value |
|---|---|
| SHA-256 | `0ebe9016f68c482e336c9c7c9f14aa247f49d711b6300e62efabc5bff1d3699f` |
| Family label | `Mirai` |
| File name | `Fantazy.sh4` |
| File type | `elf` |
| First seen | `2026-12-06 07:24:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d7e7ca71f721f6ac65aa83a355e05af` |
| SHA-1 | `085cce5fb241634eb7cafcac3de8b069a4615bd9` |
| SHA-256 | `0ebe9016f68c482e336c9c7c9f14aa247f49d711b6300e62efabc5bff1d3699f` |
| SHA3-384 | `5b3150b864a9a23e2dedf0bde5b9b3c12f02e14709ea5e7993ae71f5e2272c70e4e39c12c82c991f51183d8d6da669dd` |
| TLSH | `T1D8638D76D578ACA0C14889B576A8D9B447039804A2F77EF1CAC29F59080BEFCF1497F6` |
| SSDEEP | `1536:n/THhka1wt+nxjYraY6fNSmJemJjVY+SYeLC05y:nbH+Grx0rng9emzY+SYeLXy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_0ebe9016
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ebe9016f68c482e336c9c7c9f14aa247f49d711b6300e62efabc5bff1d3699f"
    family = "Mirai"
    file_name = "Fantazy.sh4"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:03"
  condition:
    hash.sha256(0, filesize) == "0ebe9016f68c482e336c9c7c9f14aa247f49d711b6300e62efabc5bff1d3699f"
}
```

### Sample 70: `54ee6138fb1c0d80`

| Field | Value |
|---|---|
| SHA-256 | `54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86` |
| Family label | `CoinMiner` |
| File name | `54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86` |
| File type | `exe` |
| First seen | `2026-12-06 07:22:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7bbf8a356ee5515b30ef4445192e944b` |
| SHA-1 | `ee18bc2432fd62d40ddc800f18f46367ccfa30ed` |
| SHA-256 | `54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86` |
| SHA3-384 | `124eedcb5788d72277bc9b25f662740564e16f19edc5b0cd45a93ed2e4d37d3fd74df874dd89d3c70b2de062454c9a46` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T171E53316F8C0D072E039183619F986B5B03DBD32576496DFB3A93A341E342E42779A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqY3n:RLGSThOfTCiFBXmfFs+JMy` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_070_54ee6138
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86"
    family = "CoinMiner"
    file_name = "54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86"
    file_type = "exe"
    first_seen = "2026-12-06 07:22:47"
  condition:
    hash.sha256(0, filesize) == "54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86"
}
```

### Sample 71: `6caea017bad6661a`

| Field | Value |
|---|---|
| SHA-256 | `6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a` |
| Family label | `CoinMiner` |
| File name | `6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a` |
| File type | `exe` |
| First seen | `2026-12-06 07:21:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c22ceea276b6cfaf0a7e7e15fe42172` |
| SHA-1 | `daf9cdb20916684f6309c691c02eaa23a43ea352` |
| SHA-256 | `6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a` |
| SHA3-384 | `cee5b7a5466b00d0e52444c62ec998e869d71528493ed02b2d95de50f865c705c58fda09c7183646a609c2699aa61175` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T18BE53316F8C0D072E039183619F986B5B03DBD32176556DFB3A93A381E342E42779A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqYe:RLGSThOfTCiFBXmfFs+JMX` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_071_6caea017
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a"
    family = "CoinMiner"
    file_name = "6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a"
    file_type = "exe"
    first_seen = "2026-12-06 07:21:47"
  condition:
    hash.sha256(0, filesize) == "6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a"
}
```

### Sample 72: `abcffea1e869f13e`

| Field | Value |
|---|---|
| SHA-256 | `abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230` |
| Family label | `CoinMiner` |
| File name | `abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230` |
| File type | `exe` |
| First seen | `2026-12-06 07:20:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7c187c1992eaa05b499b312e255736b` |
| SHA-1 | `1f4efee6b1f324774a9a5caa4ded1fa2b5b7dcf4` |
| SHA-256 | `abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230` |
| SHA3-384 | `0b9dc2a66de15cc831d01b6a46ac0a40db068f87cf3ad51f9d54b6e25bbb928d2998b83ca4fcd3c89c8a74b49e063e56` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T14AE53316F8C0D072E039183619F986B5B03DBD32176556DFB3A93A381E342E42779A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqYE:RLGSThOfTCiFBXmfFs+JMR` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_072_abcffea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230"
    family = "CoinMiner"
    file_name = "abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230"
    file_type = "exe"
    first_seen = "2026-12-06 07:20:47"
  condition:
    hash.sha256(0, filesize) == "abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230"
}
```

### Sample 73: `fef7979ba9950154`

| Field | Value |
|---|---|
| SHA-256 | `fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92` |
| Family label | `CoinMiner` |
| File name | `fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92` |
| File type | `exe` |
| First seen | `2026-12-06 07:19:47` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cbb541ceb6346f9f8bbc700fa8faba37` |
| SHA-1 | `6c849e7d534ebfa6d4e391b1e70605d1d11e5f55` |
| SHA-256 | `fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92` |
| SHA3-384 | `76e36f057c601545bfae8a6c3925b38f4bd1fa0c091358f1920b0e4c9343278609903f18b4a8861e643e6a18ca851bce` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T10AE53316F8C0D072E039183619F986B5B03DBD32576496DFB3A93A341E342E42779A9F` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqY3K:RLGSThOfTCiFBXmfFs+JMD` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_073_fef7979b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92"
    family = "CoinMiner"
    file_name = "fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92"
    file_type = "exe"
    first_seen = "2026-12-06 07:19:47"
  condition:
    hash.sha256(0, filesize) == "fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92"
}
```

### Sample 74: `56ca7a112c3c6a8c`

| Field | Value |
|---|---|
| SHA-256 | `56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410` |
| Family label | `unknown` |
| File name | `56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410.bin` |
| File type | `js` |
| First seen | `2026-12-06 07:14:58` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `254d250f14af4936d4772ac7bc9fdcbe` |
| SHA-1 | `88f6db9dd70c050d99e4deb7e1b460b13887ac7f` |
| SHA-256 | `56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410` |
| SHA3-384 | `cb19453c72b428f6c5e947c09c3e82a420d2588646384e3108b0605a8c9c3f9a74dce96083eb81c3119e759721f04a70` |
| TLSH | `T14DE286813BC064666343AABBBA1BF1D4E65B0CB93A8D484BF614FC44F561627D7F1930` |
| SSDEEP | `768:3Zv10pkjlkpKiBns126OxGIoQPIRWXNPP9D5MA1lsUrI6gqyleP1ure9fUIq08Pm:11ApDfeyzuqU2WNif` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_56ca7a11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410"
    family = "unknown"
    file_name = "56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:14:58"
  condition:
    hash.sha256(0, filesize) == "56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410"
}
```

### Sample 75: `2d792766efbffc06`

| Field | Value |
|---|---|
| SHA-256 | `2d792766efbffc06ae5d70c15e5268684c2b82e1bdbaf4649f7f6db667798dc1` |
| Family label | `Mirai` |
| File name | `eclipse.mips` |
| File type | `elf` |
| First seen | `2026-12-06 07:14:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68c7fa147d2cb102a0b3219f5ce8a48b` |
| SHA-1 | `6efa7e8aefad24455deb128588c98a9a3f4fd12f` |
| SHA-256 | `2d792766efbffc06ae5d70c15e5268684c2b82e1bdbaf4649f7f6db667798dc1` |
| SHA3-384 | `4a5d21f0650e86ed899360427ac813e1288f918dbeba2e4156f2edfd06cb878a49c07f1de3a7047e3a4f177094f71c5c` |
| TLSH | `T16AF3975A6E228F7DF17C873047F74E20976D23DA26E1D684D2ACC1145F2429E642FBB8` |
| TELFHASH | `t1504187180e7413f0a3356d9e559dfb77e6a330db7e126d338e11e96a97689834e10c0c` |
| SSDEEP | `3072:QyqjIIgH2o/QOfmVWBCkLzXzAJewHVtJFwllj7Qtd:QyqjIIgWQQGBtLzc8w1fFwbj7Qtd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_2d792766
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d792766efbffc06ae5d70c15e5268684c2b82e1bdbaf4649f7f6db667798dc1"
    family = "Mirai"
    file_name = "eclipse.mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:14:03"
  condition:
    hash.sha256(0, filesize) == "2d792766efbffc06ae5d70c15e5268684c2b82e1bdbaf4649f7f6db667798dc1"
}
```

### Sample 76: `598b2727373d4c30`

| Field | Value |
|---|---|
| SHA-256 | `598b2727373d4c3025a900db1781a6546fc3bb98da754be2b09c46abcdae9465` |
| Family label | `WARDENStealer` |
| File name | `cx-programmer 9.1 free download full.exe` |
| File type | `exe` |
| First seen | `2026-12-06 07:12:09` |
| Reporter | `abuse_ch` |
| Tags | `de-pumped, exe, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f577991b09beaaa4e04ffa1308ad2fdc` |
| SHA-1 | `930b324b7a2538a852aa9dd9f5b8bdd63c292946` |
| SHA-256 | `598b2727373d4c3025a900db1781a6546fc3bb98da754be2b09c46abcdae9465` |
| SHA3-384 | `0cde359747aa954e154b70e0909e6d7d623aef3615abebdca044c69c3b8506530935fb2ced9705522524d7ea97525440` |
| IMPHASH | `eb2732f95622c492738f36da47f62ca6` |
| TLSH | `T115050202F79541E9C07AC67846555613EAB37C150B20AEFBAB88572B2E377E18F3DB10` |
| SSDEEP | `24576:Tsi8kapo8x1euPNnTDPnmVpgKsTBcBK7:wBxeuPxU/sdcY` |
| ICON-DHASH | `d4a8cac8cccce8d4` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_076_598b2727
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "598b2727373d4c3025a900db1781a6546fc3bb98da754be2b09c46abcdae9465"
    family = "WARDENStealer"
    file_name = "cx-programmer 9.1 free download full.exe"
    file_type = "exe"
    first_seen = "2026-12-06 07:12:09"
  condition:
    hash.sha256(0, filesize) == "598b2727373d4c3025a900db1781a6546fc3bb98da754be2b09c46abcdae9465"
}
```

### Sample 77: `69068848bb3cd71e`

| Field | Value |
|---|---|
| SHA-256 | `69068848bb3cd71e52b5c5d586c04df1fe2d5c5f0cac4cf5ace888b951b5a102` |
| Family label | `Mirai` |
| File name | `mpsl` |
| File type | `elf` |
| First seen | `2026-12-06 07:12:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1cfd0dd56ef783e60695e45b5efec78` |
| SHA-1 | `9f42f84710a782216022e3e9a1ced8a3361079a6` |
| SHA-256 | `69068848bb3cd71e52b5c5d586c04df1fe2d5c5f0cac4cf5ace888b951b5a102` |
| SHA3-384 | `9138e275ff7af111d9090583d12a7ef537d652e0aaaa525804f72b717500b75f3a8f86a7e1efe669e66ac9658ceb74b5` |
| TLSH | `T19624C8067BA50FF7CC9BDE3702E6061124CDE44627A63B367238E974B60A64E59D3C64` |
| TELFHASH | `t139716254953c15d9de239c19a4a96be35957f02a22e4bf29ff22cccc084e46cf218d0f` |
| SSDEEP | `6144:MsqMl5C5rUpOL93uE+BacE0ZDkGWfaFdCGXYjQD:x8Gp7wcE0ZDkGWfaFdCGXYjQD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_69068848
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69068848bb3cd71e52b5c5d586c04df1fe2d5c5f0cac4cf5ace888b951b5a102"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:12:04"
  condition:
    hash.sha256(0, filesize) == "69068848bb3cd71e52b5c5d586c04df1fe2d5c5f0cac4cf5ace888b951b5a102"
}
```

### Sample 78: `a5eb233c1c25ec4e`

| Field | Value |
|---|---|
| SHA-256 | `a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4` |
| Family label | `unknown` |
| File name | `a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4.bin` |
| File type | `js` |
| First seen | `2026-12-06 07:11:47` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `685275050ae1dabeff18090fb4adce0a` |
| SHA-1 | `c8c64511e6d540e71660301d60f36c116982ab01` |
| SHA-256 | `a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4` |
| SHA3-384 | `3915c944096770aa15eb31f7743217ec46ddfeb3ee97abb3139d87eee6d796c61dde473adbd864fa0511c9d5676963c8` |
| TLSH | `T154F283843FC07441274B2E3F7B1B74E8F21A1CB97988458BF614BC44F966616F6E1A36` |
| SSDEEP | `768:z/b2WoHmVCwqxadp4NMtSxJE1kZKOpewg0zuN+s/HWjfjAAqcRq2PmjXXbGlSwKq:rbBoHyFkFriXPofxk8yo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_a5eb233c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4"
    family = "unknown"
    file_name = "a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:11:47"
  condition:
    hash.sha256(0, filesize) == "a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4"
}
```

### Sample 79: `ef71bea78ecc6d61`

| Field | Value |
|---|---|
| SHA-256 | `ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b` |
| Family label | `unknown` |
| File name | `ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b.bin` |
| File type | `js` |
| First seen | `2026-12-06 07:11:43` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5eec9326e0395573dd8bffb7f4902791` |
| SHA-1 | `841b8f2c54230070a25fed3c4ab54b5e0cafab9a` |
| SHA-256 | `ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b` |
| SHA3-384 | `12b3114efe1e4fe1af1748b56939efaad3b92ac6d4662ac472ca4e7dc6e0291b3aba8af2d3f5e18c61d1d857dc9c2741` |
| TLSH | `T1FCE286813BC064666343AABBBA1BF1D4E65B0CB93A8D484BF614FC44F562627D7F1930` |
| SSDEEP | `768:pZv10pkjlkpKiBns126OxGIoQPIRWXNPP9D5MA1lsUrI6gqyleP1ure9fUIq08Pm:71ApDfeyzuqU2WNif` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_ef71bea7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b"
    family = "unknown"
    file_name = "ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:11:43"
  condition:
    hash.sha256(0, filesize) == "ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b"
}
```

### Sample 80: `f6cbf6cb09cbbba1`

| Field | Value |
|---|---|
| SHA-256 | `f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f` |
| Family label | `unknown` |
| File name | `f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f` |
| File type | `elf` |
| First seen | `2026-12-06 07:11:06` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e36c5077470ee94eb9663f83fe26f95` |
| SHA-1 | `2a265a07478e2197e03d6516f5c4e55673be2941` |
| SHA-256 | `f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f` |
| SHA3-384 | `aaac1cd1542ac34454d7565232593b65165d7db113b6dfb91b07fbd24d539cff32a567e54c99bb021260acb1924f853b` |
| TLSH | `T17B863343A266F63BE06ED9386951C381A7BEB457D205D703DEA423DB8E6D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhXx:I7FDOuKsnbulZR0V7kuE3VVmmh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_f6cbf6cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f"
    family = "unknown"
    file_name = "f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f"
    file_type = "elf"
    first_seen = "2026-12-06 07:11:06"
  condition:
    hash.sha256(0, filesize) == "f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f"
}
```

### Sample 81: `b8f6a41c87c365cf`

| Field | Value |
|---|---|
| SHA-256 | `b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b` |
| Family label | `unknown` |
| File name | `b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b` |
| File type | `elf` |
| First seen | `2026-12-06 07:11:01` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36de6ae5919defaba47f13e2a7277af5` |
| SHA-1 | `b18dbfcb1d917ae2a397d8304292fb4fc42415a3` |
| SHA-256 | `b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b` |
| SHA3-384 | `e6432224524a1bee89bfab76a38629438bb6249f0bb06101e58deb455d3d12ae3a747b6d245b200afd3511de3fffb96c` |
| TLSH | `T1FC863343A266F63AF06ED9386951C381A7BEB057D205DB13DEA423DB4E6D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhXN:I7FDOuKsnbulZR0V7kuE3VVmmd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_b8f6a41c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b"
    family = "unknown"
    file_name = "b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b"
    file_type = "elf"
    first_seen = "2026-12-06 07:11:01"
  condition:
    hash.sha256(0, filesize) == "b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b"
}
```

### Sample 82: `536999e722c268c7`

| Field | Value |
|---|---|
| SHA-256 | `536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab` |
| Family label | `unknown` |
| File name | `536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:56` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17191c568a5a05aac16d0a0a4acb8d5f` |
| SHA-1 | `00fa4bb5d18bc2cc63d946ba8575233f6bb49a75` |
| SHA-256 | `536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab` |
| SHA3-384 | `1e7818ebcc7b6f316e50c4f0f70a3319df7f575ed8323ab3dc771dc2361d44927830b322771e783c4be4d41b8e86637e` |
| TLSH | `T1BE863383A156F23AE06ED9386991C381A7BEB457D2159713CE9433EB8E3D1748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbD:I7FDOuKsnbulZR0V7kuE3VVmI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_536999e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab"
    family = "unknown"
    file_name = "536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:56"
  condition:
    hash.sha256(0, filesize) == "536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab"
}
```

### Sample 83: `ea23dac264561508`

| Field | Value |
|---|---|
| SHA-256 | `ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103` |
| Family label | `unknown` |
| File name | `ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:50` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff271e191999f617c39f02234c4310ef` |
| SHA-1 | `b1eccef7683bf5727514d62127588f4c4f6950e9` |
| SHA-256 | `ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103` |
| SHA3-384 | `941e8f38a153d7a7560bc0202d163bf2723003a0128f769b2de4a33e861365e241da6a464c4a178483c1238a948960e8` |
| TLSH | `T10E863343A266F63BE06ED9386951C381A7BEB457D205D703DDA423DB8E6E0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhP:I7FDOuKsnbulZR0V7kuE3VVmmP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_ea23dac2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103"
    family = "unknown"
    file_name = "ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:50"
  condition:
    hash.sha256(0, filesize) == "ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103"
}
```

### Sample 84: `950c8af861d11d0b`

| Field | Value |
|---|---|
| SHA-256 | `950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603` |
| Family label | `unknown` |
| File name | `950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:45` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `632e3c3c4150e247db6014b9469ba755` |
| SHA-1 | `bad2ba9cf1f5a6f19f170db28581f68115f457b5` |
| SHA-256 | `950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603` |
| SHA3-384 | `66177e707a7e538e78cf4d69cbf617e3d48a5af2b8288c0e65fadf76860795a3d7bfab388b2f7be3fd0f0ccf800d1711` |
| TLSH | `T19C863343A266F63BF06ED9386951C381A7BEB057D215D703DAA423DB8E6D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhX6:I7FDOuKsnbulZR0V7kuE3VVmmq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_950c8af8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603"
    family = "unknown"
    file_name = "950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:45"
  condition:
    hash.sha256(0, filesize) == "950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603"
}
```

### Sample 85: `0873fe5c32064696`

| Field | Value |
|---|---|
| SHA-256 | `0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488` |
| Family label | `unknown` |
| File name | `0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:40` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d79c612f7a9559e8930fd9f842bf11b0` |
| SHA-1 | `d6e7f665a8864952a696eb63cb5093265fa147a8` |
| SHA-256 | `0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488` |
| SHA3-384 | `4fc85abd89ad94767e4e01827de7ba8b0a08804d9ca0effb7e0dcbb855739bcc13ff8cecea1a6dab515a8fb5ca2aa513` |
| TLSH | `T12C863343A266F63AF06ED9386951C381A7BEB057D205DB13DEA423DB4E6D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhXC:I7FDOuKsnbulZR0V7kuE3VVmmy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_0873fe5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
    family = "unknown"
    file_name = "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:40"
  condition:
    hash.sha256(0, filesize) == "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
}
```

### Sample 86: `e3aba160cbf6af7f`

| Field | Value |
|---|---|
| SHA-256 | `e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46` |
| Family label | `unknown` |
| File name | `e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:35` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `02be38d5242ac47442f68dbc88256b23` |
| SHA-1 | `a87068d9d1de92c6184bc1063d8d6560ea13aca7` |
| SHA-256 | `e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46` |
| SHA3-384 | `e1c5ffcc1bc61019387bba8ec6cba5d9eb64e3946fd98f94ccbb7327b43f0660e6f406ac5ba058acdf02eb124070454e` |
| TLSH | `T102863343A256F23BE02ED9386991C381A7BEB457E215D713DDA423EB8E6D0748F81374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhf:I7FDOuKsnbulZR0V7kuE3VVmmf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_e3aba160
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46"
    family = "unknown"
    file_name = "e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:35"
  condition:
    hash.sha256(0, filesize) == "e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46"
}
```

### Sample 87: `576049cfa322af6d`

| Field | Value |
|---|---|
| SHA-256 | `576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734` |
| Family label | `unknown` |
| File name | `576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:30` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7793f0255b90972adab279d443472d27` |
| SHA-1 | `49c1c466feca473fa3ac2152b68a0e273faf3f98` |
| SHA-256 | `576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734` |
| SHA3-384 | `7974beaab9f8270d4771343618f443382d16a23b196b9c7ea6477737e415d9d5e557afe238cda5c5c869243c5ac0c236` |
| TLSH | `T1F6863343A266F63BE06ED9386951C381A3BEB057D2159713DDA423DB8F6D0B48F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhF:I7FDOuKsnbulZR0V7kuE3VVmmF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_576049cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734"
    family = "unknown"
    file_name = "576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:30"
  condition:
    hash.sha256(0, filesize) == "576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734"
}
```

### Sample 88: `7c4247c4ceb41bd9`

| Field | Value |
|---|---|
| SHA-256 | `7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c` |
| Family label | `unknown` |
| File name | `7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:25` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `15d25ae80c277d5d82d210ec0750df67` |
| SHA-1 | `b90852503ea6478b4b34aa3ee09397ab27bc945e` |
| SHA-256 | `7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c` |
| SHA3-384 | `205aa43f0e15a7c12de70f41aa6d7c1ea15fb480dec8e9549e335fbb0cf98bdaedb050f7db625e57e8d369336db41fda` |
| TLSH | `T144863343A256F23BE02ED9386991C381A7BEB457D215D713DDA423EB8E6E0748F81374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhd:I7FDOuKsnbulZR0V7kuE3VVmmd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_7c4247c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c"
    family = "unknown"
    file_name = "7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:25"
  condition:
    hash.sha256(0, filesize) == "7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c"
}
```

### Sample 89: `a51d51d34f739e8f`

| Field | Value |
|---|---|
| SHA-256 | `a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860` |
| Family label | `unknown` |
| File name | `a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:20` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `769ef479ecf15a0d77dabfcf58298bb9` |
| SHA-1 | `989a6310528e8d60bd04b2c73454f97ea79b2ca6` |
| SHA-256 | `a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860` |
| SHA3-384 | `d02e341de857a15400a24c7c81e9ab9e2cebd53123595cfa5b13ed47df8db6b8c042b8cf011b905bd6a0d6f3f8f130e0` |
| TLSH | `T1DE863343A256F23BE02ED9386991C381A7BEB057D215D713DDA423EB8E6E1748F81374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhs:I7FDOuKsnbulZR0V7kuE3VVmms` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_a51d51d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860"
    family = "unknown"
    file_name = "a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:20"
  condition:
    hash.sha256(0, filesize) == "a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860"
}
```

### Sample 90: `c1b8b642d1c24bdf`

| Field | Value |
|---|---|
| SHA-256 | `c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3` |
| Family label | `CoinMiner` |
| File name | `c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3` |
| File type | `exe` |
| First seen | `2026-12-06 07:10:15` |
| Reporter | `chka` |
| Tags | `CoinMiner, exe, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b31ac41ecff78bae855a37c31e59626` |
| SHA-1 | `da66577e65a337aae20cf77ec39ae5bdca773e08` |
| SHA-256 | `c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3` |
| SHA3-384 | `f0b07173767eeab2d6dd440d67b1608eeb5804022d0194c81e20346d71977844aaccdc00e26332bb0141202c142602f6` |
| IMPHASH | `91ae93ed3ff0d6f8a4f22d2edd30a58e` |
| TLSH | `T1C9D53315F880D072E039147619F98AB5B038BC315B6596DFB3E93A381E342E42779ADF` |
| SSDEEP | `49152:R3XTWsOBDNQ2iselXOfTITJR0nrtFPpXmfiSLI+VxBSTkqq:RLGSThOfTCiFBXmfFs+JMq` |
| ICON-DHASH | `7c70747474d67274` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_090_c1b8b642
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3"
    family = "CoinMiner"
    file_name = "c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3"
    file_type = "exe"
    first_seen = "2026-12-06 07:10:15"
  condition:
    hash.sha256(0, filesize) == "c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3"
}
```

### Sample 91: `4940f9801c43daab`

| Field | Value |
|---|---|
| SHA-256 | `4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece` |
| Family label | `unknown` |
| File name | `4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:12` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `77254a5fa5d6e7a380ec42f39b7dbd13` |
| SHA-1 | `e39d116203ac9d91e067022976e9d594d7a07c47` |
| SHA-256 | `4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece` |
| SHA3-384 | `9d8bd04fd4b9dde783b9daa587c2667f485b4a1bc620303e3fb811a3afcd6854940dad4d96139e9817df96865ddc807b` |
| TLSH | `T177863343A156F23BE06ED9386991C381A7BEF467D2159703DE9433EB8E2D1648F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbO:I7FDOuKsnbulZR0V7kuE3VVm5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_4940f980
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece"
    family = "unknown"
    file_name = "4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:12"
  condition:
    hash.sha256(0, filesize) == "4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece"
}
```

### Sample 92: `f3bb4196eb2b53b7`

| Field | Value |
|---|---|
| SHA-256 | `f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096` |
| Family label | `unknown` |
| File name | `f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:06` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c92655cb04ceeb9c8178dc697711a4bc` |
| SHA-1 | `580f51e4513e8336f5c33bba4964eff0141dfcf2` |
| SHA-256 | `f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096` |
| SHA3-384 | `cf0b90f5211663f3a99a75e70b8a7347c0585884361baeaac6a9dd75a01d0211f5071a8b363bf58295a7f94f40e1c330` |
| TLSH | `T113863343A196F23BE06ED9386991C381A7BEF057D2159703DE9423EB8E6D1748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbD:I7FDOuKsnbulZR0V7kuE3VVmM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_f3bb4196
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096"
    family = "unknown"
    file_name = "f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:06"
  condition:
    hash.sha256(0, filesize) == "f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096"
}
```

### Sample 93: `681348d6acfc0f45`

| Field | Value |
|---|---|
| SHA-256 | `681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf` |
| Family label | `unknown` |
| File name | `681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf` |
| File type | `elf` |
| First seen | `2026-12-06 07:10:01` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3d4188bb6bd9f31a1c14e79460cb9c3` |
| SHA-1 | `5b8a20403c73701c4dcdadf8d7f8e92a0bfa2637` |
| SHA-256 | `681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf` |
| SHA3-384 | `7fb0cef93bbf0513b2570e77551ec84152e1f5e779faceba39a812522e637fb87637f5d16f6aea1a8cc14a208d6f57cc` |
| TLSH | `T1D5863343A266F63BE06ED9386951C381A3BEB057D215D703DEA423EB8E6D1748F81374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrhL:I7FDOuKsnbulZR0V7kuE3VVmmL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_681348d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf"
    family = "unknown"
    file_name = "681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:01"
  condition:
    hash.sha256(0, filesize) == "681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf"
}
```

### Sample 94: `10a25e2c033a246c`

| Field | Value |
|---|---|
| SHA-256 | `10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df` |
| Family label | `unknown` |
| File name | `10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:56` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04bff7cefcdd2d3e3b060ba869476b3e` |
| SHA-1 | `34e014bc08d1b5b22203bc41a14d28da4d1d557a` |
| SHA-256 | `10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df` |
| SHA3-384 | `0faa0b917beca87d752110db8adfe49fc1310ab80f6588630752eec645bde728f06015680970cf601719479870a41946` |
| TLSH | `T130863343A196F23BE06ED9386991C381A7BEF457D2159703DDA433EB8E7D0648E82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGb5:I7FDOuKsnbulZR0V7kuE3VVmi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_10a25e2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df"
    family = "unknown"
    file_name = "10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:56"
  condition:
    hash.sha256(0, filesize) == "10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df"
}
```

### Sample 95: `0f52835522937b09`

| Field | Value |
|---|---|
| SHA-256 | `0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067` |
| Family label | `unknown` |
| File name | `0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:52` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3bb3fe2d644c5cbd441e6f4708a804af` |
| SHA-1 | `89dc286a72347aba11eeaab0a133f0bb931c8aba` |
| SHA-256 | `0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067` |
| SHA3-384 | `6ec51ad00fc398e456d9e58d4326896ffa48de42ac1b31e61f14918e35ae4ed13378c87cd91522a262f706d91639a136` |
| TLSH | `T1D0863343A296F23BE02ED9386991C381A7BEB457D2159713DDA423DB8E7D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbG:I7FDOuKsnbulZR0V7kuE3VVmR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_0f528355
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067"
    family = "unknown"
    file_name = "0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:52"
  condition:
    hash.sha256(0, filesize) == "0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067"
}
```

### Sample 96: `bd8f9e06ebe121f3`

| Field | Value |
|---|---|
| SHA-256 | `bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9` |
| Family label | `unknown` |
| File name | `bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:48` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `31e07fab8109d2da9c5eb22d0833c147` |
| SHA-1 | `c794dc5b628d3aaa365bebeefe5290c9c0887d09` |
| SHA-256 | `bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9` |
| SHA3-384 | `00cb0674428fc293af378c3a9ba2746408a161e6cae081f121f0bb14f3dfc779eb4742aa35438276d220b2fa8fcafa3a` |
| TLSH | `T1D4763383A156F23BE06ED9386991C380A7BEB457D2159713DE9433EB8E3D1648F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGb6:I7FDOuKsnbulZR0V7kuE3VVml` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_bd8f9e06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9"
    family = "unknown"
    file_name = "bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:48"
  condition:
    hash.sha256(0, filesize) == "bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9"
}
```

### Sample 97: `f55d0a8c29f77a36`

| Field | Value |
|---|---|
| SHA-256 | `f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9` |
| Family label | `unknown` |
| File name | `f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:43` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bcefb8aa0303ed814854b3850965d86d` |
| SHA-1 | `f56b860c32f43f6b72095eacdef9fbdb047012b8` |
| SHA-256 | `f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9` |
| SHA3-384 | `83d748cb0b0e22bd208f17ee08266bd901001df5c92a5d6accdd327e78d80880e2d7e3b321619af95061863dba22577a` |
| TLSH | `T144863343A256F23BE02ED9386991C381A7BEF457D2159713DDA423EB8E6D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbrE:I7FDOuKsnbulZR0V7kuE3VVmv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_f55d0a8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9"
    family = "unknown"
    file_name = "f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:43"
  condition:
    hash.sha256(0, filesize) == "f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9"
}
```

### Sample 98: `b0f09841e624a84a`

| Field | Value |
|---|---|
| SHA-256 | `b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2` |
| Family label | `unknown` |
| File name | `b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:39` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b66d12611690cf95012e39d5da3313d9` |
| SHA-1 | `04e1b797ed6a3eade496188322bda1ab5620d64c` |
| SHA-256 | `b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2` |
| SHA3-384 | `454adc71554da546dea7fb593fd60637cf0d2e9307d4311aea4038abbb623f7174128f4357fe7b315813cbb5ec218651` |
| TLSH | `T158863343A196F23BE02ED9386991C381A7BEB457D2159713DDA423EB8E7D0748F82374` |
| SSDEEP | `196608:ux7Fpt9Aucrsnb9o3VZR0/dt9kuE3VVz9gGbk:I7FDOuKsnbulZR0V7kuE3VVm3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_b0f09841
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2"
    family = "unknown"
    file_name = "b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:39"
  condition:
    hash.sha256(0, filesize) == "b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2"
}
```

### Sample 99: `c37545a363d8ce6a`

| Field | Value |
|---|---|
| SHA-256 | `c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c` |
| Family label | `unknown` |
| File name | `c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:35` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7bec0de41b118b12babcfab5be033478` |
| SHA-1 | `6228d4663c2cdab3e283671793584116aa303433` |
| SHA-256 | `c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c` |
| SHA3-384 | `762de558371831a5ccc8acd42c45b991dd715b49b016feda29b61ece0f88bdf50a318c64eaa833666af4f737493fa75e` |
| TLSH | `T1BD02FD029790DA75E66D563A705312750ACBF53808F62B0F4C21AD21AE070878C36C55` |
| SSDEEP | `24:GEiUKFFGvcbGrlyznh5ThfsuZxU1swbK04tvWLD:GEEKvcvh5TauZxUGwOM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_c37545a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c"
    family = "unknown"
    file_name = "c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:35"
  condition:
    hash.sha256(0, filesize) == "c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c"
}
```

### Sample 100: `a944fd24c72d8b5c`

| Field | Value |
|---|---|
| SHA-256 | `a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af` |
| Family label | `unknown` |
| File name | `a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af` |
| File type | `elf` |
| First seen | `2026-12-06 07:09:31` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79cb80fa0a5de92bef95a53af71a43b1` |
| SHA-1 | `240bc8c483a690724e763daa62b8d7cc29afd763` |
| SHA-256 | `a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af` |
| SHA3-384 | `21e6b78edd5e7b073323f70043c5991ce3150129c8c1e8b6403f8b4c474f17c5a7fa124f8edd1018e935e54b4dd9dbe9` |
| TLSH | `T1B8528DD1FBC4EE61C8A82D73484F76D58847E8B67836636CB427563257020CC21AAC22` |
| SSDEEP | `96:GSEyUyTbGunpenhdNRZaAaY+UeVYefdc7fmHS/55lTh+CIcr2ol5QAdO:GspXOrNRZ1aY+UgAB+PcCo/Q8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_a944fd24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af"
    family = "unknown"
    file_name = "a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:31"
  condition:
    hash.sha256(0, filesize) == "a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af"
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
 * Generated: 2026-12-06T07:47:23.490776+00:00
 */

rule MalwareBazaar_unknown_001_76ead2b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "76ead2b7aeae0c3865ea28797d61e5be5d23b5e034f06c0ee7725433673cc74f"
    family = "unknown"
    file_name = "macho_76ead2b7aeae.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:45:41"
  condition:
    hash.sha256(0, filesize) == "76ead2b7aeae0c3865ea28797d61e5be5d23b5e034f06c0ee7725433673cc74f"
}

rule MalwareBazaar_unknown_002_8af00a0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be"
    family = "unknown"
    file_name = "8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be"
    file_type = "exe"
    first_seen = "2026-12-06 07:43:47"
  condition:
    hash.sha256(0, filesize) == "8af00a0d32a1238979c3dbcb3a11b7c358ab41d865ee9c15ce2612df03a944be"
}

rule MalwareBazaar_unknown_003_18f8a9d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18f8a9d3f81213587e4afa1b4462763deacee6597bdaf86ea51479721f605d16"
    family = "unknown"
    file_name = "macho_18f8a9d3f812.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:43:39"
  condition:
    hash.sha256(0, filesize) == "18f8a9d3f81213587e4afa1b4462763deacee6597bdaf86ea51479721f605d16"
}

rule MalwareBazaar_Mirai_004_b9970a00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9970a00880376e4f4ea49cb763f27589d30b7a66fbfc9dcaae8b622b239fadc"
    family = "Mirai"
    file_name = "linux_arm"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:27"
  condition:
    hash.sha256(0, filesize) == "b9970a00880376e4f4ea49cb763f27589d30b7a66fbfc9dcaae8b622b239fadc"
}

rule MalwareBazaar_unknown_005_c874ac2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c874ac2d77a9ad17bbed3e35d51f62909093088c6c5df01757170b737baceeab"
    family = "unknown"
    file_name = "chisel_mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:24"
  condition:
    hash.sha256(0, filesize) == "c874ac2d77a9ad17bbed3e35d51f62909093088c6c5df01757170b737baceeab"
}

rule MalwareBazaar_Mirai_006_666b74d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "666b74d3c0cac811d65ec4ed69e8905d303e4690b093e3ee98c9086a3a1d07a7"
    family = "Mirai"
    file_name = "main_mpsl2"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:21"
  condition:
    hash.sha256(0, filesize) == "666b74d3c0cac811d65ec4ed69e8905d303e4690b093e3ee98c9086a3a1d07a7"
}

rule MalwareBazaar_unknown_007_45b6f597
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45b6f597b6fdcad7e304eb5c3ce66c6ff665128db074cc0caee0457cbfc69ea5"
    family = "unknown"
    file_name = "chisel_armv7"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:18"
  condition:
    hash.sha256(0, filesize) == "45b6f597b6fdcad7e304eb5c3ce66c6ff665128db074cc0caee0457cbfc69ea5"
}

rule MalwareBazaar_Mirai_008_c7aaa688
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7aaa68894227d9a1d236320cf80e68a0f27cdf1357408eb8459364596c4b907"
    family = "Mirai"
    file_name = "main_musl_mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:15"
  condition:
    hash.sha256(0, filesize) == "c7aaa68894227d9a1d236320cf80e68a0f27cdf1357408eb8459364596c4b907"
}

rule MalwareBazaar_Mirai_009_3b9b8b03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b9b8b0356c19c44e2f47eeb41f24d0fa009929178e63093c800c273141d8ad3"
    family = "Mirai"
    file_name = "main_dbg2"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:12"
  condition:
    hash.sha256(0, filesize) == "3b9b8b0356c19c44e2f47eeb41f24d0fa009929178e63093c800c273141d8ad3"
}

rule MalwareBazaar_unknown_010_6042a845
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6042a84529958a04a2d46384139da3ef016bf9498e791cd5e34dfecec2baa1d2"
    family = "unknown"
    file_name = "chisel_armv5"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:09"
  condition:
    hash.sha256(0, filesize) == "6042a84529958a04a2d46384139da3ef016bf9498e791cd5e34dfecec2baa1d2"
}

rule MalwareBazaar_unknown_011_8d11bd36
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d11bd36a91f28e3e85d53e90608b14c8805f99b8cb9a2550e904f0884ba2c35"
    family = "unknown"
    file_name = "linux_arm"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:06"
  condition:
    hash.sha256(0, filesize) == "8d11bd36a91f28e3e85d53e90608b14c8805f99b8cb9a2550e904f0884ba2c35"
}

rule MalwareBazaar_Mirai_012_cfe36247
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfe36247291098231c8ec93e686ee048635d7f14df26409cd2e4e6f0a5fd5e95"
    family = "Mirai"
    file_name = "main_mpsl3"
    file_type = "elf"
    first_seen = "2026-12-06 07:43:03"
  condition:
    hash.sha256(0, filesize) == "cfe36247291098231c8ec93e686ee048635d7f14df26409cd2e4e6f0a5fd5e95"
}

rule MalwareBazaar_unknown_013_fd3a251f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc"
    family = "unknown"
    file_name = "fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc"
    file_type = "exe"
    first_seen = "2026-12-06 07:42:47"
  condition:
    hash.sha256(0, filesize) == "fd3a251fe6ecf05af8b6c164d9554c303730d8b7774becad837a9c9e00a701fc"
}

rule MalwareBazaar_unknown_014_6672f1f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6672f1f9c6458f601f2f2f680bd8bb78a98710df52083abfe7e1f705ccacd634"
    family = "unknown"
    file_name = "getchisel.sh"
    file_type = "sh"
    first_seen = "2026-12-06 07:41:58"
  condition:
    hash.sha256(0, filesize) == "6672f1f9c6458f601f2f2f680bd8bb78a98710df52083abfe7e1f705ccacd634"
}

rule MalwareBazaar_unknown_015_92818267
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92818267e9fbfa1938e5b9f968cf9112f29f1d6d31ff5fdb1707e46f16dd6226"
    family = "unknown"
    file_name = "s.sh"
    file_type = "sh"
    first_seen = "2026-12-06 07:41:53"
  condition:
    hash.sha256(0, filesize) == "92818267e9fbfa1938e5b9f968cf9112f29f1d6d31ff5fdb1707e46f16dd6226"
}

rule MalwareBazaar_Ngioweb_016_dd9b9f10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd9b9f10634d724edb74b6f634b35665acc82c10ca1ed1364337b3e84b3f5da5"
    family = "Ngioweb"
    file_name = "main_armel"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:51"
  condition:
    hash.sha256(0, filesize) == "dd9b9f10634d724edb74b6f634b35665acc82c10ca1ed1364337b3e84b3f5da5"
}

rule MalwareBazaar_unknown_017_d589ebf8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d589ebf8db9901182598ba342b8a1f34756c2a93cde5c28ff17d11320a3184de"
    family = "unknown"
    file_name = "macho_d589ebf8db99.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:41:50"
  condition:
    hash.sha256(0, filesize) == "d589ebf8db9901182598ba342b8a1f34756c2a93cde5c28ff17d11320a3184de"
}

rule MalwareBazaar_Mirai_018_bfebe6a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bfebe6a1b99d65797d0ba3903c6f39480cf7cbc474479e35e0753800a62516fa"
    family = "Mirai"
    file_name = "main_mips3"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:48"
  condition:
    hash.sha256(0, filesize) == "bfebe6a1b99d65797d0ba3903c6f39480cf7cbc474479e35e0753800a62516fa"
}

rule MalwareBazaar_Mirai_019_80033294
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "800332942b91cb23d455d37f2bfa13fa5fda2dc1d9bf0773d0592ac35bf731d1"
    family = "Mirai"
    file_name = "linux_amd64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:46"
  condition:
    hash.sha256(0, filesize) == "800332942b91cb23d455d37f2bfa13fa5fda2dc1d9bf0773d0592ac35bf731d1"
}

rule MalwareBazaar_unknown_020_ca82aeef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca82aeef952085d7267c650a2c3697a1a45c578e37ec99357beef61373c568f5"
    family = "unknown"
    file_name = "chisel_armv6"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:43"
  condition:
    hash.sha256(0, filesize) == "ca82aeef952085d7267c650a2c3697a1a45c578e37ec99357beef61373c568f5"
}

rule MalwareBazaar_Mirai_021_292bf707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "292bf707fbef42d58758f00ab48f940e120303dd060b22a1ebcaff352c469ea7"
    family = "Mirai"
    file_name = "main_sf1"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:40"
  condition:
    hash.sha256(0, filesize) == "292bf707fbef42d58758f00ab48f940e120303dd060b22a1ebcaff352c469ea7"
}

rule MalwareBazaar_Gafgyt_022_144f56a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "144f56a6726663c497e508af4191deea1e07b65592a7cacc369c5c4c120e652c"
    family = "Gafgyt"
    file_name = "main_aarch64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:37"
  condition:
    hash.sha256(0, filesize) == "144f56a6726663c497e508af4191deea1e07b65592a7cacc369c5c4c120e652c"
}

rule MalwareBazaar_Mirai_023_804275ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "804275ffc54f5442365c99d7f6e47f67b6ae8e02ec363633d60bf51dc72ab0d4"
    family = "Mirai"
    file_name = "main_m2"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:34"
  condition:
    hash.sha256(0, filesize) == "804275ffc54f5442365c99d7f6e47f67b6ae8e02ec363633d60bf51dc72ab0d4"
}

rule MalwareBazaar_unknown_024_65205a5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65205a5b47955fd5f1748ad83bb4c3d45b89666467602925fe20350ca510ef8c"
    family = "unknown"
    file_name = "chisel_mipsle"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:30"
  condition:
    hash.sha256(0, filesize) == "65205a5b47955fd5f1748ad83bb4c3d45b89666467602925fe20350ca510ef8c"
}

rule MalwareBazaar_Mirai_025_bbc0b314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbc0b314bbc2c3ddd146eca4bc6ce9bc6c9bb8abcab9c0d941d2bf5b014a6d3b"
    family = "Mirai"
    file_name = "main_mips2"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:26"
  condition:
    hash.sha256(0, filesize) == "bbc0b314bbc2c3ddd146eca4bc6ce9bc6c9bb8abcab9c0d941d2bf5b014a6d3b"
}

rule MalwareBazaar_Mirai_026_70372029
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "703720299e1461947a60adae254644975db8492cb4cd9e710170e21f3c73dd93"
    family = "Mirai"
    file_name = "nw_update1"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:24"
  condition:
    hash.sha256(0, filesize) == "703720299e1461947a60adae254644975db8492cb4cd9e710170e21f3c73dd93"
}

rule MalwareBazaar_Mirai_027_0ae3b2ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9"
    family = "Mirai"
    file_name = "linux_arm64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:24"
  condition:
    hash.sha256(0, filesize) == "0ae3b2ffe188542e5ae11976deb2f118fe1f2e7ed79de201a86a52e0f5ae56a9"
}

rule MalwareBazaar_unknown_028_8417fbcd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8417fbcd05a93f4c6ca1b971cb8fd7ba4702c283c1fdde47b8dce22affc6dba8"
    family = "unknown"
    file_name = "chisel_arm64"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:21"
  condition:
    hash.sha256(0, filesize) == "8417fbcd05a93f4c6ca1b971cb8fd7ba4702c283c1fdde47b8dce22affc6dba8"
}

rule MalwareBazaar_Mirai_029_5d03a1d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d03a1d012064f195a7bdfe27f8e93a3933c6d6d6f7ca04d7371d074510722b5"
    family = "Mirai"
    file_name = "main_mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:17"
  condition:
    hash.sha256(0, filesize) == "5d03a1d012064f195a7bdfe27f8e93a3933c6d6d6f7ca04d7371d074510722b5"
}

rule MalwareBazaar_Mirai_030_31c9ed06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31c9ed06f7374f02cc6e5002b2c5984714312701c61fbffb4a1319bbb9e51ba3"
    family = "Mirai"
    file_name = "main_arm7"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:15"
  condition:
    hash.sha256(0, filesize) == "31c9ed06f7374f02cc6e5002b2c5984714312701c61fbffb4a1319bbb9e51ba3"
}

rule MalwareBazaar_Mirai_031_cfc1bd21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfc1bd214be459d0ba6fc8ab846f1a27b7ee7d43c6961428c71d26767ca31c78"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:12"
  condition:
    hash.sha256(0, filesize) == "cfc1bd214be459d0ba6fc8ab846f1a27b7ee7d43c6961428c71d26767ca31c78"
}

rule MalwareBazaar_Mirai_032_25056c20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25056c20e1483a4413639632242362dadc9101227d4135ad62ab4ae75a5508b2"
    family = "Mirai"
    file_name = "main_mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:09"
  condition:
    hash.sha256(0, filesize) == "25056c20e1483a4413639632242362dadc9101227d4135ad62ab4ae75a5508b2"
}

rule MalwareBazaar_unknown_033_89cb5f7b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89cb5f7b92c915baa43dfe579c69cb7ea2391ef2c3c2c443b44b7a64f9573c76"
    family = "unknown"
    file_name = "nw_update1"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:06"
  condition:
    hash.sha256(0, filesize) == "89cb5f7b92c915baa43dfe579c69cb7ea2391ef2c3c2c443b44b7a64f9573c76"
}

rule MalwareBazaar_Mirai_034_f4249d06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f4249d06405dd9bfaca388669e1c6919c8892d23b9990c2269d6db84bf9236f0"
    family = "Mirai"
    file_name = "main_dbg3"
    file_type = "elf"
    first_seen = "2026-12-06 07:41:03"
  condition:
    hash.sha256(0, filesize) == "f4249d06405dd9bfaca388669e1c6919c8892d23b9990c2269d6db84bf9236f0"
}

rule MalwareBazaar_AMOS_035_9ab55c84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ab55c8495998236fdc635bc83153b2ff1cd314ada1e0cf889194b12eb247211"
    family = "AMOS"
    file_name = "macho_9ab55c849599.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:39:48"
  condition:
    hash.sha256(0, filesize) == "9ab55c8495998236fdc635bc83153b2ff1cd314ada1e0cf889194b12eb247211"
}

rule MalwareBazaar_unknown_036_9137388d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04"
    family = "unknown"
    file_name = "9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04"
    file_type = "gz"
    first_seen = "2026-12-06 07:39:43"
  condition:
    hash.sha256(0, filesize) == "9137388d5c4bfb843bde8bb96e37695446924dfc004eb3de76a71fd1956e4a04"
}

rule MalwareBazaar_Mirai_037_0879b64a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9"
    family = "Mirai"
    file_name = "0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:31"
  condition:
    hash.sha256(0, filesize) == "0879b64aabcea49631f043b3a285d6a152af635e6402a056739ab03545c9c1c9"
}

rule MalwareBazaar_Mirai_038_22fe67bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92"
    family = "Mirai"
    file_name = "22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:23"
  condition:
    hash.sha256(0, filesize) == "22fe67bc4ff5c5b6c2bb2c0ca2a7fbdb798674b85977647b79f9800f70160a92"
}

rule MalwareBazaar_Ngioweb_039_1f26b7ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958"
    family = "Ngioweb"
    file_name = "1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:18"
  condition:
    hash.sha256(0, filesize) == "1f26b7ea2a15b95361823ce3f027dcd6ed931f8650ea744ce7d0fe687e43c958"
}

rule MalwareBazaar_unknown_040_457d638d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d"
    family = "unknown"
    file_name = "457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:14"
  condition:
    hash.sha256(0, filesize) == "457d638da9b446b048dd92f6bf983700e70c0c1682d74f27d82c320a9c12b38d"
}

rule MalwareBazaar_unknown_041_012d718d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a"
    family = "unknown"
    file_name = "012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:11"
  condition:
    hash.sha256(0, filesize) == "012d718ddc7f208d2db64f2a24edcf1689f49b1ba5a43e9ad736fa108f31db2a"
}

rule MalwareBazaar_unknown_042_44735f63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
    family = "unknown"
    file_name = "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:07"
  condition:
    hash.sha256(0, filesize) == "44735f6304e1cd83c7c3f585dae3e6503d5ea3b745cc1e86435eeb36dba2d28e"
}

rule MalwareBazaar_unknown_043_813a9885
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e"
    family = "unknown"
    file_name = "813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e"
    file_type = "sh"
    first_seen = "2026-12-06 07:39:04"
  condition:
    hash.sha256(0, filesize) == "813a98857e220c832b9ad3fd417e1c51ce5e80174780cc61c0f0575e26d2a53e"
}

rule MalwareBazaar_unknown_044_71ab500c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8"
    family = "unknown"
    file_name = "71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8"
    file_type = "elf"
    first_seen = "2026-12-06 07:39:00"
  condition:
    hash.sha256(0, filesize) == "71ab500c83481efe83e4211b1c9c33f8eacb8e00bd685da58b9b5a97c9bf5ef8"
}

rule MalwareBazaar_Mirai_045_ee9c3005
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122"
    family = "Mirai"
    file_name = "ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122"
    file_type = "elf"
    first_seen = "2026-12-06 07:38:56"
  condition:
    hash.sha256(0, filesize) == "ee9c30050f95365009c04a5828732087ba0c4590a11efb468938fd80fe0f4122"
}

rule MalwareBazaar_unknown_046_79b78c29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2"
    family = "unknown"
    file_name = "79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2"
    file_type = "elf"
    first_seen = "2026-12-06 07:38:52"
  condition:
    hash.sha256(0, filesize) == "79b78c29f96ff08ad2719bcb3b991f7ccf4aa5c99632780e68fa16dc190440d2"
}

rule MalwareBazaar_Mirai_047_1a24f443
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad"
    family = "Mirai"
    file_name = "1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad"
    file_type = "elf"
    first_seen = "2026-12-06 07:38:47"
  condition:
    hash.sha256(0, filesize) == "1a24f4435d1d2f18fe2d7ce7d2b14d0b6f86cedbbaf04c2e81386634f1125aad"
}

rule MalwareBazaar_AMOS_048_903bbad0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "903bbad03ab949bea940012ebed04e9bd3be86d6c2680e8077e76d41ebd96d38"
    family = "AMOS"
    file_name = "macho_903bbad03ab9.bin"
    file_type = "macho"
    first_seen = "2026-12-06 07:38:06"
  condition:
    hash.sha256(0, filesize) == "903bbad03ab949bea940012ebed04e9bd3be86d6c2680e8077e76d41ebd96d38"
}

rule MalwareBazaar_CoinMiner_049_062357e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da"
    family = "CoinMiner"
    file_name = "062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da"
    file_type = "exe"
    first_seen = "2026-12-06 07:37:47"
  condition:
    hash.sha256(0, filesize) == "062357e3418c2768b1bbe7527f6e3a1d1a70b70d7ca4d0777a5397c4e74914da"
}

rule MalwareBazaar_CoinMiner_050_e438fb27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee"
    family = "CoinMiner"
    file_name = "e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee"
    file_type = "exe"
    first_seen = "2026-12-06 07:31:47"
  condition:
    hash.sha256(0, filesize) == "e438fb2753bb55056305fa62cfa0ad9a77c638d520468fd30cdfd1c7dab807ee"
}

rule MalwareBazaar_CoinMiner_051_bc871637
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf"
    family = "CoinMiner"
    file_name = "bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf"
    file_type = "exe"
    first_seen = "2026-12-06 07:26:47"
  condition:
    hash.sha256(0, filesize) == "bc87163717adb8ccb87a24fc8feb37f0ef2645ad7b345e6573e9a4a8d7138ccf"
}

rule MalwareBazaar_CoinMiner_052_8bb58ac8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de"
    family = "CoinMiner"
    file_name = "8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de"
    file_type = "exe"
    first_seen = "2026-12-06 07:25:47"
  condition:
    hash.sha256(0, filesize) == "8bb58ac80bc0ce81b2d0d3ac84e11d5311fad8bc8d1871105793ca675baa88de"
}

rule MalwareBazaar_unknown_053_3cdfe320
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d"
    family = "unknown"
    file_name = "3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:25:43"
  condition:
    hash.sha256(0, filesize) == "3cdfe320bb5eadb6f9f7535a77ae0b9f722be9444394963f1839a1f607d4fc4d"
}

rule MalwareBazaar_unknown_054_72078866
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99"
    family = "unknown"
    file_name = "720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:25:00"
  condition:
    hash.sha256(0, filesize) == "720788662518234c410830e4eeebcd42bbc22ae69ebd9f517398c6f1ac66ab99"
}

rule MalwareBazaar_unknown_055_fb54d75f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3"
    family = "unknown"
    file_name = "fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:24:56"
  condition:
    hash.sha256(0, filesize) == "fb54d75ff56f23abcecff3496838e9d24c3c8ffcc17b7d0698db81dd816e3de3"
}

rule MalwareBazaar_Mirai_056_e081e7be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e081e7be371b124e6b1190ed906f709bffe770f9aa5a14941093e6025b62ff40"
    family = "Mirai"
    file_name = "Fantazy.arm7"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:36"
  condition:
    hash.sha256(0, filesize) == "e081e7be371b124e6b1190ed906f709bffe770f9aa5a14941093e6025b62ff40"
}

rule MalwareBazaar_Mirai_057_19d42e7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19d42e7e10458c9b55fabf6da30e0930512f758aacba7458a0b348a89e855836"
    family = "Mirai"
    file_name = "Fantazy.x86_64"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:34"
  condition:
    hash.sha256(0, filesize) == "19d42e7e10458c9b55fabf6da30e0930512f758aacba7458a0b348a89e855836"
}

rule MalwareBazaar_Mirai_058_3437a156
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3437a1568691688d82b28c4103ae3a873b74d40ccf7c8e4014bf1ad59c6335e4"
    family = "Mirai"
    file_name = "Fantazy.arm5"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:31"
  condition:
    hash.sha256(0, filesize) == "3437a1568691688d82b28c4103ae3a873b74d40ccf7c8e4014bf1ad59c6335e4"
}

rule MalwareBazaar_Mirai_059_ddcfd8b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddcfd8b4b2f084435d1045f012ff8afa8b28b987c4f03fdc69e86a132a258481"
    family = "Mirai"
    file_name = "Fantazy.i686"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:29"
  condition:
    hash.sha256(0, filesize) == "ddcfd8b4b2f084435d1045f012ff8afa8b28b987c4f03fdc69e86a132a258481"
}

rule MalwareBazaar_Mirai_060_4f1cb697
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f1cb697e0e2aa4fbceba98b7fa9128efac7799f2034fe095d5fab17b91fb9dc"
    family = "Mirai"
    file_name = "Fantazy.arm6"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:26"
  condition:
    hash.sha256(0, filesize) == "4f1cb697e0e2aa4fbceba98b7fa9128efac7799f2034fe095d5fab17b91fb9dc"
}

rule MalwareBazaar_Mirai_061_1e0a86d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e0a86d60514c0073b5f6c4f13541cb53de39256895005168db919862897db97"
    family = "Mirai"
    file_name = "Fantazy.m68k"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:24"
  condition:
    hash.sha256(0, filesize) == "1e0a86d60514c0073b5f6c4f13541cb53de39256895005168db919862897db97"
}

rule MalwareBazaar_Mirai_062_8f82a4fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f82a4fcdddeec048f0d086cc339b02de5f6ff0640c23dd6136835e954c638a5"
    family = "Mirai"
    file_name = "Fantazy.arc"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:21"
  condition:
    hash.sha256(0, filesize) == "8f82a4fcdddeec048f0d086cc339b02de5f6ff0640c23dd6136835e954c638a5"
}

rule MalwareBazaar_Mirai_063_10c9bd0a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10c9bd0a571acf38679e6fe7ab61a33c1e6612a573c0cbb25405c21e2ca7f1b9"
    family = "Mirai"
    file_name = "Fantazy.spc"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:18"
  condition:
    hash.sha256(0, filesize) == "10c9bd0a571acf38679e6fe7ab61a33c1e6612a573c0cbb25405c21e2ca7f1b9"
}

rule MalwareBazaar_Mirai_064_72198330
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72198330a0e04e8279d02eebd9c0d04746c9ca616e539290da42f6b7efdfdc0f"
    family = "Mirai"
    file_name = "Fantazy.mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:16"
  condition:
    hash.sha256(0, filesize) == "72198330a0e04e8279d02eebd9c0d04746c9ca616e539290da42f6b7efdfdc0f"
}

rule MalwareBazaar_Mirai_065_593e0f68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "593e0f68221e12d0d881286b598244beca633fe88498d1c7c7bac87b1282dbec"
    family = "Mirai"
    file_name = "Fantazy.mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:13"
  condition:
    hash.sha256(0, filesize) == "593e0f68221e12d0d881286b598244beca633fe88498d1c7c7bac87b1282dbec"
}

rule MalwareBazaar_Mirai_066_dfa13737
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dfa13737dc5de19d4062e97e75047852fc47f3a83feeccd41011187b3abd2a75"
    family = "Mirai"
    file_name = "Fantazy.i486"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:11"
  condition:
    hash.sha256(0, filesize) == "dfa13737dc5de19d4062e97e75047852fc47f3a83feeccd41011187b3abd2a75"
}

rule MalwareBazaar_Mirai_067_518cc809
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "518cc8099aa4faac2f5a50e3354e66ee133893ac05ef6e4ed9ac2f17c197252a"
    family = "Mirai"
    file_name = "Fantazy.ppc"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:08"
  condition:
    hash.sha256(0, filesize) == "518cc8099aa4faac2f5a50e3354e66ee133893ac05ef6e4ed9ac2f17c197252a"
}

rule MalwareBazaar_Mirai_068_004818fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "004818fd8058cb9d8626e72bb104448ff4b1e130a03ceff0bc4e5701cb212f29"
    family = "Mirai"
    file_name = "Fantazy.x86"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:06"
  condition:
    hash.sha256(0, filesize) == "004818fd8058cb9d8626e72bb104448ff4b1e130a03ceff0bc4e5701cb212f29"
}

rule MalwareBazaar_Mirai_069_0ebe9016
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ebe9016f68c482e336c9c7c9f14aa247f49d711b6300e62efabc5bff1d3699f"
    family = "Mirai"
    file_name = "Fantazy.sh4"
    file_type = "elf"
    first_seen = "2026-12-06 07:24:03"
  condition:
    hash.sha256(0, filesize) == "0ebe9016f68c482e336c9c7c9f14aa247f49d711b6300e62efabc5bff1d3699f"
}

rule MalwareBazaar_CoinMiner_070_54ee6138
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86"
    family = "CoinMiner"
    file_name = "54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86"
    file_type = "exe"
    first_seen = "2026-12-06 07:22:47"
  condition:
    hash.sha256(0, filesize) == "54ee6138fb1c0d8049d197468ddba804d6607126fb0eace81fbab3489ece3f86"
}

rule MalwareBazaar_CoinMiner_071_6caea017
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a"
    family = "CoinMiner"
    file_name = "6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a"
    file_type = "exe"
    first_seen = "2026-12-06 07:21:47"
  condition:
    hash.sha256(0, filesize) == "6caea017bad6661a680973c63021ed5adc6e36c62813f1c5d0fb7dfed1de654a"
}

rule MalwareBazaar_CoinMiner_072_abcffea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230"
    family = "CoinMiner"
    file_name = "abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230"
    file_type = "exe"
    first_seen = "2026-12-06 07:20:47"
  condition:
    hash.sha256(0, filesize) == "abcffea1e869f13e2124d19d0b7ad232aafddda14ca8f55efb68359153955230"
}

rule MalwareBazaar_CoinMiner_073_fef7979b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92"
    family = "CoinMiner"
    file_name = "fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92"
    file_type = "exe"
    first_seen = "2026-12-06 07:19:47"
  condition:
    hash.sha256(0, filesize) == "fef7979ba9950154eba25134a36458cd746103b4995380773773fffbb481ac92"
}

rule MalwareBazaar_unknown_074_56ca7a11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410"
    family = "unknown"
    file_name = "56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:14:58"
  condition:
    hash.sha256(0, filesize) == "56ca7a112c3c6a8cd5eb6311ff733332c8405d09f3b4ee49fb7252290a74a410"
}

rule MalwareBazaar_Mirai_075_2d792766
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d792766efbffc06ae5d70c15e5268684c2b82e1bdbaf4649f7f6db667798dc1"
    family = "Mirai"
    file_name = "eclipse.mips"
    file_type = "elf"
    first_seen = "2026-12-06 07:14:03"
  condition:
    hash.sha256(0, filesize) == "2d792766efbffc06ae5d70c15e5268684c2b82e1bdbaf4649f7f6db667798dc1"
}

rule MalwareBazaar_WARDENStealer_076_598b2727
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "598b2727373d4c3025a900db1781a6546fc3bb98da754be2b09c46abcdae9465"
    family = "WARDENStealer"
    file_name = "cx-programmer 9.1 free download full.exe"
    file_type = "exe"
    first_seen = "2026-12-06 07:12:09"
  condition:
    hash.sha256(0, filesize) == "598b2727373d4c3025a900db1781a6546fc3bb98da754be2b09c46abcdae9465"
}

rule MalwareBazaar_Mirai_077_69068848
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69068848bb3cd71e52b5c5d586c04df1fe2d5c5f0cac4cf5ace888b951b5a102"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-06 07:12:04"
  condition:
    hash.sha256(0, filesize) == "69068848bb3cd71e52b5c5d586c04df1fe2d5c5f0cac4cf5ace888b951b5a102"
}

rule MalwareBazaar_unknown_078_a5eb233c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4"
    family = "unknown"
    file_name = "a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:11:47"
  condition:
    hash.sha256(0, filesize) == "a5eb233c1c25ec4e0f1d967e568ffebf1adda6ca4cf6867fbf68fdd2aebb14e4"
}

rule MalwareBazaar_unknown_079_ef71bea7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b"
    family = "unknown"
    file_name = "ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b.bin"
    file_type = "js"
    first_seen = "2026-12-06 07:11:43"
  condition:
    hash.sha256(0, filesize) == "ef71bea78ecc6d616ae73799964bc4b641c277651799dce7689580ef50bb4f3b"
}

rule MalwareBazaar_unknown_080_f6cbf6cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f"
    family = "unknown"
    file_name = "f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f"
    file_type = "elf"
    first_seen = "2026-12-06 07:11:06"
  condition:
    hash.sha256(0, filesize) == "f6cbf6cb09cbbba168bb224ac7456c49592c49e07b3f7428061799369566f34f"
}

rule MalwareBazaar_unknown_081_b8f6a41c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b"
    family = "unknown"
    file_name = "b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b"
    file_type = "elf"
    first_seen = "2026-12-06 07:11:01"
  condition:
    hash.sha256(0, filesize) == "b8f6a41c87c365cfb5fc72191e76712ea9c2c33c24adbe07d71dd313106a310b"
}

rule MalwareBazaar_unknown_082_536999e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab"
    family = "unknown"
    file_name = "536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:56"
  condition:
    hash.sha256(0, filesize) == "536999e722c268c710d862ce19ab8375f57505b620ddfdbf934919897f8ad6ab"
}

rule MalwareBazaar_unknown_083_ea23dac2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103"
    family = "unknown"
    file_name = "ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:50"
  condition:
    hash.sha256(0, filesize) == "ea23dac2645615087faa5c12dab2d766565f35a35ee8216a7f6caf83aeb23103"
}

rule MalwareBazaar_unknown_084_950c8af8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603"
    family = "unknown"
    file_name = "950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:45"
  condition:
    hash.sha256(0, filesize) == "950c8af861d11d0b9732c0df958d1132cc550ff1d5b0d6500cbebf76f20ea603"
}

rule MalwareBazaar_unknown_085_0873fe5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
    family = "unknown"
    file_name = "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:40"
  condition:
    hash.sha256(0, filesize) == "0873fe5c32064696df75e2fc78ad3dbd8b21bcdff33838492dffadb492857488"
}

rule MalwareBazaar_unknown_086_e3aba160
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46"
    family = "unknown"
    file_name = "e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:35"
  condition:
    hash.sha256(0, filesize) == "e3aba160cbf6af7fc06b2a9debe918ab2580247ddf4e9c90d4018366eea79c46"
}

rule MalwareBazaar_unknown_087_576049cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734"
    family = "unknown"
    file_name = "576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:30"
  condition:
    hash.sha256(0, filesize) == "576049cfa322af6d5dc19c75b1abfe06cd16e0ed96bc04406ccb7f02bb555734"
}

rule MalwareBazaar_unknown_088_7c4247c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c"
    family = "unknown"
    file_name = "7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:25"
  condition:
    hash.sha256(0, filesize) == "7c4247c4ceb41bd96b7e046a32a1db860df091006d69b6cdd56cf556114f7f1c"
}

rule MalwareBazaar_unknown_089_a51d51d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860"
    family = "unknown"
    file_name = "a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:20"
  condition:
    hash.sha256(0, filesize) == "a51d51d34f739e8f52fcaf751fe8de5c8e3a5743cb181004d25fb945dbf48860"
}

rule MalwareBazaar_CoinMiner_090_c1b8b642
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3"
    family = "CoinMiner"
    file_name = "c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3"
    file_type = "exe"
    first_seen = "2026-12-06 07:10:15"
  condition:
    hash.sha256(0, filesize) == "c1b8b642d1c24bdf5b4245926dead7eab702a62804e82a06a784f1ce693a59e3"
}

rule MalwareBazaar_unknown_091_4940f980
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece"
    family = "unknown"
    file_name = "4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:12"
  condition:
    hash.sha256(0, filesize) == "4940f9801c43daab7f583a171e4a69878e774d74acd1008635212082a3689ece"
}

rule MalwareBazaar_unknown_092_f3bb4196
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096"
    family = "unknown"
    file_name = "f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:06"
  condition:
    hash.sha256(0, filesize) == "f3bb4196eb2b53b793c451a52a2f8b8eb336aa6a389ea0bf04ac7183571c8096"
}

rule MalwareBazaar_unknown_093_681348d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf"
    family = "unknown"
    file_name = "681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf"
    file_type = "elf"
    first_seen = "2026-12-06 07:10:01"
  condition:
    hash.sha256(0, filesize) == "681348d6acfc0f455357ce9bf74389ec738bbc2af33146cf2eb63aab589cfbaf"
}

rule MalwareBazaar_unknown_094_10a25e2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df"
    family = "unknown"
    file_name = "10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:56"
  condition:
    hash.sha256(0, filesize) == "10a25e2c033a246cf205a09582c0c65f39009358812738df72272316a7bd32df"
}

rule MalwareBazaar_unknown_095_0f528355
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067"
    family = "unknown"
    file_name = "0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:52"
  condition:
    hash.sha256(0, filesize) == "0f52835522937b09f9fb5a1c8de4b2b2ff1c42c33a0ff3bcc5d2c4e00e9af067"
}

rule MalwareBazaar_unknown_096_bd8f9e06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9"
    family = "unknown"
    file_name = "bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:48"
  condition:
    hash.sha256(0, filesize) == "bd8f9e06ebe121f3b7328e94ed47197828dda246eb9471382acb716b6e1e26d9"
}

rule MalwareBazaar_unknown_097_f55d0a8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9"
    family = "unknown"
    file_name = "f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:43"
  condition:
    hash.sha256(0, filesize) == "f55d0a8c29f77a3687b2bfb8ac254745f749e65f6d51f596bacc498e8ffcc7d9"
}

rule MalwareBazaar_unknown_098_b0f09841
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2"
    family = "unknown"
    file_name = "b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:39"
  condition:
    hash.sha256(0, filesize) == "b0f09841e624a84ab56dae8ddde1f215940b36128af7dc531f5ca499dcf5b2d2"
}

rule MalwareBazaar_unknown_099_c37545a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c"
    family = "unknown"
    file_name = "c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:35"
  condition:
    hash.sha256(0, filesize) == "c37545a363d8ce6a7b907f993b0316f199d5ecda8a841a578ade3690cd1b085c"
}

rule MalwareBazaar_unknown_100_a944fd24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af"
    family = "unknown"
    file_name = "a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af"
    file_type = "elf"
    first_seen = "2026-12-06 07:09:31"
  condition:
    hash.sha256(0, filesize) == "a944fd24c72d8b5c7f8773463f54eba68068f78c3587d2a1eaec606c97f4b2af"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
