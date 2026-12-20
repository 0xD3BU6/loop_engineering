# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-20

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 663 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 663 |
| Unique family labels | 8 |
| Unique file types | 9 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 58 |
| VisionBot | 18 |
| Mirai | 8 |
| Snowlight | 7 |
| Prometei | 5 |
| ConnectWise | 2 |
| Hajime | 1 |
| WannaCry | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 71 |
| sh | 13 |
| exe | 7 |
| ps1 | 3 |
| js | 2 |
| jar | 1 |
| hta | 1 |
| apk | 1 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `9d5ded8952e0a330`

| Field | Value |
|---|---|
| SHA-256 | `9d5ded8952e0a330128a38777963a6257be31bbf5ee5f2bf8e6cba858435296a` |
| Family label | `unknown` |
| File name | `embedded_payload.bin` |
| File type | `exe` |
| First seen | `2026-12-20 05:15:24` |
| Reporter | `KodaDr` |
| Tags | `BankBot, Coinminer, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9d4e7dbc6058e228f0d1ce52f0c5395` |
| SHA-1 | `b0b59a0478174d1bd193903d4bded627af6391c6` |
| SHA-256 | `9d5ded8952e0a330128a38777963a6257be31bbf5ee5f2bf8e6cba858435296a` |
| SHA3-384 | `5fa216a2cd292c10e6088711ac0340df7cfadeab158599348ca84a29827eb51f93d51dda85703fbf0fbf735d2c04ba68` |
| IMPHASH | `ad7d6e6e7106e4f6a5a57165dff0f59d` |
| TLSH | `T1F1E52357A2C914F8ECB6E039B355EA36FF6734A94BA0D4DF02B047112E579D0AE39D20` |
| SSDEEP | `98304:f+OOupBySm8ZFe2xnSAJcPxGbgMjp8OIUopbitiNfc2T9IqZEslK1qO8OOO6+j/r:l4ee3P4bgMjTI5pbOiFJI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_9d5ded89
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d5ded8952e0a330128a38777963a6257be31bbf5ee5f2bf8e6cba858435296a"
    family = "unknown"
    file_name = "embedded_payload.bin"
    file_type = "exe"
    first_seen = "2026-12-20 05:15:24"
  condition:
    hash.sha256(0, filesize) == "9d5ded8952e0a330128a38777963a6257be31bbf5ee5f2bf8e6cba858435296a"
}
```

### Sample 2: `f95044f96bb35ed3`

| Field | Value |
|---|---|
| SHA-256 | `f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 05:12:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c78dc8f571af668e4afc65305c397b87` |
| SHA-1 | `c672edd0c43dd477fc879b249a1ac842d41f3039` |
| SHA-256 | `f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f` |
| SHA3-384 | `2df363c43eee43bceb857f7bf67f77f9c4eb7fb0fff8d7b094df308c80b0d84c5f42a01b62c85bfed38fbd7fde519e2b` |
| TLSH | `T198C59D47F56144ACD57EC838834FE0B3E624B8954256362B7FC19B002F7AE5A9F0DB92` |
| SSDEEP | `49152:oltY5sg8Z+QF2OPXWzKEuU8JzTWiFwIU6iBI:dCzPmeNJvFP+S` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_f95044f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 05:12:05"
  condition:
    hash.sha256(0, filesize) == "f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f"
}
```

### Sample 3: `894c349484b38243`

| Field | Value |
|---|---|
| SHA-256 | `894c349484b38243a73a9b487856e6ff7b1b23e47471eccd7db6583351f38da8` |
| Family label | `unknown` |
| File name | `libcurl.dll` |
| File type | `exe` |
| First seen | `2026-12-20 05:10:04` |
| Reporter | `josie` |
| Tags | `dll, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4ceae1f368fad1a98370e8c3a90cdd6` |
| SHA-1 | `9afdaf9303c3311045e31412b246afbd62d8b808` |
| SHA-256 | `894c349484b38243a73a9b487856e6ff7b1b23e47471eccd7db6583351f38da8` |
| SHA3-384 | `7cb2f17d7d842f721c2d8fb040cb58dc569d530c354e1d49e63dad362ea04c597b5ac6f300654a0dbde419d521ee3356` |
| TLSH | `T1739636D51DD6474CE2696C0C17CAC5CA01BC49F62E9EFA6270C0A5A77DC22EB84DFA4C` |
| SSDEEP | `24576:qWcn935IKP9ad9+8ItkgGfNGR0Eb6XtfeyWQgq4hMneZ:42E4+8I0GR0Ztr4MeZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_894c3494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "894c349484b38243a73a9b487856e6ff7b1b23e47471eccd7db6583351f38da8"
    family = "unknown"
    file_name = "libcurl.dll"
    file_type = "exe"
    first_seen = "2026-12-20 05:10:04"
  condition:
    hash.sha256(0, filesize) == "894c349484b38243a73a9b487856e6ff7b1b23e47471eccd7db6583351f38da8"
}
```

### Sample 4: `aa4498c74ed30992`

| Field | Value |
|---|---|
| SHA-256 | `aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae` |
| Family label | `Hajime` |
| File name | `aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae` |
| File type | `elf` |
| First seen | `2026-12-20 05:00:30` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `858417547f69821d45e479d6c8b854cd` |
| SHA-1 | `fec298301475d5ec80d3b1338fe83723b148b24a` |
| SHA-256 | `aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae` |
| SHA3-384 | `422e48a710d2b739c52d0c96fba4411b1f7fdfd774c8b1507a6d1368c66e70a07c2d895d2e114886a79b1c7f3a4376a2` |
| TLSH | `T101F020F85BC85E57D9F821BDD46D43712702C755D56BF757D01444580C03164AF5E690` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqmc7sZqDQKIqGgZsIvhP:BLey5AxQPiemc/Tq4sQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_004_aa4498c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae"
    family = "Hajime"
    file_name = "aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae"
    file_type = "elf"
    first_seen = "2026-12-20 05:00:30"
  condition:
    hash.sha256(0, filesize) == "aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae"
}
```

### Sample 5: `cdc4802d277b6e4b`

| Field | Value |
|---|---|
| SHA-256 | `cdc4802d277b6e4b25a9638794ebc9b8d01131a0b3a9051311fc255929c86aad` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-20 04:50:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5de94c5282bd7a43508d0fa77c79be74` |
| SHA-1 | `e50ee1b57003a2d482c7e164e028f0943704e1a4` |
| SHA-256 | `cdc4802d277b6e4b25a9638794ebc9b8d01131a0b3a9051311fc255929c86aad` |
| SHA3-384 | `975cc6aae54227d62d193160287f9b769f642fe6b73c4cf449a5d3a4dc439409e79854ea58fafc787e4d0f43ba45e93e` |
| TLSH | `T1AE661887B8D24952C4E83677B8BE81C433635EBA8B8716166D05FE383EBE1D90E35714` |
| TELFHASH | `t199d05e569f2d63ccabc04891084c42295fc03ffc23e0af58ce9d11590e154ca74f9064` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:jbm/Rbi+zoechIWbfA/jaz9fnDXxW2QG/ToLV4KOVAuGRgpEg5EK:3m/RZEhdbfaWz9fDX5S4KOwsEK` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_005_cdc4802d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdc4802d277b6e4b25a9638794ebc9b8d01131a0b3a9051311fc255929c86aad"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-20 04:50:22"
  condition:
    hash.sha256(0, filesize) == "cdc4802d277b6e4b25a9638794ebc9b8d01131a0b3a9051311fc255929c86aad"
}
```

### Sample 6: `cd1c2eb54307aa62`

| Field | Value |
|---|---|
| SHA-256 | `cd1c2eb54307aa62f32f7c2231f391ce9cf8995eb4c0cb1576d37175e96c2d37` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-20 04:50:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a27e4a4dc76db0acdeb2017b86f37a63` |
| SHA-1 | `692dae3ac1e46268133f284648c0a40e1a9a3b04` |
| SHA-256 | `cd1c2eb54307aa62f32f7c2231f391ce9cf8995eb4c0cb1576d37175e96c2d37` |
| SHA3-384 | `4f6198a8a4d1875bcdf2f75b0da30a93dc9156372e6df56e5c30482212b6dcd953b6034ab14f82a21a3f3d6e4ce4d984` |
| TLSH | `T12D953394025DFD1CBC0B643E6D031655237EF9C6E9E2A31C6AE35A21B313BB8452F726` |
| SSDEEP | `49152:7PkJHyonx9EM1jRiHnOdbHDfgbyjmfGAb0Yp9j/:zkNyax+MxRNDCNsWr` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_006_cd1c2eb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd1c2eb54307aa62f32f7c2231f391ce9cf8995eb4c0cb1576d37175e96c2d37"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-20 04:50:04"
  condition:
    hash.sha256(0, filesize) == "cd1c2eb54307aa62f32f7c2231f391ce9cf8995eb4c0cb1576d37175e96c2d37"
}
```

### Sample 7: `b1eef5c9efe8e1c1`

| Field | Value |
|---|---|
| SHA-256 | `b1eef5c9efe8e1c1b58b219d90dc47867227ecdd6f86a402afda1cd2131df55c` |
| Family label | `unknown` |
| File name | `RuneWild.jar` |
| File type | `jar` |
| First seen | `2026-12-20 04:29:55` |
| Reporter | `rc4` |
| Tags | `jar, runelure` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f6b73f037f5b5746635f2d64ebefad7` |
| SHA-1 | `772fef54f82a2e40dc5b24929b0eb8b74dcad45a` |
| SHA-256 | `b1eef5c9efe8e1c1b58b219d90dc47867227ecdd6f86a402afda1cd2131df55c` |
| SHA3-384 | `915240e282da11f1dee8533d0db4d59c195765e6c0cec906b97fa422a39258ebfdcb4a99df9f5749fc359cb50ade0456` |
| TLSH | `T118351216BE89C73ADCC341F284AA81A2781E11B8DC45943F06A58A8B5ED1C5B1713EFF` |
| SSDEEP | `24576:2hPN0qfDseUX/Lw98JsbE9PrnKFhBnA9IUbsKJehSYzf9E:2xzcc98EEgFbkhAhSYz9E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_b1eef5c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1eef5c9efe8e1c1b58b219d90dc47867227ecdd6f86a402afda1cd2131df55c"
    family = "unknown"
    file_name = "RuneWild.jar"
    file_type = "jar"
    first_seen = "2026-12-20 04:29:55"
  condition:
    hash.sha256(0, filesize) == "b1eef5c9efe8e1c1b58b219d90dc47867227ecdd6f86a402afda1cd2131df55c"
}
```

### Sample 8: `82076863b67b92b2`

| Field | Value |
|---|---|
| SHA-256 | `82076863b67b92b29cc2a03397c102cb9afcd0bbd2f41c85425474f328130242` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 04:24:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b13945c396c3af2d41ae84c6eca3f7b7` |
| SHA-1 | `f2698c8783046702e83eb515040324584992e560` |
| SHA-256 | `82076863b67b92b29cc2a03397c102cb9afcd0bbd2f41c85425474f328130242` |
| SHA3-384 | `f2009f2702a399ccf3f54b463af62c147338d6a5269046c7a78c383641eadef7911d9bf109f90d6f418c39e231c6c22a` |
| TLSH | `T1D0C5AE0BF6B140ACD56AC838C34FE173E614B8954156362B3FC19B102F7AE569F4DBA2` |
| SSDEEP | `49152:pio6HMn2hvDpMlHJQrtsORQsxzpMzTWn+wIU6i0mu:OHHnrrWORbpMu+P+E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_82076863
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82076863b67b92b29cc2a03397c102cb9afcd0bbd2f41c85425474f328130242"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 04:24:04"
  condition:
    hash.sha256(0, filesize) == "82076863b67b92b29cc2a03397c102cb9afcd0bbd2f41c85425474f328130242"
}
```

### Sample 9: `c9d463effee0a9b5`

| Field | Value |
|---|---|
| SHA-256 | `c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022` |
| Family label | `Mirai` |
| File name | `bot.i386` |
| File type | `elf` |
| First seen | `2026-12-20 04:12:45` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d28a99abe63c74aab837f7898c29ca6c` |
| SHA-1 | `ade4dd40e4ee3a428b50d47034fda5d48ebf6449` |
| SHA-256 | `c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022` |
| SHA3-384 | `dc8b5f24ebb282d83d77f3d3f5ac6c132f3c4ddb6330a31c2cecc37cee73c6b11317819de800d0900a3ae04b52c0b3cc` |
| TLSH | `T128F31802F810CEB4D5B3A1B0529FD736D934983916538A4BDF9B2D70AD1B2805F6E39E` |
| TELFHASH | `t13951a5184e1590aae38348d4c7b3446f043a9e8dc7baebb44ac2fd3e3c86ac65155d4b` |
| SSDEEP | `3072:DuZbjGSwyKBn+iei/x7x5E81vcxKY+e9sIx6QRkV:DuZbjGBBOi/z5b1vcxKY+is25` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_c9d463ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022"
    family = "Mirai"
    file_name = "bot.i386"
    file_type = "elf"
    first_seen = "2026-12-20 04:12:45"
  condition:
    hash.sha256(0, filesize) == "c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022"
}
```

### Sample 10: `cd58cc0e426e9b15`

| Field | Value |
|---|---|
| SHA-256 | `cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49` |
| Family label | `Prometei` |
| File name | `cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49` |
| File type | `elf` |
| First seen | `2026-12-20 03:46:23` |
| Reporter | `jstrosch` |
| Tags | `elf, mips, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc612ae4c30d8f67f7f744c3752ec586` |
| SHA-1 | `7ef7c4e82882787e658fcbb9da2965ff7f19047f` |
| SHA-256 | `cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49` |
| SHA3-384 | `e0a725dafac5466aa85dca9f0afae43388faa804ed3bb3b3ee73a8c885dc96dc2839042fe2a982476f1c49ca1d181f8e` |
| TLSH | `T1D5155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8Mpl5:qmShf4OTjMgXSJhBXEsVrmz9MOup1Khe` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_010_cd58cc0e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49"
    family = "Prometei"
    file_name = "cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49"
    file_type = "elf"
    first_seen = "2026-12-20 03:46:23"
  condition:
    hash.sha256(0, filesize) == "cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49"
}
```

### Sample 11: `c3873e53973fdd4a`

| Field | Value |
|---|---|
| SHA-256 | `c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba` |
| Family label | `unknown` |
| File name | `c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba` |
| File type | `sh` |
| First seen | `2026-12-20 03:46:15` |
| Reporter | `jstrosch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `56471537b31d563af8f748b1163bc344` |
| SHA-1 | `a6a0f55cbd0b52bf97e967daaa4af12453493acf` |
| SHA-256 | `c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba` |
| SHA3-384 | `7834182485ba1fbb271770c6b0bac1aac13715060ec4cfa49dbd1bf6747dbe179017e37ba951016b6a5723b1d1c66dde` |
| TLSH | `T170419DCABAE3E471E38B843817956401D78A28470595EDEC708DAC303F6D510FCA5E5A` |
| SSDEEP | `48:Ij0VdjFObG1bYZaG5PKN61nIuKTxCfkF/r/BFInKQVHuc7urbrM:IqdcaCWCScnKQVbS3M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_c3873e53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba"
    family = "unknown"
    file_name = "c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba"
    file_type = "sh"
    first_seen = "2026-12-20 03:46:15"
  condition:
    hash.sha256(0, filesize) == "c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba"
}
```

### Sample 12: `7757a014cc9f513f`

| Field | Value |
|---|---|
| SHA-256 | `7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491` |
| Family label | `unknown` |
| File name | `7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491` |
| File type | `sh` |
| First seen | `2026-12-20 03:46:09` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a26333f83918f012c1c81949522580b` |
| SHA-1 | `fdf19e07377d1f3c438c1d0ca0d7ef0711a75b05` |
| SHA-256 | `7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491` |
| SHA3-384 | `bebed88f2c0da38136e7655348fbd2ba148999c7f2e593c259bb8340bffc35ef081392d2c65951cc034d1bd836d76f2c` |
| TLSH | `T17DF041C9F062083C3F49CBFDB40C81192FA2C7386A71BEF110A3A871A12D62273CB111` |
| SSDEEP | `12:/F/e9iaLTn7vsxINrnZZGkQoDjS17BexdG1U1yltbKPD5s4zOVDGF7NVpP:/wjT7tNrZAcSNcWCUt6DTzOVebpP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_7757a014
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491"
    family = "unknown"
    file_name = "7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491"
    file_type = "sh"
    first_seen = "2026-12-20 03:46:09"
  condition:
    hash.sha256(0, filesize) == "7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491"
}
```

### Sample 13: `6d43a85a348801ca`

| Field | Value |
|---|---|
| SHA-256 | `6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69` |
| Family label | `unknown` |
| File name | `6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69` |
| File type | `sh` |
| First seen | `2026-12-20 03:46:03` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `870d223c3b4aa769321645a665a48c4b` |
| SHA-1 | `b6b97523444c1c548db4e570f93473ca5d77ea1f` |
| SHA-256 | `6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69` |
| SHA3-384 | `b4da1adf2d13dcdc6f3acf7ddce768094f0b4634d2d5495d3733b835388ca4df6066d5d0d31b8f14906d8d5c5504b2a9` |
| TLSH | `T1590144E27260183F3688C17CB905924D2BA3C33E23763E7050978C30616C452B3DD121` |
| SSDEEP | `12:/F/e9iaxaLTn7vsxINrnZVir/RIPcGkQokh5vn7BexxG1U1yCp4eBwUGUZkjFc3:/wwT7tNrZVEILLhx7cqC+eBFpn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_6d43a85a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69"
    family = "unknown"
    file_name = "6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69"
    file_type = "sh"
    first_seen = "2026-12-20 03:46:03"
  condition:
    hash.sha256(0, filesize) == "6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69"
}
```

### Sample 14: `89ad7f7136237701`

| Field | Value |
|---|---|
| SHA-256 | `89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb` |
| Family label | `unknown` |
| File name | `89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb` |
| File type | `sh` |
| First seen | `2026-12-20 03:45:56` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7c84917c7854800f306b9e6aab09bf0` |
| SHA-1 | `4240d21e85198a4a441f95a6e5d23a173dc50fb4` |
| SHA-256 | `89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb` |
| SHA3-384 | `8d036fc9299ebcf1de53fbd04267a288901e6f0d6df20b31ffb32c5fac20381f1576604391bce4fda6f84af3dddc2994` |
| TLSH | `T1CF43D652EAE489B0254D4178DF5BA605364E15230DBE38B0F1EEB95C3F3C71C91B2B6A` |
| SSDEEP | `768:npGoW+7p6XPhyCyLRH7xp1P7ZOsrGOsoqdTMqiJqEipT1zabiCWvVcP2i:npGmt6X0NRH7bBGE0RCMVaP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_89ad7f71
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb"
    family = "unknown"
    file_name = "89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:56"
  condition:
    hash.sha256(0, filesize) == "89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb"
}
```

### Sample 15: `b63de32617c0f8d6`

| Field | Value |
|---|---|
| SHA-256 | `b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce` |
| Family label | `unknown` |
| File name | `b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce` |
| File type | `sh` |
| First seen | `2026-12-20 03:45:49` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2ce7a294ad2cf1e483f4cb155132a15` |
| SHA-1 | `4eacfeddea5bb90dff5938413c2dd8f9ea3dff5c` |
| SHA-256 | `b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce` |
| SHA3-384 | `48135899a12012b0fbb71bf02093fc281f96f9c2bb9b1453f0dfb65c91562dfd27cb6517de682a60ad06c0a80c21f884` |
| TLSH | `T16B21F3E5B8B08C35364A8AF9B92F528906C2D76B97B22F70847B5C38116F158F355A21` |
| SSDEEP | `24:/wj+yTOhGi6iZNO2Vxpi39Lhl7tNrZjcL0qcVTocqCeif0gq1:/wjLOhGihISx6lfxNrZY4skXq1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_b63de326
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce"
    family = "unknown"
    file_name = "b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:49"
  condition:
    hash.sha256(0, filesize) == "b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce"
}
```

### Sample 16: `cd815becc8e10d67`

| Field | Value |
|---|---|
| SHA-256 | `cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08` |
| Family label | `unknown` |
| File name | `cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08` |
| File type | `sh` |
| First seen | `2026-12-20 03:45:42` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2d922722e79e6b2aff9dfa39fa92137` |
| SHA-1 | `b24c33fd70da3aeffbca12f59538494d1185d000` |
| SHA-256 | `cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08` |
| SHA3-384 | `a53cc7546368056b6d021e163319d761357f52a5754e27389d80a19a0c2c10c4c1bc8bf4bd8333cbc43758114cacc580` |
| TLSH | `T1340165B578B0013AB74B49F5762F81898AC3D17B3B9A7DA0505B5C30A01D519F387321` |
| SSDEEP | `12:AOpZo03GkQokhHK5rQHaFFzpMaCJ1vWCb/n7vsxINrnZkLr/RbFuV17BexxG1UaX:fnuLhoZdkJxp/7tNrZybFocqh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_cd815bec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08"
    family = "unknown"
    file_name = "cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:42"
  condition:
    hash.sha256(0, filesize) == "cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08"
}
```

### Sample 17: `59d260852c543815`

| Field | Value |
|---|---|
| SHA-256 | `59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b` |
| Family label | `unknown` |
| File name | `59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b` |
| File type | `sh` |
| First seen | `2026-12-20 03:45:35` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `323052ed34de211fdb3ea15cfd6e1b9e` |
| SHA-1 | `04baed431e719d70305c78185f7436a7a14df58a` |
| SHA-256 | `59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b` |
| SHA3-384 | `676736ce98fd7f3d400c9ace53a5399606ede63fba7383000e8c714dac7d237fe4e941b82b7bd841a94b39b3c163de8f` |
| TLSH | `T1E621A5B4B8E4A53A63E006FD7224825D9BC3E4173FE57CE05057AD70B26E110B78DB11` |
| SSDEEP | `24:tvZuvNdkWx8YkncWKXl7uwfl3Twbxz7tNrZ7L0q4uocqh:tB6Nd5RcGxlyxzxNrZ74Nj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_59d26085
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b"
    family = "unknown"
    file_name = "59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:35"
  condition:
    hash.sha256(0, filesize) == "59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b"
}
```

### Sample 18: `b05f9a443cf274b2`

| Field | Value |
|---|---|
| SHA-256 | `b05f9a443cf274b256b00a0ce9916e1a0ee1d5e37e55d1a4eede8784788d0142` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-20 03:44:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b856e8ef247b1364d5bf3ea3e1b5c58f` |
| SHA-1 | `ca25b9e9dbfa5774d6d46dcb006701b6cb4bce0f` |
| SHA-256 | `b05f9a443cf274b256b00a0ce9916e1a0ee1d5e37e55d1a4eede8784788d0142` |
| SHA3-384 | `f0053fc788a18102a50b12aa6a0f2e845b450a1475b940ebbb8d4ede64ea158e91c3bb12bb696410c363c4691f106692` |
| TLSH | `T1E6660897B9D24992C4E43677B8BE81C433631EB98B8B53566D05FE383ABE1D90E34314` |
| TELFHASH | `t1c3d05e478f4c63dca7d254a0844c42289ec53efc4250bb988e5d62890e0aac63097050` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:zkJwnxT14HK3KPCOvysZCA2r2r2y0/sJfxFFbYd/EH:oJlHIKPCOvysCA2r2r2v/sJfxFFQcH` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_018_b05f9a44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b05f9a443cf274b256b00a0ce9916e1a0ee1d5e37e55d1a4eede8784788d0142"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-20 03:44:18"
  condition:
    hash.sha256(0, filesize) == "b05f9a443cf274b256b00a0ce9916e1a0ee1d5e37e55d1a4eede8784788d0142"
}
```

### Sample 19: `f57407dd0f485171`

| Field | Value |
|---|---|
| SHA-256 | `f57407dd0f4851712f7769d8262c5f4ed9bca69e52f04978192108012cce828a` |
| Family label | `unknown` |
| File name | `3.hta` |
| File type | `hta` |
| First seen | `2026-12-20 03:44:06` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1a2e961aead505711b3b41d423c2f54` |
| SHA-1 | `70500707efa54fee1b83e9d099dd57d160704b79` |
| SHA-256 | `f57407dd0f4851712f7769d8262c5f4ed9bca69e52f04978192108012cce828a` |
| SHA3-384 | `d28a21121b74e7ca38e5a69a25da6a8ca22e02bed2a87eba0c4e26f3fe3375f694b165e9919eb1a9246cf89458011019` |
| TLSH | `T1C55122B05930ED3E5C6A7663E98E3A4097A14D43F801BCB550DD80A4337FAEA41A763F` |
| SSDEEP | `48:OGvNgC+Bt+oSITyAF7pDF6LLnXhCkVLZLRHIyoneUFT94eZT6teVfTzBA:OHC+BHSITyifcLXoIZLVNoneeGeZutew` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_f57407dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f57407dd0f4851712f7769d8262c5f4ed9bca69e52f04978192108012cce828a"
    family = "unknown"
    file_name = "3.hta"
    file_type = "hta"
    first_seen = "2026-12-20 03:44:06"
  condition:
    hash.sha256(0, filesize) == "f57407dd0f4851712f7769d8262c5f4ed9bca69e52f04978192108012cce828a"
}
```

### Sample 20: `e405ff79d4b6bda9`

| Field | Value |
|---|---|
| SHA-256 | `e405ff79d4b6bda9a92cf312aff762feb8a4aabe9d5f9b2ebbfdc099749f6362` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-20 03:44:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5647e53ea9511177862c4f8c11455af` |
| SHA-1 | `e3f2f64033debf33c1cd304fd9bed87c08b36ba6` |
| SHA-256 | `e405ff79d4b6bda9a92cf312aff762feb8a4aabe9d5f9b2ebbfdc099749f6362` |
| SHA3-384 | `3a6e01266e0a51370b29a83ad5e0815ae7c61a59bd8967881dd4b5b7ca9d7bdb9d7af551121db393aa363af8d35e019a` |
| TLSH | `T1519533660CC6F48668246E79681FDA78C1EBF1A15A163F05ED36022F9C53B0E4439FF9` |
| SSDEEP | `49152:cOe0GB8ZKI77T6rj3NRG/ULG/lkIk7InBV7glUAA:cVn8TKHcUS/GKXF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_020_e405ff79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e405ff79d4b6bda9a92cf312aff762feb8a4aabe9d5f9b2ebbfdc099749f6362"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-20 03:44:04"
  condition:
    hash.sha256(0, filesize) == "e405ff79d4b6bda9a92cf312aff762feb8a4aabe9d5f9b2ebbfdc099749f6362"
}
```

### Sample 21: `472f92967d0976aa`

| Field | Value |
|---|---|
| SHA-256 | `472f92967d0976aad5985a42588b03f9bf2c69a095e33cac92220064023c9ef7` |
| Family label | `unknown` |
| File name | `FOhPeIUnrvs4.apk` |
| File type | `apk` |
| First seen | `2026-12-20 03:33:22` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f68e2e7a5766074a5cd3cc50bc5584ed` |
| SHA-1 | `a0778462b1157835d12d3a36c01e0e92d7ea63e8` |
| SHA-256 | `472f92967d0976aad5985a42588b03f9bf2c69a095e33cac92220064023c9ef7` |
| SHA3-384 | `52f328df3c7447e4593359e966b0907abe12723e1a3d0b7229a3410c6a26966776296faabbb5cf54a87800316801feaa` |
| TLSH | `T1F45733CBB915AD77C83706FC187B3611563ECA4193E5824F85A69B1C282B1E1733E9CB` |
| SSDEEP | `786432:vkUE2kJLdAT2l/tiVGv0Ta+TSD/3JxOjfWk:8UiHAyuCka+TkRxOjfWk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_472f9296
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "472f92967d0976aad5985a42588b03f9bf2c69a095e33cac92220064023c9ef7"
    family = "unknown"
    file_name = "FOhPeIUnrvs4.apk"
    file_type = "apk"
    first_seen = "2026-12-20 03:33:22"
  condition:
    hash.sha256(0, filesize) == "472f92967d0976aad5985a42588b03f9bf2c69a095e33cac92220064023c9ef7"
}
```

### Sample 22: `fed1ed994078ac3e`

| Field | Value |
|---|---|
| SHA-256 | `fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef` |
| Family label | `unknown` |
| File name | `fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef` |
| File type | `sh` |
| First seen | `2026-12-20 03:26:00` |
| Reporter | `jstrosch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7ee11cdfdb311323906dc0414e464941` |
| SHA-1 | `fed04d509ff8bca5222f7f92d73067cda1c569f2` |
| SHA-256 | `fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef` |
| SHA3-384 | `f821a2c4fe83b9aa2f6c3953b1ed5c575d090fa7365ba0e86db25ade64e0fddbd370337cf0324453a3873c16bb02492a` |
| TLSH | `T1DC22DAE6E72093303986502ABA1EB5C07B42853F1AB53981B0DF9CCD717C829717FDA6` |
| SSDEEP | `192:bhiK+FrXA3RgvCDwVq5aMICIe+RzYCwom+qG2aqfZUr1rEtuWN:bQrFvCUVq5FI39LwR+qdf2psuWN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_fed1ed99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef"
    family = "unknown"
    file_name = "fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef"
    file_type = "sh"
    first_seen = "2026-12-20 03:26:00"
  condition:
    hash.sha256(0, filesize) == "fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef"
}
```

### Sample 23: `5b1c9b0ded3bcb50`

| Field | Value |
|---|---|
| SHA-256 | `5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086` |
| Family label | `unknown` |
| File name | `5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086` |
| File type | `sh` |
| First seen | `2026-12-20 03:25:53` |
| Reporter | `jstrosch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9c0ed329309da260970e9a3a8423af4` |
| SHA-1 | `1dac7675500ae395448a5dddf4654e3f2bc45fda` |
| SHA-256 | `5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086` |
| SHA3-384 | `75f3e559bb3fd303b4744d6ea2b10b08ae4ebc45551bfb8e1b9e6bda015230c7fda477754debd8520b81a13110402258` |
| TLSH | `T12E0110CDFC2019142E1A693EA41C08CDA1C1D2BBE8F07802762A4D0716BCD993B2EEF1` |
| SSDEEP | `12:o8A6aE8We6F+Gl66zN9OPqj6oW87ASxRsK2TiYfZ7p3vAnl7uHWFIqunIyZiYfZH:R7F5Xek2L/niOQlSHWFIqTmiU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_5b1c9b0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086"
    family = "unknown"
    file_name = "5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086"
    file_type = "sh"
    first_seen = "2026-12-20 03:25:53"
  condition:
    hash.sha256(0, filesize) == "5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086"
}
```

### Sample 24: `9cd2371c68645f72`

| Field | Value |
|---|---|
| SHA-256 | `9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da` |
| Family label | `unknown` |
| File name | `9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da` |
| File type | `elf` |
| First seen | `2026-12-20 03:25:47` |
| Reporter | `jstrosch` |
| Tags | `elf, Go, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `054a734b2945b246f14dd913fe449a16` |
| SHA-1 | `9d89753fc7a1c3f38d77b3a52f6609dee32c9c29` |
| SHA-256 | `9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da` |
| SHA3-384 | `5f729309309502576d68ca7e810972ea57ed0a90e1bc3850d5c13e135cbb8197a90d631998da15eb52d7c5a85dcc9275` |
| TLSH | `T1E0268D17FDA5189AC0AF91318DAA91527B71BC492B3163D32F60B2382F73BD46C7A714` |
| TELFHASH | `t120833021ade22c079baf03635cbe84d4137ee44e04657de56e244379a5db0c8887a7bb` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Uy4B2k25lRZ4RjPbJkXaezdyxKCNc8T1PB45rXHJ6k25hJxvPNFw1:UU74Tkqe5yPHJK5TJ5ePNQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_9cd2371c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da"
    family = "unknown"
    file_name = "9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:47"
  condition:
    hash.sha256(0, filesize) == "9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da"
}
```

### Sample 25: `ebd395bdc107aff3`

| Field | Value |
|---|---|
| SHA-256 | `ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b` |
| Family label | `unknown` |
| File name | `ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b` |
| File type | `elf` |
| First seen | `2026-12-20 03:25:38` |
| Reporter | `jstrosch` |
| Tags | `aarch64, DDoS, elf, Go` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce6399d4bced9867fbeffd3fe21cf7bb` |
| SHA-1 | `0c8356242d0d5ab77e449834b4dc19394fbb1b21` |
| SHA-256 | `ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b` |
| SHA3-384 | `4d49be5cd1d771f89c5d937ccab5d5a61c41a2a3c130f8ad5f4e3a572d34e65c68c7f17c686b0eb9228138306312480b` |
| TLSH | `T1D3566C55FC1C7863D9CA79342F6612857639BC485B82D7272608FB7CBAF23648F23261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Bp5f4gSMXJzdetaDhnEtdHQYc7CN3AAGo5En:L5f4gSMXJzCIBEbSCJEn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_ebd395bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b"
    family = "unknown"
    file_name = "ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:38"
  condition:
    hash.sha256(0, filesize) == "ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b"
}
```

### Sample 26: `155e0951ce1e77e2`

| Field | Value |
|---|---|
| SHA-256 | `155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166` |
| Family label | `unknown` |
| File name | `155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166` |
| File type | `elf` |
| First seen | `2026-12-20 03:25:29` |
| Reporter | `jstrosch` |
| Tags | `DDoS, elf, Go, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22dad2679d3a3463216d3bb47b680522` |
| SHA-1 | `6d39431eea2cca9fb3f1449fe51d26d81ea03680` |
| SHA-256 | `155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166` |
| SHA3-384 | `708fa1c90430b3df307b50485908926f568b715d96781b1a2bf3020d13f2d5da3f11bd2797efc30179e0ae80948f0124` |
| TLSH | `T15D664917ECA524E9C0AED1718AA79653BF717C490B3123D31B50F6242F73BE0AAB9714` |
| TELFHASH | `t14a82df754abc75b1b2a6d925f37370f495372cb562f434b00063a992efd0e851cab827` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:JCcMr3zFmeM98NR5SUsBZLzdWhg+Xg5Iy9h/2yg13LVmzEs0FWKKHK5KEbtB3u5h:MrBmnM53AvLe/L8zEskxVEX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_155e0951
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166"
    family = "unknown"
    file_name = "155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:29"
  condition:
    hash.sha256(0, filesize) == "155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166"
}
```

### Sample 27: `8271488c3c2b0cf9`

| Field | Value |
|---|---|
| SHA-256 | `8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62` |
| Family label | `unknown` |
| File name | `8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62` |
| File type | `elf` |
| First seen | `2026-12-20 03:25:19` |
| Reporter | `jstrosch` |
| Tags | `DDoS, elf, Go, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3878b355ecf064ffb165107d202f8297` |
| SHA-1 | `7e79db67aa99c9f4853954b2696c465e8d54ec73` |
| SHA-256 | `8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62` |
| SHA3-384 | `caa512ad3629989a29b4622972884da956738e62104559c160ce9bd2f013b3996108de876239eb57757aa88d797daf04` |
| TLSH | `T1D6663917ECA558E9C0AED1308AA69552BF31BC495F3163D32B64F6342F73BD0A9B9304` |
| TELFHASH | `t11482f0754abc74b5a296d921f3b370f4d5372cb462f438b00023a996efd1e851cab827` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:5JTlpEWNgiys6ecqXvKIHivtWr6dU3meEs:zflGiDpnLZCs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_8271488c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62"
    family = "unknown"
    file_name = "8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:19"
  condition:
    hash.sha256(0, filesize) == "8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62"
}
```

### Sample 28: `d7547257f4741d0c`

| Field | Value |
|---|---|
| SHA-256 | `d7547257f4741d0c9fe2b08c618e9003ac4f479c83e2c3f519452953f9855aa9` |
| Family label | `unknown` |
| File name | `fleetd-mipsle` |
| File type | `elf` |
| First seen | `2026-12-20 03:19:57` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Botnet-Fleetd-Go-Implant, Darkfibr3, elf, Fleetd, mipsle` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `491a3c41ea1e91b5b08eeb82788e7209` |
| SHA-1 | `bce1b9df632234f44ea865352851783468d7ba02` |
| SHA-256 | `d7547257f4741d0c9fe2b08c618e9003ac4f479c83e2c3f519452953f9855aa9` |
| SHA3-384 | `1c1eb6476895b815d1cfed52a54edffe3c689832b942e78c8fda1d52727b865f296d090addd64328612764091d76e0cb` |
| TLSH | `T1CF760915ADC42BA6C86D4F3444EECA9612B05E144BF1863B1164FAA9BC77278FF53C8C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:nLODuw8SER0CsxYoFMCXryM78gtuCBPkAP5Ex:wMWt7TB/Ex` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_d7547257
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7547257f4741d0c9fe2b08c618e9003ac4f479c83e2c3f519452953f9855aa9"
    family = "unknown"
    file_name = "fleetd-mipsle"
    file_type = "elf"
    first_seen = "2026-12-20 03:19:57"
  condition:
    hash.sha256(0, filesize) == "d7547257f4741d0c9fe2b08c618e9003ac4f479c83e2c3f519452953f9855aa9"
}
```

### Sample 29: `16775152f6cdd79e`

| Field | Value |
|---|---|
| SHA-256 | `16775152f6cdd79e740cfc2c56a4e10c547759de0271dbe3f5528f070de6c2b4` |
| Family label | `unknown` |
| File name | `fleetd-mipsle` |
| File type | `elf` |
| First seen | `2026-12-20 03:19:49` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Botnet-Fleetd-Go-Implant, Darkfibr3, elf, Fleetd, mipsle` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8f3c7611f75bbedb26e81e875d7bd95d` |
| SHA-1 | `5d4c153756a8afabc74ab3879d485d4bf5900966` |
| SHA-256 | `16775152f6cdd79e740cfc2c56a4e10c547759de0271dbe3f5528f070de6c2b4` |
| SHA3-384 | `39a3a0f5de42a14b4f9b62fd658b930c6ccc5abbe88b3594559c5add15740307e98a782b52eb88a0038f1b97fec395f3` |
| TLSH | `T147760914ADC52BE6C82D4F3450EECA9612745D100AF29A361264FFA9BC7B2797F07C9C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Hbhqyoq0swNROP+DJCI8Tn7Lnghx+8/NfP5E+:0CF7Lu+2nE+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_16775152
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16775152f6cdd79e740cfc2c56a4e10c547759de0271dbe3f5528f070de6c2b4"
    family = "unknown"
    file_name = "fleetd-mipsle"
    file_type = "elf"
    first_seen = "2026-12-20 03:19:49"
  condition:
    hash.sha256(0, filesize) == "16775152f6cdd79e740cfc2c56a4e10c547759de0271dbe3f5528f070de6c2b4"
}
```

### Sample 30: `af9a331bffb24eae`

| Field | Value |
|---|---|
| SHA-256 | `af9a331bffb24eae1fa78813dff6a0995e159c1feee44cc86cd5553a2e1d13d7` |
| Family label | `unknown` |
| File name | `fleetd-mips` |
| File type | `elf` |
| First seen | `2026-12-20 03:19:42` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Botnet-Fleetd-Go-Implant, Darkfibr3, elf, Fleetd, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f57510134e274dffcc9d3179bf652e7` |
| SHA-1 | `d63a2f8dfc500bd4b0164dd3fdcd9d3d928add88` |
| SHA-256 | `af9a331bffb24eae1fa78813dff6a0995e159c1feee44cc86cd5553a2e1d13d7` |
| SHA3-384 | `72bfcb92424553b344cb6faa681634323115d4a86f0b65c0f512eb514f54f326121cc17ed3b9d1ebd4fb51cdea6822ce` |
| TLSH | `T1897628136A69EB0ED61922304DB1CAD8677D1C8542D7A91BA391F318E5F30BC5DAECF0` |
| TELFHASH | `t1aac092454e494e9a7a901ec61dc8f23725a3fa130938321cff7248c30a1e0a2026de5a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:3IGGybF0HxHZj36nhx1wyxEcP81BPiuI/W8qyMMMM57BLwngx+Q0W5/H6QL+5Ev:u6HVMMMMJ5wm5XUEv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_af9a331b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af9a331bffb24eae1fa78813dff6a0995e159c1feee44cc86cd5553a2e1d13d7"
    family = "unknown"
    file_name = "fleetd-mips"
    file_type = "elf"
    first_seen = "2026-12-20 03:19:42"
  condition:
    hash.sha256(0, filesize) == "af9a331bffb24eae1fa78813dff6a0995e159c1feee44cc86cd5553a2e1d13d7"
}
```

### Sample 31: `6a67be6f4dbecb4b`

| Field | Value |
|---|---|
| SHA-256 | `6a67be6f4dbecb4ba163b8cb69be433550f46bd71a4ba6536b4d76ce42bf4df7` |
| Family label | `unknown` |
| File name | `newps1_041226_stage2.js` |
| File type | `js` |
| First seen | `2026-12-20 03:19:35` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Darkfibr3, EtherHiding, EtherHiding-NodeJS-RAT, js, nodejs` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01794a4527c42f83ad54c62927f3e8a1` |
| SHA-1 | `62dd76f68334b3919cc13cba55d21cf29862506a` |
| SHA-256 | `6a67be6f4dbecb4ba163b8cb69be433550f46bd71a4ba6536b4d76ce42bf4df7` |
| SHA3-384 | `b4800f2d0ede3c4021ab3dddcc7cf52dcccfc680994a6e1e8b6630da4a689f3a78e89eae5fc980edf0c0e4a045181359` |
| TLSH | `T16E82B599267B7128467350EA0BA7501A633EE0433385DDE8BB5CC7091F96638C6F79EC` |
| SSDEEP | `384:PgvkfJtdo5s8DTCihrV7xFk2OoUA3/uGR1O6730z:getW5bDTCidlxF/7K` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_6a67be6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a67be6f4dbecb4ba163b8cb69be433550f46bd71a4ba6536b4d76ce42bf4df7"
    family = "unknown"
    file_name = "newps1_041226_stage2.js"
    file_type = "js"
    first_seen = "2026-12-20 03:19:35"
  condition:
    hash.sha256(0, filesize) == "6a67be6f4dbecb4ba163b8cb69be433550f46bd71a4ba6536b4d76ce42bf4df7"
}
```

### Sample 32: `c27d565435f9c211`

| Field | Value |
|---|---|
| SHA-256 | `c27d565435f9c211f392362942a47c6b697cce6675c57eef13e4f501cbd77bc6` |
| Family label | `unknown` |
| File name | `PS1_081226_stage2.js` |
| File type | `js` |
| First seen | `2026-12-20 03:19:29` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Darkfibr3, EtherHiding, EtherHiding-NodeJS-RAT, js, nodejs` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `90a27e4ca4c222e4caf433bf449a98b3` |
| SHA-1 | `80c9a6eb575b64f8084d84b8ed43d7e9851cf297` |
| SHA-256 | `c27d565435f9c211f392362942a47c6b697cce6675c57eef13e4f501cbd77bc6` |
| SHA3-384 | `ee61191a986be5be81ac8f5fbe0ffd3f51db1690648df426862efb2ec02fdbebd7d24be58de44988b711acfd0a7f9a09` |
| TLSH | `T1F782B789267B7128467360DE4BA7510A623EE4433385DDE8BB5CC3095FD6628C2F79EC` |
| SSDEEP | `384:y6kfVtvts8DfCihrV7xr8DsjCLrER1OK173yz:y6itvtbDfCidlxofwg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_c27d5654
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c27d565435f9c211f392362942a47c6b697cce6675c57eef13e4f501cbd77bc6"
    family = "unknown"
    file_name = "PS1_081226_stage2.js"
    file_type = "js"
    first_seen = "2026-12-20 03:19:29"
  condition:
    hash.sha256(0, filesize) == "c27d565435f9c211f392362942a47c6b697cce6675c57eef13e4f501cbd77bc6"
}
```

### Sample 33: `fe44031ed570c681`

| Field | Value |
|---|---|
| SHA-256 | `fe44031ed570c6819bbd90b37e13003f7715c5f20f35707f6e3687625b1f84ed` |
| Family label | `unknown` |
| File name | `newps1_041226.ps1` |
| File type | `ps1` |
| First seen | `2026-12-20 03:19:23` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Darkfibr3, EtherHiding, EtherHiding-NodeJS-RAT, ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `395f6b912dff46048237259141d51709` |
| SHA-1 | `e07849da28b68609223cd8013d7e766cd58df887` |
| SHA-256 | `fe44031ed570c6819bbd90b37e13003f7715c5f20f35707f6e3687625b1f84ed` |
| SHA3-384 | `db811455eca2fe094b047a7986311c11cf95bcee978f0f4bf9bc8cf167bae6b3105df737828822cc93537a131b07f088` |
| TLSH | `T10F137D48E4619D5253994AE92085050E227241BF6D8838543BAF42FF2F6ECBFC6B17ED` |
| SSDEEP | `768:rc6hXLhQl8mXRGsnk2SJTE+OSE2cXKSsGTFC3vIRjp4sB6zlrG:phXo8mXEsn3ZTh2yK//2jp16zNG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_fe44031e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe44031ed570c6819bbd90b37e13003f7715c5f20f35707f6e3687625b1f84ed"
    family = "unknown"
    file_name = "newps1_041226.ps1"
    file_type = "ps1"
    first_seen = "2026-12-20 03:19:23"
  condition:
    hash.sha256(0, filesize) == "fe44031ed570c6819bbd90b37e13003f7715c5f20f35707f6e3687625b1f84ed"
}
```

### Sample 34: `ab68d593a41632be`

| Field | Value |
|---|---|
| SHA-256 | `ab68d593a41632be8eb739ffe944653bdf3f5d17757cea9abc5dc37c4d651cd3` |
| Family label | `unknown` |
| File name | `PS1_081226.ps1` |
| File type | `ps1` |
| First seen | `2026-12-20 03:19:18` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, Darkfibr3, EtherHiding, EtherHiding-NodeJS-RAT, ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1781196c7acc2960d1c2498dcc66b94` |
| SHA-1 | `041d29a1cf54398750ff585dfdbed1ca465b4ec7` |
| SHA-256 | `ab68d593a41632be8eb739ffe944653bdf3f5d17757cea9abc5dc37c4d651cd3` |
| SHA3-384 | `ab48fee74a22c7914f64346037db9c9b38c57f820cb997896e7a60d8f3a8c696580effecbdd1bcf29a6f1a5677679e9b` |
| TLSH | `T192138D00EC190CC4A10AB68D66C7189A12B484371CA4751BBB7F76DE1F2F6AF87F598D` |
| SSDEEP | `768:gKqb8H56PfYvV1OJZcm3V8fekaTIB9Bb2CYs+LV3bHwlpuj+CVa:g2V1U8LBb2CYs+BLsuyn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_ab68d593
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab68d593a41632be8eb739ffe944653bdf3f5d17757cea9abc5dc37c4d651cd3"
    family = "unknown"
    file_name = "PS1_081226.ps1"
    file_type = "ps1"
    first_seen = "2026-12-20 03:19:18"
  condition:
    hash.sha256(0, filesize) == "ab68d593a41632be8eb739ffe944653bdf3f5d17757cea9abc5dc37c4d651cd3"
}
```

### Sample 35: `bdbf5d05c9b2b177`

| Field | Value |
|---|---|
| SHA-256 | `bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd` |
| Family label | `unknown` |
| File name | `psk7.ps1` |
| File type | `ps1` |
| First seen | `2026-12-20 03:19:12` |
| Reporter | `Darkfibr` |
| Tags | `BlackfishSecurity, CVE-2026-142748, Darkfibr3, NemesIIS, NemesIIS-Loot27-Stealer, ps1, psk7` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `851452afc5452112d777161ccea43e61` |
| SHA-1 | `8be5609dc774086ecbe13fb0d41eaaf3d018b97a` |
| SHA-256 | `bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd` |
| SHA3-384 | `f7b464e1348b44b94017668fd160f3509687cf0a1b0de14c06e29b70e5e60515f5d09069fd9c04f9460c42abd7d213f6` |
| TLSH | `T1F1C109B1B4B4A9BB01D3193BD0DAE1124B2E730D90DC8920B7CFD94AEB937545DDD229` |
| SSDEEP | `96:dmEo4HAxfHhz8N8mRvKpZyre0dmTnXQ9IK3PTugLdps30ji:g0ARHhzO1vKpZYe0dmE9IK3PTDLdpvi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_bdbf5d05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd"
    family = "unknown"
    file_name = "psk7.ps1"
    file_type = "ps1"
    first_seen = "2026-12-20 03:19:12"
  condition:
    hash.sha256(0, filesize) == "bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd"
}
```

### Sample 36: `b271e10132710b75`

| Field | Value |
|---|---|
| SHA-256 | `b271e10132710b750491e2504b2cd5c75ab90ce3633d254e774864d9ec07679d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 03:12:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1091233699278321f2166715e87dca58` |
| SHA-1 | `b8aaddef2889459d4e272397b6102fcb08d7151a` |
| SHA-256 | `b271e10132710b750491e2504b2cd5c75ab90ce3633d254e774864d9ec07679d` |
| SHA3-384 | `70bf741239425fdaa5c822a224d280385dfd97c7d802662fa1e1d251cd1e1a630ac4397172e9a63efebe6fe62f9f3fba` |
| TLSH | `T12E155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8Mpl3:qmShf4OTjMgXSJhBXEsVrmz9MOup1KhU` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_036_b271e101
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b271e10132710b750491e2504b2cd5c75ab90ce3633d254e774864d9ec07679d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 03:12:03"
  condition:
    hash.sha256(0, filesize) == "b271e10132710b750491e2504b2cd5c75ab90ce3633d254e774864d9ec07679d"
}
```

### Sample 37: `54418267547c0e48`

| Field | Value |
|---|---|
| SHA-256 | `54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958` |
| Family label | `WannaCry` |
| File name | `f30a8fd3a06e90cb5029d77c8ba230d7` |
| File type | `dll` |
| First seen | `2026-12-20 03:09:43` |
| Reporter | `malwareontap` |
| Tags | `dionaea, dll, honeypot, pe, WannaCry, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f30a8fd3a06e90cb5029d77c8ba230d7` |
| SHA-1 | `cc42f45867c733f35e9bb342f8b5795eab456cf5` |
| SHA-256 | `54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958` |
| SHA3-384 | `7ecbb633fc8423708d8ec3c0a07f183933bf856112be13816fd341f06df47e4ff79876e3894571f0a0f94a4b0efd2fc5` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T1CF36F601D2E51AA0DAF25EF7267ADB10833A6F45895BA66E1621500F0C77F0CDDE6F2C` |
| SSDEEP | `49152:SnAQqMSPbcBVQej/1INRx+TSqTdX1HkQo6SAA:+DqPoBhz1aRxcSUDk36SA` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_037_54418267
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958"
    family = "WannaCry"
    file_name = "f30a8fd3a06e90cb5029d77c8ba230d7"
    file_type = "dll"
    first_seen = "2026-12-20 03:09:43"
  condition:
    hash.sha256(0, filesize) == "54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958"
}
```

### Sample 38: `07abc3ee5584e9da`

| Field | Value |
|---|---|
| SHA-256 | `07abc3ee5584e9dabc5f4b1b78f4a8a4534c708be777c5decd9e050a6e8f0493` |
| Family label | `unknown` |
| File name | `8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c` |
| File type | `elf` |
| First seen | `2026-12-20 03:09:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `251e6ebefadc57ebb7691ae71a7496a6` |
| SHA-1 | `2d324744f5125578ac9ddab26024964bf6854537` |
| SHA-256 | `07abc3ee5584e9dabc5f4b1b78f4a8a4534c708be777c5decd9e050a6e8f0493` |
| SHA3-384 | `a5ebcec02c31fb3ef0f0e5b85f1cfe0b24178dc3e5087aa3c448d4142ed2cde28d0da41730b704303f7352e2b773e397` |
| TLSH | `T1E6E39D95F950DF32C5C0247AFA6D429C33231F68D6DD3202ED10AF6463BBD1A4F6AA46` |
| SSDEEP | `3072:dpF4jz5Nn84MYbtyMSR3zl/4dw5/dkQfjDPmDB7IwOywjhH46A9:dGNn84BtAR3zl/Gw5/dfPPmDB7IwzwjI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_07abc3ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07abc3ee5584e9dabc5f4b1b78f4a8a4534c708be777c5decd9e050a6e8f0493"
    family = "unknown"
    file_name = "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
    file_type = "elf"
    first_seen = "2026-12-20 03:09:27"
  condition:
    hash.sha256(0, filesize) == "07abc3ee5584e9dabc5f4b1b78f4a8a4534c708be777c5decd9e050a6e8f0493"
}
```

### Sample 39: `bb9afffcaa91dd1a`

| Field | Value |
|---|---|
| SHA-256 | `bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be` |
| Family label | `unknown` |
| File name | `bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be` |
| File type | `elf` |
| First seen | `2026-12-20 03:09:12` |
| Reporter | `jstrosch` |
| Tags | `elf, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab90db4f683a5f131c3cbe68a9da02db` |
| SHA-1 | `2945744621c02dc38ebbf1cf64e6fc7f197af4cb` |
| SHA-256 | `bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be` |
| SHA3-384 | `f6d6c2f58d051d7167c829f59a1b2789168da43a150ee7849eae46c5aa56c472de9937d896d2894966ca2e33c9cb27a1` |
| TLSH | `T1F4244ADADF4E0E8AE0FFCB34C11E929B09591DD652A1C47AE3BC3E457D1F28A4792049` |
| SSDEEP | `3072:aCOOYMoLXZRmQec5j2Z2zeW8AmyNBaJ9CSk4/vTVxjhlgFWnLuX4cfGU9:aBCoLXZRmDCzeWPBaJ9CSHpNgsLqA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_bb9afffc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be"
    family = "unknown"
    file_name = "bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be"
    file_type = "elf"
    first_seen = "2026-12-20 03:09:12"
  condition:
    hash.sha256(0, filesize) == "bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be"
}
```

### Sample 40: `812b0a2a1c239f89`

| Field | Value |
|---|---|
| SHA-256 | `812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4` |
| Family label | `unknown` |
| File name | `812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4` |
| File type | `elf` |
| First seen | `2026-12-20 03:09:06` |
| Reporter | `jstrosch` |
| Tags | `aarch64, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `821f6f3b8bfc02d2cbd307b6c4a1347f` |
| SHA-1 | `73a10fb5d403bcae025cf88d5ba4dfa820d1c9fa` |
| SHA-256 | `812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4` |
| SHA3-384 | `8eec6dbeb71f0d07cff1c1235ae7a06b27409cdd830cfe951cb056d578c680db77a04fba95b355c39e8183941d7c74c0` |
| TLSH | `T182F38E949E1FBD82C2C7E6BDAD5D4FB1303738AC4129E1F20901670DE5E8EE5D8E6422` |
| SSDEEP | `3072:oUbwaDniASf70RfK7Djd4TuVlHDE2Y8y0hH9wyCZQz0t2:bb5Dvwh46Vlj/40hHmyCZbt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_812b0a2a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4"
    family = "unknown"
    file_name = "812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4"
    file_type = "elf"
    first_seen = "2026-12-20 03:09:06"
  condition:
    hash.sha256(0, filesize) == "812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4"
}
```

### Sample 41: `ac177eac8bcb038e`

| Field | Value |
|---|---|
| SHA-256 | `ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4` |
| Family label | `unknown` |
| File name | `ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:59` |
| Reporter | `jstrosch` |
| Tags | `elf, ppc` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9968e062c833f735a82613c5f0ff399c` |
| SHA-1 | `053cea74964eebf1f6574356a47dea54d8a8deb2` |
| SHA-256 | `ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4` |
| SHA3-384 | `1aa9b4efa0d6f5da3b00a31befe2d78f582af487dbf9cdf3fe7d4b2697eca32221d70c00e133cfc952dfc0687830d002` |
| TLSH | `T1A824E623B200B766CF8B7C3F8687FE10739274D8156251523B80525F9BB635A9F4EB4A` |
| SSDEEP | `3072:hw6YUu7sBF0hjGlCnc/wyw9Bhw9GmB//yYUHhZ70flXkyXekoT34dL1TBhYHJDGS:h3xYp87wNL7KlXIkoYlBhYpDGcrqZFF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_ac177eac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4"
    family = "unknown"
    file_name = "ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:59"
  condition:
    hash.sha256(0, filesize) == "ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4"
}
```

### Sample 42: `73814d7e747df441`

| Field | Value |
|---|---|
| SHA-256 | `73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e` |
| Family label | `unknown` |
| File name | `73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:53` |
| Reporter | `jstrosch` |
| Tags | `elf, s390` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f2d8d4509c63e7398c876a9b8c32237a` |
| SHA-1 | `556f6f3e970a1763461f0e322b96cc2d1bfa1a4f` |
| SHA-256 | `73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e` |
| SHA3-384 | `3e4dbdde31faa0d6e64d7d28b293186d9ee7f621fa41a2d7ad69065108bd30bf631463ac1886305d953f3783ed597354` |
| TLSH | `T146141BCEB938D2D9C8601D33D529B3F2439B323646955E1C5AEDDB2E48F76070B15E22` |
| SSDEEP | `6144:jy66UUN0nWdgcS02xw43YH663gBnLU65FGg:wUUjT2xw42X3ga658` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_73814d7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e"
    family = "unknown"
    file_name = "73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:53"
  condition:
    hash.sha256(0, filesize) == "73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e"
}
```

### Sample 43: `c71b8ab5dbbd4dc2`

| Field | Value |
|---|---|
| SHA-256 | `c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578` |
| Family label | `unknown` |
| File name | `c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:47` |
| Reporter | `jstrosch` |
| Tags | `elf, riscv` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47a68196702f79d91057b96e3edb3f80` |
| SHA-1 | `1e959caa44dd043b6bf649740bc81aaceb84f446` |
| SHA-256 | `c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578` |
| SHA3-384 | `d4845592e40cb3479b99eaedc3556e598fc034c428af9db9fe3b96c8fd69e5e1072ae07c31b22b0da03afd160b6267e2` |
| TLSH | `T19FD3E1B4E126BE1EC56D31BC256C48A8D6517C524766D10E81E0B13EBCBD8E87F0CEE5` |
| SSDEEP | `3072:kdH3+kMU+ABw6AGpZGFa3vylpSftL8/zH7U:kc/VA9BalAftQ/zH7U` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_c71b8ab5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578"
    family = "unknown"
    file_name = "c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:47"
  condition:
    hash.sha256(0, filesize) == "c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578"
}
```

### Sample 44: `a00c3a5b0dc2d106`

| Field | Value |
|---|---|
| SHA-256 | `a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6` |
| Family label | `unknown` |
| File name | `a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:40` |
| Reporter | `jstrosch` |
| Tags | `arm, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff8dfab65c1b8eb862cb98b203e9bc22` |
| SHA-1 | `1c3f5992a1a858bf036cfea8dc4e5bc131fd8156` |
| SHA-256 | `a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6` |
| SHA3-384 | `3960bfe3578612dd133e6be5b7531c11e8947e9073f49ab4c1aff68274e8d9571bd6a77bf9403c23bac572564d1085c9` |
| TLSH | `T19EE39E95F950CF22C9C0257AFB6C429C33231F68D6E97102EC246F7473BB9164F6AA46` |
| SSDEEP | `3072:0x83sFSton5Jih53CBy4Fep5IRseqfjDPmDBmIwOywjnH46A/:0xvn5JG3UyOe7IRsPPPmDBmIwzwjnbE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_a00c3a5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6"
    family = "unknown"
    file_name = "a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:40"
  condition:
    hash.sha256(0, filesize) == "a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6"
}
```

### Sample 45: `8677097c08e002e7`

| Field | Value |
|---|---|
| SHA-256 | `8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c` |
| Family label | `unknown` |
| File name | `8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:34` |
| Reporter | `jstrosch` |
| Tags | `arm, elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8fc2efe6f1dff6e8a4b58fec6e4b1d07` |
| SHA-1 | `a53d90b53ec00979eb65a0e234e43f7cf33a958c` |
| SHA-256 | `8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c` |
| SHA3-384 | `43a8c79aee9637439d25f40bfc84a7854ae37092ffac72f876812b8f705440a448d04faa6cba7eea501cb7577228f1b9` |
| TLSH | `T170A312FDC9E5E96FA64B7CF620D611CDD7125B2900939291E1E66A8B003E3F5D62F0C2` |
| SSDEEP | `1536:gerfu+CZWL5kHzusMuBcIkxvbh6SHtDdDwypoLHVR9ULdZXP6xg0YMUXBXT4yhlG:p3CGS9lBUHND2+7hZQggC46Y3vsIX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_8677097c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
    family = "unknown"
    file_name = "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:34"
  condition:
    hash.sha256(0, filesize) == "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
}
```

### Sample 46: `428ca554480ecc03`

| Field | Value |
|---|---|
| SHA-256 | `428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac` |
| Family label | `unknown` |
| File name | `428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:27` |
| Reporter | `jstrosch` |
| Tags | `elf, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63c146b3390890dadea9f75811714f26` |
| SHA-1 | `574da5bee7537a68f6d059ef92a6f929a3b6be68` |
| SHA-256 | `428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac` |
| SHA3-384 | `0b30b13201727e6adea255c49076d7e96d758c4b46ef59c40e126b8538e573b4e7b452f1bc92c60c25973469b17ced0b` |
| TLSH | `T11B046C03EAC294FDD18BD074CB9FC527EA3178981130792F2B98AE322D75F61662C381` |
| TELFHASH | `t1e8719834196975f8b2a7ca017757e639ee75090181ec36f89b57acf0ed4abd10ca3c21` |
| SSDEEP | `3072:lWmJtKuNWTJTa+71699UW0sZWztxPAlXepRp75CZ979Zh:YctDATJZOUZsWxIlepD5CZ979` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_428ca554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac"
    family = "unknown"
    file_name = "428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:27"
  condition:
    hash.sha256(0, filesize) == "428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac"
}
```

### Sample 47: `33a8887c3273f153`

| Field | Value |
|---|---|
| SHA-256 | `33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a` |
| Family label | `unknown` |
| File name | `33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:21` |
| Reporter | `jstrosch` |
| Tags | `elf, m68k` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7ac4052c57d5be2fb274bdaf1e8450bb` |
| SHA-1 | `d6d40b33c43a9111f63f605e8bc1c1f1b241a8b4` |
| SHA-256 | `33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a` |
| SHA3-384 | `658612da565c77485f66f84955a7a8f61d7da4bf79fddbf2fdb4d354c6921f9b5fa492df5b2ef6973b73df8f750f1c00` |
| TLSH | `T1BBF3AE83B61D3E2FF9856D3FC5018911AB25DB6464830F2EE0ADFD626B761502F86E43` |
| SSDEEP | `3072:bqMnrj9e13KGk5Lza5/lda6bAIqdc/f3mxqCWZMPQJdtWsO/E2v2V:bqsPsFzkla5//ANtxqCWZ/Jdt5O3vE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_33a8887c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
    family = "unknown"
    file_name = "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:21"
  condition:
    hash.sha256(0, filesize) == "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
}
```

### Sample 48: `f612b11d19b06b3a`

| Field | Value |
|---|---|
| SHA-256 | `f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799` |
| Family label | `unknown` |
| File name | `f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:15` |
| Reporter | `jstrosch` |
| Tags | `elf, riscv` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e883501e84b2a17ee710eafc17cc1473` |
| SHA-1 | `86b5ba350db71c9b0c50010fe518c6038ad2a48b` |
| SHA-256 | `f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799` |
| SHA3-384 | `8a4a1cf92a8a7d126409fdf8f2764ed9c30b11f3fad8182560195dcfe58c3f19b14374ac3200c336b192fdd2a81e3cab` |
| TLSH | `T1A6E3E1A8F40A7D18D52976F819CCAC8B43F43D2A67B2F60546D8367E163E0B46F08DD6` |
| SSDEEP | `3072:tsBeuOdB9R9068Z9U4mYEbOUse1sFHozTc8d2AbaVEpnUVE/8l:ts2dXMZ9DmY8sscRAb+mnUa8l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_f612b11d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799"
    family = "unknown"
    file_name = "f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:15"
  condition:
    hash.sha256(0, filesize) == "f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799"
}
```

### Sample 49: `5a7080150290ce31`

| Field | Value |
|---|---|
| SHA-256 | `5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d` |
| Family label | `unknown` |
| File name | `5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:08` |
| Reporter | `jstrosch` |
| Tags | `arm, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aeabbb2b580d81501131194cbf5df7c0` |
| SHA-1 | `a1f3d7667af07cc64dfb2ae10676c4aa75fb2f5d` |
| SHA-256 | `5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d` |
| SHA3-384 | `feae815c93c0722c0312c37947ccd700fb069313609b93efc4f4e8db13c7ab643a63fcef18ec9955ac2783b7400a03a8` |
| TLSH | `T148D3AD95F480CE15C6D424BEFA4E868C73530F6DE6DD7201DE206A393AFB9564F3A902` |
| SSDEEP | `3072:Hq3SIDdUzRH3BSOJlkGXwcNoRf+qssQRag2CI/VQ2Zwu5LdTBZW4:HqiIDCdH3BjBwXPQzI/VjZwu5LdT64` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_5a708015
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d"
    family = "unknown"
    file_name = "5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:08"
  condition:
    hash.sha256(0, filesize) == "5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d"
}
```

### Sample 50: `4d72ab61a3351a2b`

| Field | Value |
|---|---|
| SHA-256 | `4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754` |
| Family label | `unknown` |
| File name | `4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754` |
| File type | `elf` |
| First seen | `2026-12-20 03:08:02` |
| Reporter | `jstrosch` |
| Tags | `elf, ppc` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fef06361be88e5b49c444ea02e735faf` |
| SHA-1 | `ad78974633fccb3f428e3cf9a90ad78d816b360d` |
| SHA-256 | `4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754` |
| SHA3-384 | `0b2354213cf7c771688461bed43bebe71ea25a1815b4ab0a1b2854567e0e548ff5411a50512127dd4a24f378fd32d73f` |
| TLSH | `T1CF146C11FF1849A2C2830EB00A3707F6D362099154F9E50D6A0EBF7A1A72F3A65CB7C5` |
| SSDEEP | `3072:IlNt5NN+mzZczwd2Se4enzSjndMtCA6Pwx6cg+9LbO/IG04djy1y9KegwyIRyqgn:Izt5NN+mzZczwdRJUqdMtz6e6cgE3O/U` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_4d72ab61
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754"
    family = "unknown"
    file_name = "4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:02"
  condition:
    hash.sha256(0, filesize) == "4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754"
}
```

### Sample 51: `46547abbc09af3a3`

| Field | Value |
|---|---|
| SHA-256 | `46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f` |
| Family label | `unknown` |
| File name | `46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f` |
| File type | `elf` |
| First seen | `2026-12-20 03:07:55` |
| Reporter | `jstrosch` |
| Tags | `elf, ppc` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9410a17b475d5868648abcd01e8fcda` |
| SHA-1 | `ed4ef85ebb74190f1ab2b5456a8d5f26a8ef3e82` |
| SHA-256 | `46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f` |
| SHA3-384 | `c5a0fb40d87149e199a6c0a68e8b486f61e1048c8c192fc8aa89b3f191ddc900882b686d06328e5dd5fdd3bada9b1f16` |
| TLSH | `T151146C31BB25EC72CA610BF5C97717A0E37225D045B4D6523B043B662AB3B7728CBB94` |
| SSDEEP | `6144:qWXGolU53qHrxUJHjp5C7fpfWip/CPjqWwA:OotrxUJHO6Ph` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_46547abb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f"
    family = "unknown"
    file_name = "46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:55"
  condition:
    hash.sha256(0, filesize) == "46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f"
}
```

### Sample 52: `185ba7d95dee4c5a`

| Field | Value |
|---|---|
| SHA-256 | `185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66` |
| Family label | `unknown` |
| File name | `185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66` |
| File type | `elf` |
| First seen | `2026-12-20 03:07:49` |
| Reporter | `jstrosch` |
| Tags | `elf, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e769061c65f6b75f81aa69e2988a9302` |
| SHA-1 | `0ed5d9bf655539f6231616d3d058833fd0b5e178` |
| SHA-256 | `185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66` |
| SHA3-384 | `3cf1a53fb70478d39fbe40e482b00a1ad926aceb90a5324338459110bfbfaa74363e9e625e773e413c53c27ee4993cb3` |
| TLSH | `T139246D437B218F52C22DA27005F749559EEB26934BE29995A37DDA026B2035C3C3FFA4` |
| SSDEEP | `3072:rE5UATg+n/gorQmScLmaHoHg4y6qdWFsKnqlCwWv/3116mQazWrVGM5MEkezIl71:rEOiAgPddWFQWvfT0CyAmrkezIl71` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_185ba7d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66"
    family = "unknown"
    file_name = "185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:49"
  condition:
    hash.sha256(0, filesize) == "185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66"
}
```

### Sample 53: `deef56ff54fa8a89`

| Field | Value |
|---|---|
| SHA-256 | `deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2` |
| Family label | `unknown` |
| File name | `deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2` |
| File type | `elf` |
| First seen | `2026-12-20 03:07:43` |
| Reporter | `jstrosch` |
| Tags | `elf, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e973b79b3b3eb9e4f96c011112bbbb55` |
| SHA-1 | `35747238f0d911a035b26cb7de30c2bd405acf23` |
| SHA-256 | `deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2` |
| SHA3-384 | `6c23322e8848f11ec630cb8ad0588f174d4bc9bf066cae1f481f7be6989a12df1dac326719f054aeab78c1e95aca712b` |
| TLSH | `T1ADF35C42EB83D2F0E56719B0006BE76F9B359D358036DA46E7A53E72EC72601816F72C` |
| TELFHASH | `t14d91d1f53e7a1aea73e4dd06934e2b02ee08d1b76454357605f216ce32f2e41a735836` |
| SSDEEP | `3072:f8d5mxyPVQJXZcDCMJBVh5lhdKG5qjCpv1VM30tqLga6TGuTH/:f8TNQJepJBXhMGbfiZkZ/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_deef56ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2"
    family = "unknown"
    file_name = "deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:43"
  condition:
    hash.sha256(0, filesize) == "deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2"
}
```

### Sample 54: `3b00091cef299773`

| Field | Value |
|---|---|
| SHA-256 | `3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54` |
| Family label | `unknown` |
| File name | `3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54` |
| File type | `elf` |
| First seen | `2026-12-20 03:07:36` |
| Reporter | `jstrosch` |
| Tags | `elf, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0a1eb517361e7f3a0bdf7dc517cc6d6c` |
| SHA-1 | `5196e6538f8f96e843da578ab53195b16a3075db` |
| SHA-256 | `3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54` |
| SHA3-384 | `d4444c8a78becac781ce38fa80459e79e670631fd18d15130c6725346056f2f2f21ff7fe423f05b81cf74efbaa646c21` |
| TLSH | `T10A246B56EE742FDFC82ECE3046BE831B19AC4CD682C1572A527CDC98779E2560AC394C` |
| SSDEEP | `6144:2PZVBpsK1OPdpbfzUrburMtYqT9xoMPGKi:2hVfJ1OPdpsVc4GKi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_3b00091c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54"
    family = "unknown"
    file_name = "3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:36"
  condition:
    hash.sha256(0, filesize) == "3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54"
}
```

### Sample 55: `75038d32f7a4e1db`

| Field | Value |
|---|---|
| SHA-256 | `75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6` |
| Family label | `unknown` |
| File name | `75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6` |
| File type | `exe` |
| First seen | `2026-12-20 03:00:59` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, exe, x64, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `841b2fed574e487d3794b1bf5eddaf96` |
| SHA-1 | `a4e3c0df46436620b15bca34e282c7a750357f23` |
| SHA-256 | `75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6` |
| SHA3-384 | `67e9aa94b652f434216747e6d0d8ee0d41738437376c01875bb79390ab835eb74d2274f72511ff36b0a3a07e1b8789a6` |
| IMPHASH | `6c37414950b854deb4deb86c593d5230` |
| TLSH | `T1DAA67B67F1A710ECC56FD171835BA772BA31B85801347E6F2A64DBB02F21F505A6EB20` |
| SSDEEP | `98304:jg+fvva4WwKPd9UE5QqGR2C6YQBcfAiJ5l+v2LGGP1GyvQnVKfCq8qOGKn2KWQ43:hfawbGyzaxsAh5Nyurk` |
| ICON-DHASH | `f8e4b4d959d6c678` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_75038d32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6"
    family = "unknown"
    file_name = "75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6"
    file_type = "exe"
    first_seen = "2026-12-20 03:00:59"
  condition:
    hash.sha256(0, filesize) == "75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6"
}
```

### Sample 56: `3bc4b754aaec08e1`

| Field | Value |
|---|---|
| SHA-256 | `3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8` |
| Family label | `Mirai` |
| File name | `3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8` |
| File type | `elf` |
| First seen | `2026-12-20 03:00:38` |
| Reporter | `jstrosch` |
| Tags | `aarch64, CoinMiner, elf, Mirai, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06abb2ebf3d896945466123b9f3bf75b` |
| SHA-1 | `d7356485f310e5279b376f568dd4b636aa0156b2` |
| SHA-256 | `3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8` |
| SHA3-384 | `7132592783bf40d85579920eb82404bd5c6d1d582039e65e3a12ab45b4f3cb74cc57e4b073b8ccdc2b8c4c952054bfcc` |
| TLSH | `T107966CB8BF0F3811E3CEE3389B5E8285B13BB1A5C16590E33855114DD1A9D5ECAB3A53` |
| SSDEEP | `196608:OXODZkSSJcYUYS8ZhsyD30Iae+aflfkw7s:OSkS1YUYS8v35+aftk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_3bc4b754
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8"
    family = "Mirai"
    file_name = "3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8"
    file_type = "elf"
    first_seen = "2026-12-20 03:00:38"
  condition:
    hash.sha256(0, filesize) == "3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8"
}
```

### Sample 57: `bd7b70d4e008d643`

| Field | Value |
|---|---|
| SHA-256 | `bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db` |
| Family label | `unknown` |
| File name | `bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db` |
| File type | `elf` |
| First seen | `2026-12-20 03:00:14` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9a59eb6ebab67c629b9fba9e48b0b85` |
| SHA-1 | `930448f27b3da7ec73199e0a0ea7c77ead3fd274` |
| SHA-256 | `bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db` |
| SHA3-384 | `b4a27545c7a17f0ca3c96df47e5871784e85cee582e83da87af0600b99dd2a4fce2b55cd72fe2e01793252e6cdfdd592` |
| TLSH | `T183544A1AD59214FCC5AAD1308ABFA2337A72B89C41303D7F2A85EA743D65E50532DFB1` |
| SSDEEP | `6144:GRUVHBNnmoufv92m6ACXvLE3Wu2NaeS9RfWWJK:GRUPrHACfQWNaeS9RuoK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_bd7b70d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db"
    family = "unknown"
    file_name = "bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db"
    file_type = "elf"
    first_seen = "2026-12-20 03:00:14"
  condition:
    hash.sha256(0, filesize) == "bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db"
}
```

### Sample 58: `504393347593eb0b`

| Field | Value |
|---|---|
| SHA-256 | `504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef` |
| Family label | `unknown` |
| File name | `504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef` |
| File type | `elf` |
| First seen | `2026-12-20 03:00:09` |
| Reporter | `EnthecSolutions` |
| Tags | `elf, enthec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d081ed0f37954081a9c4bca054d4dba` |
| SHA-1 | `95b772bf55bc2769163a66f357a1a048e3005df5` |
| SHA-256 | `504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef` |
| SHA3-384 | `49889554e6d506e2ec1f59e91c0d98243bcb06dacee64ef9bf4851ade6ec8b7282ed40257423c16a681309fd2ead0483` |
| TLSH | `T10C444A1AD59214FCC5BAD1308ABF92337A62B89C41307D7F2A89EA743D65E50132DBF1` |
| SSDEEP | `3072:GRdqVJNYuSMN0avQ48hkQYufv9Cbm6A+UfRZ9Mld98q1U9Vc7Lmj3wQp+Wr61FwT:GRUVHBNnmoufv92m6ACXvLE3Wu2NaeSt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_50439334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef"
    family = "unknown"
    file_name = "504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef"
    file_type = "elf"
    first_seen = "2026-12-20 03:00:09"
  condition:
    hash.sha256(0, filesize) == "504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef"
}
```

### Sample 59: `3241bed66b2b4af8`

| Field | Value |
|---|---|
| SHA-256 | `3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d` |
| Family label | `unknown` |
| File name | `3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d` |
| File type | `sh` |
| First seen | `2026-12-20 02:57:21` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9005dc1cc2abb64c958b307a36a47e26` |
| SHA-1 | `4968417f586410e663e475853a90110ce504ada5` |
| SHA-256 | `3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d` |
| SHA3-384 | `b6bb7a88ace443f9ccc312908fc95b21bd09b027dcff22bf9aadedda420d6b947722bc657afafe295115daa4d7b766c5` |
| TLSH | `T1E89262A5F969E93435CC9039FC8DA948AD86193F06663910B08E787E3BBC029B17D735` |
| SSDEEP | `384:t7L/D/D7h6ExAcMoM5k3heR9tP6yrDa196Rl/ZMgQ:t7D7hDPM5l/P5e1963ZML` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_3241bed6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d"
    family = "unknown"
    file_name = "3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d"
    file_type = "sh"
    first_seen = "2026-12-20 02:57:21"
  condition:
    hash.sha256(0, filesize) == "3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d"
}
```

### Sample 60: `c6b91ff4ffa47fbb`

| Field | Value |
|---|---|
| SHA-256 | `c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57` |
| Family label | `Snowlight` |
| File name | `c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:55:51` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3944de7fa86856c34a1197d8a43625b` |
| SHA-1 | `8a21b8e32f8e7fc548ee47832970d70610b2b1ee` |
| SHA-256 | `c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57` |
| SHA3-384 | `632b0c787652600e6c226c9d4d5a9d24d3982a282efdb71756d70da7746349da930c9fde3da3b78c6bc3600177bbd4ec` |
| TLSH | `T1E4E16117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37JheuhiGj5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhAGVZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_060_c6b91ff4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57"
    family = "Snowlight"
    file_name = "c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:55:51"
  condition:
    hash.sha256(0, filesize) == "c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57"
}
```

### Sample 61: `5cc14bb5deca5298`

| Field | Value |
|---|---|
| SHA-256 | `5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105` |
| Family label | `unknown` |
| File name | `5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105.exe` |
| File type | `exe` |
| First seen | `2026-12-20 02:50:51` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dabc3d6e532d4be320418f255145d27a` |
| SHA-1 | `df2191f8b65fb381e5885d75343bab565c2d6186` |
| SHA-256 | `5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105` |
| SHA3-384 | `d67c959f1d2c00338371b543202e7dfa4799fd59fd751b65c4438eb119a7ea209fa86e73623ba852a7d1f170ef986c8c` |
| IMPHASH | `e3e80a143805ea18936c8f612e25d363` |
| TLSH | `T1EBB63324A3F408E5F8B3A67EC9426664EAF27511436ADDCB13B983503F13BD42D3A791` |
| SSDEEP | `196608:DnLpjKt4GMeDDJ6JFxqJ785VDfyGgJwBdnpkYRM+8KyqMv:DQ4bEDkHxqJo5VDfDgJc69KyqM` |
| ICON-DHASH | `c6c2ccc4f4e0e0f8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_5cc14bb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105"
    family = "unknown"
    file_name = "5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:50:51"
  condition:
    hash.sha256(0, filesize) == "5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105"
}
```

### Sample 62: `d7092e31895c4a0b`

| Field | Value |
|---|---|
| SHA-256 | `d7092e31895c4a0b89a8090c88f6afe5c276ad8faff8e15402f9bf8a56134e73` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 02:50:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa37dc1991b9f4b46011428d1932a399` |
| SHA-1 | `57282ae13a389fdb3f1b69ce01417fc0ac1c71d2` |
| SHA-256 | `d7092e31895c4a0b89a8090c88f6afe5c276ad8faff8e15402f9bf8a56134e73` |
| SHA3-384 | `1421064be420c91fecfbed0b09de91f2d668028b26ffb98760b12219fde2e44eb277055d2fb6948bee3401e3d5e9a437` |
| TLSH | `T192C5AE07F57140ACD5AACC38C34FE073E619B8994156762B3FC09B002F6AE669F4DB96` |
| SSDEEP | `49152:IS69oKQ68r6lbvr1ywNVsZpvBTWn9wIU6iQGDh:TK2Q1PN0p09P+1F` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_d7092e31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7092e31895c4a0b89a8090c88f6afe5c276ad8faff8e15402f9bf8a56134e73"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:50:05"
  condition:
    hash.sha256(0, filesize) == "d7092e31895c4a0b89a8090c88f6afe5c276ad8faff8e15402f9bf8a56134e73"
}
```

### Sample 63: `01b1531b950efc65`

| Field | Value |
|---|---|
| SHA-256 | `01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf` |
| Family label | `unknown` |
| File name | `01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf.exe` |
| File type | `exe` |
| First seen | `2026-12-20 02:48:29` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `160cea7125e037d764e565c9f07633d8` |
| SHA-1 | `a5f2e9903c31be0a12c0446f5359c3eb9ce052a6` |
| SHA-256 | `01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf` |
| SHA3-384 | `a96262861da7a0ed851690ce75cc318c19d9881242c8e5fb042b7f850a80643403b507f28423c1c81f5d9339190530d8` |
| IMPHASH | `46ce5c12b293febbeb513b196aa7f843` |
| TLSH | `T161C633528A14CF67DA534E7B69327FAC4383F2922760B200C7DAC5DD5D86B00DD29BB6` |
| SSDEEP | `196608:oyfS+2v9cT1CkleSLmEWNbwRpYBTDUk0S87La8CUSSoch43vG4kEvsdOMWVkuA:ozv9wYkleU4Ms1DIb7LaJTcGBkE0IM1H` |
| ICON-DHASH | `c4dadadad2f492c2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_01b1531b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf"
    family = "unknown"
    file_name = "01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:48:29"
  condition:
    hash.sha256(0, filesize) == "01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf"
}
```

### Sample 64: `0eedb4028f039ab8`

| Field | Value |
|---|---|
| SHA-256 | `0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f` |
| Family label | `ConnectWise` |
| File name | `0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f.exe` |
| File type | `exe` |
| First seen | `2026-12-20 02:47:29` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `77984e336a90115278429ae33cf834b2` |
| SHA-1 | `f1dd3bd4fc5d16534bf12139befb1a6bb0dcaf38` |
| SHA-256 | `0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f` |
| SHA3-384 | `962952a76bb05c9a8050a625f389e95ec400637421625b52a706d488a3fd19d41a444170f2e305f9f0a0c5f572f83551` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1CCD61211B3EA44B5D2BB0A38D87A92659632BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:FGYfefPYT8f9haLTmKqssjmT8f9haET8f9haJT8f9has:FzK9hafm9ssaK9haEK9haJK9has` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_064_0eedb402
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f"
    family = "ConnectWise"
    file_name = "0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:47:29"
  condition:
    hash.sha256(0, filesize) == "0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f"
}
```

### Sample 65: `ca668fc558181561`

| Field | Value |
|---|---|
| SHA-256 | `ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920` |
| Family label | `unknown` |
| File name | `ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:42:15` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7242e7cdc130304c65f8df46f9b2c2ea` |
| SHA-1 | `e70aa919b6b2c4f902fbf98f3d0bb039a4de83bf` |
| SHA-256 | `ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920` |
| SHA3-384 | `d5037513cb5c3e36fa4fd72fe28a1ee995fe550543701422dc3c77dc081eb8fb32d8f90c94bb280528cdea164d918e69` |
| TLSH | `T1FEE13482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs6Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv/g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_ca668fc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920"
    family = "unknown"
    file_name = "ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:42:15"
  condition:
    hash.sha256(0, filesize) == "ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920"
}
```

### Sample 66: `935a8b2f963b8309`

| Field | Value |
|---|---|
| SHA-256 | `935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6` |
| Family label | `Snowlight` |
| File name | `935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:36:12` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76ba67f7f6341d17931010bdbe7e167b` |
| SHA-1 | `e6949fa2beda602e435250006e994b1788d7ff29` |
| SHA-256 | `935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6` |
| SHA3-384 | `1144c132990755750c9f1f13249509fed3addb8d1097a2fc4de368073735731f35ea88fb0b9cb3478ea05c92a9a0edf2` |
| TLSH | `T153123047A2D0CE3FC8D953384467122472B794BEDF629713064925B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ymi+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmPhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_066_935a8b2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6"
    family = "Snowlight"
    file_name = "935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:36:12"
  condition:
    hash.sha256(0, filesize) == "935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6"
}
```

### Sample 67: `276c45bcf2d67e46`

| Field | Value |
|---|---|
| SHA-256 | `276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567` |
| Family label | `Snowlight` |
| File name | `276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:36:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d102d60cc4a50886ca0c2136f924340e` |
| SHA-1 | `b97cc5e31ef2b661c39d047942bf69c04afdf2a8` |
| SHA-256 | `276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567` |
| SHA3-384 | `a726ee8e7479d81e410e0be29fd7163a6643e3d5272824ad014188250c34eb9e05f304e6867e52b0cf75c701817e3d2e` |
| TLSH | `T18F123047A2D0CE3FC8D953384467122472B794BEDF629713064925B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS62H5ML09V1J9G8Ym6AO2+hrsrwegVekrf7mxaamBFBp8sBRnsH5v7:GqnWWHRZMWT1Ym8hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_067_276c45bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567"
    family = "Snowlight"
    file_name = "276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:36:08"
  condition:
    hash.sha256(0, filesize) == "276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567"
}
```

### Sample 68: `a2dae16f8e73915e`

| Field | Value |
|---|---|
| SHA-256 | `a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53` |
| Family label | `Snowlight` |
| File name | `a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:33:14` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc62998be08f0ae3882631b48f47dff6` |
| SHA-1 | `cf0ef8419aea77d80f38d445945f375abccdc975` |
| SHA-256 | `a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53` |
| SHA3-384 | `a94100ad179df486e89d5f705f219f59e252f6ab560ff71ef3fba648874c69e4e8cb7259c7239f62af4037876ba8a6a4` |
| TLSH | `T1E3E17117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3DOJheuhiZ5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbKJhA3Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_068_a2dae16f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53"
    family = "Snowlight"
    file_name = "a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:33:14"
  condition:
    hash.sha256(0, filesize) == "a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53"
}
```

### Sample 69: `1bb9ef6619662b8b`

| Field | Value |
|---|---|
| SHA-256 | `1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d` |
| Family label | `Snowlight` |
| File name | `1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:31:07` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bb14dbe5b503fb41cdf349efbaf64088` |
| SHA-1 | `d50d4a03a9c11c7be3acec83c8ff09f2cabb0acb` |
| SHA-256 | `1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d` |
| SHA3-384 | `c8de9a9a64f0d76a9a428d8b0668ac75b692c4397c6b01a9486144d97f0c2cbb40fa75340a480b525dbd766f5de3d1f6` |
| TLSH | `T19CE18117E2E2CD32D8D0137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3vJheuhilAOd5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbfJhA5Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_069_1bb9ef66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d"
    family = "Snowlight"
    file_name = "1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:31:07"
  condition:
    hash.sha256(0, filesize) == "1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d"
}
```

### Sample 70: `f46505adca048eee`

| Field | Value |
|---|---|
| SHA-256 | `f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934` |
| Family label | `Mirai` |
| File name | `f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:28:14` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b7a91d11c0ce7dfa6dddfcee6a83628` |
| SHA-1 | `5030a36174338fbb931389fa18d039396709ee7d` |
| SHA-256 | `f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934` |
| SHA3-384 | `25ea841de052fc704d8aa59b0765408da75720628b2a9c58a7097408ed1c32696802cbce044a08dc2c3baad25d8efbc3` |
| TLSH | `T196125147A2D1CE7FC8E813384457122472BBD47ADFA29713050C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5ZlTTej6TNJ9VnNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTlTTfTpVzdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_f46505ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934"
    family = "Mirai"
    file_name = "f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:28:14"
  condition:
    hash.sha256(0, filesize) == "f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934"
}
```

### Sample 71: `235df301d42aee17`

| Field | Value |
|---|---|
| SHA-256 | `235df301d42aee173eebc66af20169bda36739f1e627f7c931aa366b74326cf0` |
| Family label | `VisionBot` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-20 02:27:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7c1d17e1966dfa5f92a6d5f25616904f` |
| SHA-1 | `54a9d81e7aa5a102212bc32a543350ae96d69f19` |
| SHA-256 | `235df301d42aee173eebc66af20169bda36739f1e627f7c931aa366b74326cf0` |
| SHA3-384 | `1db39e0bd76718ed83530e9bc8bd89476105364e8edbd318272abac7f36f6879e70f7a5ad35446be9b13ff46fe1d47c4` |
| TLSH | `T1BF661997B9D24982C4E43677B8BE81C433631EB99B8B16166D05FE383EBE1D90E34714` |
| TELFHASH | `t1b3d05eba8f4c279ca3e004804a0e12684ad53efc17507f198f4d12494aa60da30dd176` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:I7fEFs+qCHJO+NnhhcuhvZnBz+LtVZbDYPe/+OVmUEg5EO:I7fPrwJjhhcuhviL6e/+cPEO` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_071_235df301
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "235df301d42aee173eebc66af20169bda36739f1e627f7c931aa366b74326cf0"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-20 02:27:18"
  condition:
    hash.sha256(0, filesize) == "235df301d42aee173eebc66af20169bda36739f1e627f7c931aa366b74326cf0"
}
```

### Sample 72: `36ca147f3c582ebc`

| Field | Value |
|---|---|
| SHA-256 | `36ca147f3c582ebc7fcf7e11aae319f06c8fcaf83d81bc19817b72b65b1f1b1e` |
| Family label | `VisionBot` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-20 02:27:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2c7d0c0705987a812ed9e29418ae820` |
| SHA-1 | `a652b6350071488a8e04eb17727aad3ec3d51224` |
| SHA-256 | `36ca147f3c582ebc7fcf7e11aae319f06c8fcaf83d81bc19817b72b65b1f1b1e` |
| SHA3-384 | `a4b920a47f7e6249091f729ebc26e015f39c102f163f8485766eebe69e7313e8256b33cb8b839e9086ff6aa4207bb548` |
| TLSH | `T17495334056A0DC15D0C3FE8E6BDF250052A18E941EECFC796AE8B5DDB3126AD42DE78C` |
| SSDEEP | `49152:L4jRoSHoMp2W5X0Rml9EAgpfnAsh0uTgcMP9:LspzgO7HERpvAdggJP9` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_072_36ca147f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36ca147f3c582ebc7fcf7e11aae319f06c8fcaf83d81bc19817b72b65b1f1b1e"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-20 02:27:03"
  condition:
    hash.sha256(0, filesize) == "36ca147f3c582ebc7fcf7e11aae319f06c8fcaf83d81bc19817b72b65b1f1b1e"
}
```

### Sample 73: `63ae2ea302eff0ec`

| Field | Value |
|---|---|
| SHA-256 | `63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e` |
| Family label | `Snowlight` |
| File name | `63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:23:11` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5775b6a02bad80e0ec1142c2d22c91d` |
| SHA-1 | `cfd099b6b7a3d0a1acac9a5b3fc70e75f3c1f888` |
| SHA-256 | `63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e` |
| SHA3-384 | `ed063d0341696b9839f57d0ab2388ee38b209487e8d55a47d487e337f16a6ebd608407d1646a4c4ec1b689f2b49f3ad6` |
| TLSH | `T14D123047A2D0CE3FC8E953384467122472B794BEDF629713064925B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS62H5ML09V1J9G8Ym6q2+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZZ:GqnWWHRZMWT1Ym/hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_073_63ae2ea3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e"
    family = "Snowlight"
    file_name = "63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:23:11"
  condition:
    hash.sha256(0, filesize) == "63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e"
}
```

### Sample 74: `46724bac331d65db`

| Field | Value |
|---|---|
| SHA-256 | `46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46` |
| Family label | `Mirai` |
| File name | `46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:23:07` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `110c9742a33f574d95106246f6426c48` |
| SHA-1 | `2c35299adf8cb1d040353a74ed9d7a43ad2a68e4` |
| SHA-256 | `46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46` |
| SHA3-384 | `3cdf7df2593a83e9cf1a2a576e37669955e958702af59e46edae336792f72f0adf210ca05b37cc71ee2b9ace4bb3d45c` |
| TLSH | `T158E16207E2D5CD72D8CD133846935749213AC86EAB83EF03650C59A9EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFL146Zwz7cSym4S2ofahbpZiQ:fsue7cGJCFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_46724bac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46"
    family = "Mirai"
    file_name = "46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:23:07"
  condition:
    hash.sha256(0, filesize) == "46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46"
}
```

### Sample 75: `984cf2adfbbdbc47`

| Field | Value |
|---|---|
| SHA-256 | `984cf2adfbbdbc47879a74d000b4e858e44fd29ffd4c612d3cf8ffa0f6519906` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 02:15:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47b7eede87a6fdf234ce573f9567ee19` |
| SHA-1 | `dfb69fdce9ef484517d6150f8e2aa43aeae741ee` |
| SHA-256 | `984cf2adfbbdbc47879a74d000b4e858e44fd29ffd4c612d3cf8ffa0f6519906` |
| SHA3-384 | `119a58be389967f538789cd9231641cf9e27efaa6d841bb7f727acb7627ca71d0a51ed2399583b953e5e9ac522d07105` |
| TLSH | `T12F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSV:SDjxB4m5n8XlaPWi+d+a4TjxQP4n` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_075_984cf2ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "984cf2adfbbdbc47879a74d000b4e858e44fd29ffd4c612d3cf8ffa0f6519906"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:15:06"
  condition:
    hash.sha256(0, filesize) == "984cf2adfbbdbc47879a74d000b4e858e44fd29ffd4c612d3cf8ffa0f6519906"
}
```

### Sample 76: `858d6b3a5272ed15`

| Field | Value |
|---|---|
| SHA-256 | `858d6b3a5272ed15a7a4fec6ef6b093341d9ec20617b841c157685a3cae5d051` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-20 02:14:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9cb6f7ff3f499f3140f2b26cfdab22d` |
| SHA-1 | `bb2ba0539e5d33cdbca9118084903279b9aaed41` |
| SHA-256 | `858d6b3a5272ed15a7a4fec6ef6b093341d9ec20617b841c157685a3cae5d051` |
| SHA3-384 | `9738a26710d9e17ab1162a5c4c0ee1044fd4acc2e3b02320f5a0c9d8c2797cc7d06e046787866f2335fa571bbeb5479e` |
| TLSH | `T120665C42FA092FA5C92449338AB34EA127722C586B315752D744F6BFACF33461F56F88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:LSlXnJw6I2+RoHBSkxq/RSxF4ZmgQNQ3h7rLYnvRC6T1Ee3l0nE35EB:OlXnJw69+yHAkxq/RSxF4Zmg20O1BEB` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_076_858d6b3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "858d6b3a5272ed15a7a4fec6ef6b093341d9ec20617b841c157685a3cae5d051"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:27"
  condition:
    hash.sha256(0, filesize) == "858d6b3a5272ed15a7a4fec6ef6b093341d9ec20617b841c157685a3cae5d051"
}
```

### Sample 77: `cbdd9b6b1d29f656`

| Field | Value |
|---|---|
| SHA-256 | `cbdd9b6b1d29f65638b9c2ed7907296ca8da4f1b1786161d816842f2054dd09f` |
| Family label | `VisionBot` |
| File name | `9` |
| File type | `elf` |
| First seen | `2026-12-20 02:14:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c6af7307acf2c1317adb2a28edff966d` |
| SHA-1 | `5da0a927cc25c1c68fed0d163c059e02c5a75dfb` |
| SHA-256 | `cbdd9b6b1d29f65638b9c2ed7907296ca8da4f1b1786161d816842f2054dd09f` |
| SHA3-384 | `0cc3741c618b70065ed8eea9ea4c22c459076c793305fd82af46afff393c5afffd8811806390cf015e0e22d055ff0e1b` |
| TLSH | `T1EC76F7627F89DE4FD2A431368AA6C23833C57D0081A0613A9756F71D1FBE2A5CD5BDC8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:4GBsvrgXaemteLJvQJraD6LxYvMcRbpRZ6a9HHEt5EW:4OjmODEkka9nEjEW` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_077_cbdd9b6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbdd9b6b1d29f65638b9c2ed7907296ca8da4f1b1786161d816842f2054dd09f"
    family = "VisionBot"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:10"
  condition:
    hash.sha256(0, filesize) == "cbdd9b6b1d29f65638b9c2ed7907296ca8da4f1b1786161d816842f2054dd09f"
}
```

### Sample 78: `7f9187740a8d36aa`

| Field | Value |
|---|---|
| SHA-256 | `7f9187740a8d36aaf166f2905e73237fd481f75945ac94967802f738222e4d84` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-20 02:14:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5fdbe9f0024d7158bd5178206643f847` |
| SHA-1 | `f7abfd2cca2be72539c9f931aff0b76cf796b136` |
| SHA-256 | `7f9187740a8d36aaf166f2905e73237fd481f75945ac94967802f738222e4d84` |
| SHA3-384 | `ec14a5ddb3c4d0eeb4d6390b68c0764456f38166fac93950946c882d361effe85f53a07480982b6394653eaf06548f22` |
| TLSH | `T1159533E66CE765B9EB34F6D0CBD2E8F461EE208B3B4E34A5242F1766DF1410B5610B18` |
| SSDEEP | `49152:YYJkkvUqMlRRyK9yYdS+D09UDJ466P+yP:YYJkWmykcaDy6qzP` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_078_7f918774
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f9187740a8d36aaf166f2905e73237fd481f75945ac94967802f738222e4d84"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:07"
  condition:
    hash.sha256(0, filesize) == "7f9187740a8d36aaf166f2905e73237fd481f75945ac94967802f738222e4d84"
}
```

### Sample 79: `d416ade664f91972`

| Field | Value |
|---|---|
| SHA-256 | `d416ade664f91972455d8eb2e73bd48946226279f6c12eb7f76fd01bb25816ef` |
| Family label | `VisionBot` |
| File name | `l9` |
| File type | `elf` |
| First seen | `2026-12-20 02:14:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ccb8e7410c752e68eb82665e775ef97` |
| SHA-1 | `8ce96a55cdeb02301cc6a16ceaffdeccb5796e4d` |
| SHA-256 | `d416ade664f91972455d8eb2e73bd48946226279f6c12eb7f76fd01bb25816ef` |
| SHA3-384 | `1cad94d11f73d81c76484f1252e38acae61c60c4480a638aa44674ad5df416f90c8ea1a7a87778e01c6276870fdf0c03` |
| TLSH | `T10576F652BF49DE4FD2A421358AE6C23433D67D0185F0A0369652F7192FBE2B0C95BED8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ImyLRqysfqarJ8DSvdBe86qJYgMgIbpRryeS8HHHEt5ED:NrTdBfitaeS8HnEjED` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_079_d416ade6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d416ade664f91972455d8eb2e73bd48946226279f6c12eb7f76fd01bb25816ef"
    family = "VisionBot"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:04"
  condition:
    hash.sha256(0, filesize) == "d416ade664f91972455d8eb2e73bd48946226279f6c12eb7f76fd01bb25816ef"
}
```

### Sample 80: `69e923141bd04b5e`

| Field | Value |
|---|---|
| SHA-256 | `69e923141bd04b5e6694733c6ba915ef894217a61174ac03c2f3a50fecba95e3` |
| Family label | `VisionBot` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-20 02:12:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f08a453bf8a1f7e19eceed46ea959818` |
| SHA-1 | `d42cc61fd2bc049ac5c145c976c33b582e025335` |
| SHA-256 | `69e923141bd04b5e6694733c6ba915ef894217a61174ac03c2f3a50fecba95e3` |
| SHA3-384 | `97df302b324b5376054ff31ccda3ce43b3456b396eeb289980093dca280ca90efade8518fb622c03efe8dfe99c74dd86` |
| TLSH | `T1797608137B6DEB0EC62421341DB1DAE827691C4A41D79527B386F319E9F20BC4A6ECF1` |
| TELFHASH | `t1d4a0022346a555cde6680eb86d2cf2047bf0dd22d478081cbf591dcb815c414226e57e` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:vrC+GuXFZ+yyUwyE2kA2n5kC05obWs1VK0jmgHyljj8/7FfA6cHHEt5EO:p2FV/zBA6cnEjEO` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_080_69e92314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69e923141bd04b5e6694733c6ba915ef894217a61174ac03c2f3a50fecba95e3"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-20 02:12:05"
  condition:
    hash.sha256(0, filesize) == "69e923141bd04b5e6694733c6ba915ef894217a61174ac03c2f3a50fecba95e3"
}
```

### Sample 81: `14f85a5f06e25820`

| Field | Value |
|---|---|
| SHA-256 | `14f85a5f06e25820098693c5f51266f9388d54ac3d1a4109395a37bb5e04645e` |
| Family label | `VisionBot` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-20 02:11:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba345ba1530f53b3cab83a0c37c56efb` |
| SHA-1 | `f10632bc276c819a4de2f4908dab97cf280b7560` |
| SHA-256 | `14f85a5f06e25820098693c5f51266f9388d54ac3d1a4109395a37bb5e04645e` |
| SHA3-384 | `23a0e0f9ab3557001a4b8501bce45920e7dabacbe09813320ea9cc14bb1247d4ad1894ca6dd5cba6e23c3b89042a4523` |
| TLSH | `T127664B02FB092FA5C91089338AB34E6127B66D546B319753E704F67EACB33460F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:exiCq/iGrre7qOa9Y+cKzK+JvCcmlJfYnvRW4w1hcI0E35E2:KiCq/i+reWOoY+cKzK+7c9E2` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_081_14f85a5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14f85a5f06e25820098693c5f51266f9388d54ac3d1a4109395a37bb5e04645e"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-20 02:11:23"
  condition:
    hash.sha256(0, filesize) == "14f85a5f06e25820098693c5f51266f9388d54ac3d1a4109395a37bb5e04645e"
}
```

### Sample 82: `2b92b0e0f50c229b`

| Field | Value |
|---|---|
| SHA-256 | `2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b` |
| Family label | `unknown` |
| File name | `2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:11:20` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aec3c7402c63ceec3cbad2b784da69c1` |
| SHA-1 | `0e858e1494fa8576499f3651fba63b98a9ade82b` |
| SHA-256 | `2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b` |
| SHA3-384 | `00ec872acc79888b71986ce65d59772d6427ad2666d47e6a2d8984f38eeb1cad6b6f50d8f0c4bf26798757ceced3ec15` |
| TLSH | `T1F3E13382BDD6CE3BCCE9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs6Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv/g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_2b92b0e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b"
    family = "unknown"
    file_name = "2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:11:20"
  condition:
    hash.sha256(0, filesize) == "2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b"
}
```

### Sample 83: `ba48deb4ae01737b`

| Field | Value |
|---|---|
| SHA-256 | `ba48deb4ae01737b4d2dba75acf3b253c443d9f93a9923c48653f933f91a426a` |
| Family label | `VisionBot` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-20 02:11:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c99002169deb203538b2afba90b3159c` |
| SHA-1 | `3945a4e95e8b3079bbc7d7022a57afb1f39dd325` |
| SHA-256 | `ba48deb4ae01737b4d2dba75acf3b253c443d9f93a9923c48653f933f91a426a` |
| SHA3-384 | `87066cc764237f532d74dd83f4c09e571939a90e2f429b8ad17c9f91cd3872973c5c5c44c7ae70c4cdc456ca64e944ed` |
| TLSH | `T15195330D3A3A6B7EE8FCEB6525E9C50168578FEC35E6B3842572838144E47D39639F20` |
| SSDEEP | `49152:ItuZQNGP581tQ75WohdRgaZnBT0uZaNMXzG9:CuZQEC14njBUNuG9` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_083_ba48deb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba48deb4ae01737b4d2dba75acf3b253c443d9f93a9923c48653f933f91a426a"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-20 02:11:04"
  condition:
    hash.sha256(0, filesize) == "ba48deb4ae01737b4d2dba75acf3b253c443d9f93a9923c48653f933f91a426a"
}
```

### Sample 84: `3fb284ca01373624`

| Field | Value |
|---|---|
| SHA-256 | `3fb284ca01373624952b39d963d0bd6de76c35bf721170931cbadec93137b638` |
| Family label | `unknown` |
| File name | `r.sh` |
| File type | `sh` |
| First seen | `2026-12-20 02:08:16` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be0736ed6a70d9ac761e74cbc9356e71` |
| SHA-1 | `357933f7c1bf942ee27eb4ca845401e52ca9fa9d` |
| SHA-256 | `3fb284ca01373624952b39d963d0bd6de76c35bf721170931cbadec93137b638` |
| SHA3-384 | `6dbe8a15d16600ae37a12a3fed46bf91b9cf9482b94efba53334f6c6acb4f5d07484bc8c0f955d7c2783cdf717d0cf88` |
| TLSH | `T123B1FEF1FC30A8347A4D883EBA4916649DC75C3F49A83D04718EAC647B5D65D306EB3A` |
| SSDEEP | `96:vOmBTuNQGDpfszgYsjSbocFDUzjGTinURCt:TTFGDpfszgYsjSbocFD4Aqim` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_3fb284ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fb284ca01373624952b39d963d0bd6de76c35bf721170931cbadec93137b638"
    family = "unknown"
    file_name = "r.sh"
    file_type = "sh"
    first_seen = "2026-12-20 02:08:16"
  condition:
    hash.sha256(0, filesize) == "3fb284ca01373624952b39d963d0bd6de76c35bf721170931cbadec93137b638"
}
```

### Sample 85: `bd588e6666e52406`

| Field | Value |
|---|---|
| SHA-256 | `bd588e6666e52406efe73c37de7318cc08a0dc9fba887a2e944d96dedde5225c` |
| Family label | `Mirai` |
| File name | `main_mpsl` |
| File type | `elf` |
| First seen | `2026-12-20 02:08:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81f75e42ecd9ae9c3b023d15101fe4a1` |
| SHA-1 | `9841265e206086aac960bdf0e5f2d7f6924ad696` |
| SHA-256 | `bd588e6666e52406efe73c37de7318cc08a0dc9fba887a2e944d96dedde5225c` |
| SHA3-384 | `6dc0a060f417a8c8d3c78bce9690d5f27f57bffe3cf8964187ff395a7d1eb4a4cfddb3bf299177e2c53ff0eb69ec7124` |
| TLSH | `T1C8254C06AF845FEBC4AFCD31492EC31700DDE8C796D5663A71F84B8CBA5934A0AD3598` |
| TELFHASH | `t19441bd79cfab7b2822f5cd9c95ea7361695df6454219fda3e320450c218c08f682eb1f` |
| SSDEEP | `24576:OGKWT313oK8t7fkcwloNESS7+78zaaXlPxKJx:iKEuSGLlPx` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_bd588e66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd588e6666e52406efe73c37de7318cc08a0dc9fba887a2e944d96dedde5225c"
    family = "Mirai"
    file_name = "main_mpsl"
    file_type = "elf"
    first_seen = "2026-12-20 02:08:06"
  condition:
    hash.sha256(0, filesize) == "bd588e6666e52406efe73c37de7318cc08a0dc9fba887a2e944d96dedde5225c"
}
```

### Sample 86: `66ab92eec7808cf8`

| Field | Value |
|---|---|
| SHA-256 | `66ab92eec7808cf8fb52b5b5f12acc567b6f474cdaad76f4d9dc9a11e8fa683c` |
| Family label | `Mirai` |
| File name | `main_mips` |
| File type | `elf` |
| First seen | `2026-12-20 02:08:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c15ace412dcba75ebcbbb22d9c1fda6` |
| SHA-1 | `a0fbb9aea2009baf9a7b2d738684475dde580824` |
| SHA-256 | `66ab92eec7808cf8fb52b5b5f12acc567b6f474cdaad76f4d9dc9a11e8fa683c` |
| SHA3-384 | `192c4f38d6a28dc85b3559a19e27cfd3ec444aea6220353900286620dcee52d58848389dde16221813aad9493c7acff6` |
| TLSH | `T159257B227721CF65E354DA7008F3C6524AE520A21AE25096B26CC72C7E61B1E6D5FFFC` |
| TELFHASH | `t19441bd79cfab7b2822f5cd9c95ea7361695df6454219fda3e320450c218c08f682eb1f` |
| SSDEEP | `24576:Le4e+MO6iI44W7GmgjxK5cf8rLn0RXPPxKJx3:Ltt6j44WDgje6PPxY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_66ab92ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66ab92eec7808cf8fb52b5b5f12acc567b6f474cdaad76f4d9dc9a11e8fa683c"
    family = "Mirai"
    file_name = "main_mips"
    file_type = "elf"
    first_seen = "2026-12-20 02:08:03"
  condition:
    hash.sha256(0, filesize) == "66ab92eec7808cf8fb52b5b5f12acc567b6f474cdaad76f4d9dc9a11e8fa683c"
}
```

### Sample 87: `0bc4ea2d64fd065a`

| Field | Value |
|---|---|
| SHA-256 | `0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b` |
| Family label | `Snowlight` |
| File name | `0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:07:04` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `802cc64f1819fb495d50edfa93f993c0` |
| SHA-1 | `ebbe738653dd6bb22d7adf226edb93d822a91e53` |
| SHA-256 | `0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b` |
| SHA3-384 | `69b7073c557e3fa522a4e442d0d9aa7d57062514d4625d1f235c10d320a053c7d76f229d41a472fcee723969a341ba47` |
| TLSH | `T1C2E17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3PJheuhi25Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb/JhAgZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_087_0bc4ea2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b"
    family = "Snowlight"
    file_name = "0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:07:04"
  condition:
    hash.sha256(0, filesize) == "0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b"
}
```

### Sample 88: `47c18f5379c278de`

| Field | Value |
|---|---|
| SHA-256 | `47c18f5379c278de7bf8c765b853a8386e69f5c9a735bf1673bbd0cc7728b76c` |
| Family label | `Mirai` |
| File name | `main_arm5` |
| File type | `elf` |
| First seen | `2026-12-20 02:06:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a7d974bbfa9721138e12cbd4c5c2b18a` |
| SHA-1 | `99d73e0978222eecea074a7c0d543728a85ad2e6` |
| SHA-256 | `47c18f5379c278de7bf8c765b853a8386e69f5c9a735bf1673bbd0cc7728b76c` |
| SHA3-384 | `7747f58cc91861f6ae2f487bd414b6f043c186577599646fce476ce01e9a35a25d94ea1cc3d3354ddbd82d32a213502f` |
| TLSH | `T111052956F8809F62C5D0257AFA5F82B8731347B5C3EB720689199B343BD782F4B3A641` |
| TELFHASH | `t19441bd79cfab7b2822f5cd9c95ea7361695df6454219fda3e320450c218c08f682eb1f` |
| SSDEEP | `24576:izhAbapRVj+UG58BnvJ4NomHN8er7bL618MVsN8B:izIPiv6oymCMVV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_47c18f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47c18f5379c278de7bf8c765b853a8386e69f5c9a735bf1673bbd0cc7728b76c"
    family = "Mirai"
    file_name = "main_arm5"
    file_type = "elf"
    first_seen = "2026-12-20 02:06:05"
  condition:
    hash.sha256(0, filesize) == "47c18f5379c278de7bf8c765b853a8386e69f5c9a735bf1673bbd0cc7728b76c"
}
```

### Sample 89: `4da4e5931af919a7`

| Field | Value |
|---|---|
| SHA-256 | `4da4e5931af919a70b8528147b670830585d7c17af18b81ec7a34b3cbeac34c5` |
| Family label | `VisionBot` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-20 02:05:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1ddfef5ca8d65012193eaaeffddb12f` |
| SHA-1 | `b5e49d6150e600c97a1ed265e2ca490191fa377d` |
| SHA-256 | `4da4e5931af919a70b8528147b670830585d7c17af18b81ec7a34b3cbeac34c5` |
| SHA3-384 | `65daaf0c08adfb64f84e598eb06aff94755778b42d5ae28faef4e40bd88b419b3c93fcedc8c29e0e2e449b6d877254f5` |
| TLSH | `T1AC660797B8D24982C4E43A77B8BE80C433635EB99B8756566D05FE383EBE1D90E34314` |
| TELFHASH | `t199d05e569f2d63ccabc04891084c42295fc03ffc23e0af58ce9d11590e154ca74f9064` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:eajO0yyVfTkfAe7Eu19jB4cjeS5yqVDpRl94mOd+PLAidhaSqUEg5EVe:fjO0P0guvB5XVT4mOSLAidhaSLEVe` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_089_4da4e593
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4da4e5931af919a70b8528147b670830585d7c17af18b81ec7a34b3cbeac34c5"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-20 02:05:31"
  condition:
    hash.sha256(0, filesize) == "4da4e5931af919a70b8528147b670830585d7c17af18b81ec7a34b3cbeac34c5"
}
```

### Sample 90: `8ba9570004c0dac5`

| Field | Value |
|---|---|
| SHA-256 | `8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e` |
| Family label | `unknown` |
| File name | `8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e` |
| File type | `sh` |
| First seen | `2026-12-20 02:05:29` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49a55c6a36f21b556f0c87ea1ef73e18` |
| SHA-1 | `fdcb82e4d69f9672628e5895b009b6343545f5bb` |
| SHA-256 | `8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e` |
| SHA3-384 | `4537fc14c8edb41d0731c7af84dfb317c43be04aab1eaa60aec77a76c84b9e5b28c4ad6657e010ba7df193514531a275` |
| TLSH | `T1B71159A1F1389E30305D8869BC18C67AAB83C73F1B692C81A0E2ED74674E319E304F31` |
| SSDEEP | `12:Bn/olVvEbIt+2cSpv8AS4kC+NZKUbNRs9hj4svnhQlpPND7KK7NY0B:B/o4N2xE4kC+HghjvA76+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_8ba95700
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e"
    family = "unknown"
    file_name = "8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e"
    file_type = "sh"
    first_seen = "2026-12-20 02:05:29"
  condition:
    hash.sha256(0, filesize) == "8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e"
}
```

### Sample 91: `8bd27e4448d5267d`

| Field | Value |
|---|---|
| SHA-256 | `8bd27e4448d5267d18e802d7fcb5367ff449fcc7cdd3463b027f8ad27740fc41` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 02:05:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ae5f4d198523a6bcdd28b8c9adcfcb3` |
| SHA-1 | `06ef66870d6f3462509621ae5d116b85105932b2` |
| SHA-256 | `8bd27e4448d5267d18e802d7fcb5367ff449fcc7cdd3463b027f8ad27740fc41` |
| SHA3-384 | `998312c52bf6f80509a885784f0c11e33fc062d22622541a2e8dc7b113f170f97ad4e787dbf2ad783e470f6fb102f191` |
| TLSH | `T1C4556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSy:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_091_8bd27e44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bd27e4448d5267d18e802d7fcb5367ff449fcc7cdd3463b027f8ad27740fc41"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:05:06"
  condition:
    hash.sha256(0, filesize) == "8bd27e4448d5267d18e802d7fcb5367ff449fcc7cdd3463b027f8ad27740fc41"
}
```

### Sample 92: `e4dbb8c0d0683219`

| Field | Value |
|---|---|
| SHA-256 | `e4dbb8c0d068321961e57af3c9867796529392c8c85b8871c0a0369ebcabb591` |
| Family label | `VisionBot` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-20 02:05:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7df74ad025cd2de688ae3ef3a7e6b03` |
| SHA-1 | `03bfcad4dc29a5decb32a46b15987de684f20d68` |
| SHA-256 | `e4dbb8c0d068321961e57af3c9867796529392c8c85b8871c0a0369ebcabb591` |
| SHA3-384 | `60ab045f30ac25ed553cef1e804d8f182e707ad567059e6db9ead92e4d2df404e3be969bff4b98dda31739c3e95e747f` |
| TLSH | `T12995337785EE0B6B902245F224F71DAE74CB2C1F5149B9F42CA21ED2DBF8126B16C643` |
| TELFHASH | `t1d9a002152848c1e40515f1a944c46a7c5242ee71ecc57c4e04081b83817638b5f3186a` |
| SSDEEP | `49152:TgKSPiLK4UpoXSm0dR/K52hE3mHwTHPPUPTphJs69/:8LALUaXx0dR/aQE3gaHPcbz9/` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_092_e4dbb8c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4dbb8c0d068321961e57af3c9867796529392c8c85b8871c0a0369ebcabb591"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-20 02:05:03"
  condition:
    hash.sha256(0, filesize) == "e4dbb8c0d068321961e57af3c9867796529392c8c85b8871c0a0369ebcabb591"
}
```

### Sample 93: `4524fbcfe684ac18`

| Field | Value |
|---|---|
| SHA-256 | `4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7` |
| Family label | `ConnectWise` |
| File name | `4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7.exe` |
| File type | `exe` |
| First seen | `2026-12-20 02:04:01` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `66b8989ebd289dc1c691af8eddf39f6a` |
| SHA-1 | `300ad7e33c1327995a2e4b6715fa6e91ec392093` |
| SHA-256 | `4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7` |
| SHA3-384 | `dc4a56b10c35a23ca8bce85a42f9660c6f4f081b982c0e8988af352b8056e52bbac6e91e4c3fe47b2dee81f92b5671f3` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T15ED61211B3EA44B5D2BB0A38D87A92659632BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:ZGYfefPST8f9haHTmKqssjyT8f9haET8f9haFT8f9haE:ZJK9hazm9sseK9haEK9haFK9haE` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_093_4524fbcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7"
    family = "ConnectWise"
    file_name = "4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:04:01"
  condition:
    hash.sha256(0, filesize) == "4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7"
}
```

### Sample 94: `80525092375ebff6`

| Field | Value |
|---|---|
| SHA-256 | `80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e` |
| Family label | `unknown` |
| File name | `80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e` |
| File type | `sh` |
| First seen | `2026-12-20 02:03:30` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43be4fb632cc4a020e9dbe6c0879a50b` |
| SHA-1 | `91d9cdf84e0b57db7b1c2a4548b2daf98e37677c` |
| SHA-256 | `80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e` |
| SHA3-384 | `b88dae6934c54619969b2419edbf40719bf5ad53580dbf4a75220c296caf19fdde96478fba087785c62b066e9a3bdd69` |
| TLSH | `T1651159A1F1389D31309D8869B819C57ABB83C73F1B692C81A0F2ED74674E319E200F31` |
| SSDEEP | `12:Ln/olVvEbIt+2cSpv8AS4kC+NZKUbNRs9hj4svnhQlpPND7KK7NY0B:L/o4N2xE4kC+HghjvA76+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_80525092
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
    family = "unknown"
    file_name = "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
    file_type = "sh"
    first_seen = "2026-12-20 02:03:30"
  condition:
    hash.sha256(0, filesize) == "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
}
```

### Sample 95: `7c08d388adc557d2`

| Field | Value |
|---|---|
| SHA-256 | `7c08d388adc557d2b6d27f06bb49636304580df8eb4bb42571df85e045cc62ab` |
| Family label | `unknown` |
| File name | `arm8` |
| File type | `elf` |
| First seen | `2026-12-20 02:03:08` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2a5f056ebe8e1039691d8ee34c3bae3d` |
| SHA-1 | `b1cbf9a99658cde64033b97f24ebd48f0329fb42` |
| SHA-256 | `7c08d388adc557d2b6d27f06bb49636304580df8eb4bb42571df85e045cc62ab` |
| SHA3-384 | `a51bfa9538406524c98e1705bcb45f7e30ebd9f1fa0d835177fdec95cc0bc82436e1b6104b5864c34cb8d46d7a4e3850` |
| TLSH | `T1BFF38E949E1FBD82C2C7E6BDAD5D4FB1303738AC4129E1F20901670DE5E8EE5D8E6422` |
| SSDEEP | `3072:4gbwaDXiASf7eRPK7Djd4TuVlHDE2Y8y0hH9NyCZQz0t2:fb5D/uh46Vlj/40hHDyCZbt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_7c08d388
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c08d388adc557d2b6d27f06bb49636304580df8eb4bb42571df85e045cc62ab"
    family = "unknown"
    file_name = "arm8"
    file_type = "elf"
    first_seen = "2026-12-20 02:03:08"
  condition:
    hash.sha256(0, filesize) == "7c08d388adc557d2b6d27f06bb49636304580df8eb4bb42571df85e045cc62ab"
}
```

### Sample 96: `0a428449eeb7a443`

| Field | Value |
|---|---|
| SHA-256 | `0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538` |
| Family label | `Mirai` |
| File name | `0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538.elf` |
| File type | `elf` |
| First seen | `2026-12-20 02:02:55` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58b42f288dda2df20ccf27ff305bad83` |
| SHA-1 | `5f6fdfd723e0b0ba3f78bb2da0b5f863907114f6` |
| SHA-256 | `0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538` |
| SHA3-384 | `ca725ae0ef1f0deead876b971433d81abe6f1ec84159d8a064e4f2ed114962206f46c4a1bd5545ef361605bc7f593eda` |
| TLSH | `T12EF14256BAEBCD73CCAD233A07678714337588D2AB43AB13611C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DteWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/764OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_0a428449
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538"
    family = "Mirai"
    file_name = "0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:55"
  condition:
    hash.sha256(0, filesize) == "0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538"
}
```

### Sample 97: `0f3b34afaa39ab61`

| Field | Value |
|---|---|
| SHA-256 | `0f3b34afaa39ab616fa02f07ded3c5e2906971aaa555fb320a55a2e0b403e380` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-20 02:02:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `977cd5a47718f6e99b9dc5b102e35aef` |
| SHA-1 | `da473bf304fad68047ea386951c5d8830b34e3ab` |
| SHA-256 | `0f3b34afaa39ab616fa02f07ded3c5e2906971aaa555fb320a55a2e0b403e380` |
| SHA3-384 | `8d49a96221ac05f84783c9e51f2f8576f6ba63c8e5b49524f0a69be2ca81958e301c2e222d85d2454004f3ecd5912404` |
| TLSH | `T1CB660897B9D24992C4E43677B8BE81C433631EB98B8B53566D05FE383ABE1D90E34314` |
| TELFHASH | `t1c3d05e478f4c63dca7d254a0844c42289ec53efc4250bb988e5d62890e0aac63097050` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:XkJwnxT14HK3KPCOvysZCA2r2r2y0/sJfxFgbYd/EH:0JlHIKPCOvysCA2r2r2v/sJfxFgQcH` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_097_0f3b34af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f3b34afaa39ab616fa02f07ded3c5e2906971aaa555fb320a55a2e0b403e380"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:30"
  condition:
    hash.sha256(0, filesize) == "0f3b34afaa39ab616fa02f07ded3c5e2906971aaa555fb320a55a2e0b403e380"
}
```

### Sample 98: `944de8ee86aee505`

| Field | Value |
|---|---|
| SHA-256 | `944de8ee86aee5055270ec08c0628bf073f6c98862840ec71f91612b7edafed0` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-20 02:02:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `607e4c872d7d15fc219b83a8856fa865` |
| SHA-1 | `cf2404b4e552d69ca174916f817601d6219d2824` |
| SHA-256 | `944de8ee86aee5055270ec08c0628bf073f6c98862840ec71f91612b7edafed0` |
| SHA3-384 | `16872e47d7fc6070d2ba222d28880557730498198ac192b9b86840f10ddcc0c29ab5f9cf6d24ea6221a7a02e3aecb53c` |
| TLSH | `T19E556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSL:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_098_944de8ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "944de8ee86aee5055270ec08c0628bf073f6c98862840ec71f91612b7edafed0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:15"
  condition:
    hash.sha256(0, filesize) == "944de8ee86aee5055270ec08c0628bf073f6c98862840ec71f91612b7edafed0"
}
```

### Sample 99: `91a3d2c6ca9070f3`

| Field | Value |
|---|---|
| SHA-256 | `91a3d2c6ca9070f30d95e3f61fefd218c3da5d6e73defd1929723cf31ca0460b` |
| Family label | `VisionBot` |
| File name | `l11` |
| File type | `elf` |
| First seen | `2026-12-20 02:02:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2d2dd1d3efaf7f8961953c96442e272` |
| SHA-1 | `369bafc69105e86a1459e70579971d304bd78c8b` |
| SHA-256 | `91a3d2c6ca9070f30d95e3f61fefd218c3da5d6e73defd1929723cf31ca0460b` |
| SHA3-384 | `24090bc345a902cde83c8ffb7182526cbd305f205826cf3f02036b9f4362fb41a60ad101ae2520ff5c5138cb47722882` |
| TLSH | `T1E9665C81FB08A126D94B0A3288730F74B3516D42D1E4C96F9709F76F45B2AF6698FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:h9dN3zchTUkh5TtJYzWtTRCtAPd2a5IP0duGFnpcCRGudayu3apHHEt5E0:3zcxUkhNnYyt91GPaB9j7pnEjE0` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_099_91a3d2c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91a3d2c6ca9070f30d95e3f61fefd218c3da5d6e73defd1929723cf31ca0460b"
    family = "VisionBot"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:13"
  condition:
    hash.sha256(0, filesize) == "91a3d2c6ca9070f30d95e3f61fefd218c3da5d6e73defd1929723cf31ca0460b"
}
```

### Sample 100: `4d5c16f200038f61`

| Field | Value |
|---|---|
| SHA-256 | `4d5c16f200038f613a9e8df99df6f6f64f3e00b805e0cea507157e7cb2cab469` |
| Family label | `VisionBot` |
| File name | `13` |
| File type | `elf` |
| First seen | `2026-12-20 02:02:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `548afa26ade59f32ece868d1c699dffd` |
| SHA-1 | `5a44ef905598369566a324590d38db397c27fe10` |
| SHA-256 | `4d5c16f200038f613a9e8df99df6f6f64f3e00b805e0cea507157e7cb2cab469` |
| SHA3-384 | `f0c7af2994661dbec1236dfab87b6f6dda125552f3b41c152d62947d15e601fd48134652bd16760dd0fc719fb02f1c3f` |
| TLSH | `T1DC76F8C1E991D28AC63D6D31EFE6EFDCD22B2E315D885A4AC9C8F77E1CB214480B5560` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:1hAaUUkEY4Y1JAx56Y3NR/5+eUroTZ0NWoHxC30EBmjvgMnKwu9OilHHDt5E1:1hAaUUkEYt/AKsVZwxnNAnDjE1` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_100_4d5c16f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d5c16f200038f613a9e8df99df6f6f64f3e00b805e0cea507157e7cb2cab469"
    family = "VisionBot"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:10"
  condition:
    hash.sha256(0, filesize) == "4d5c16f200038f613a9e8df99df6f6f64f3e00b805e0cea507157e7cb2cab469"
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
 * Generated: 2026-12-20T05:16:46.162801+00:00
 */

rule MalwareBazaar_unknown_001_9d5ded89
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d5ded8952e0a330128a38777963a6257be31bbf5ee5f2bf8e6cba858435296a"
    family = "unknown"
    file_name = "embedded_payload.bin"
    file_type = "exe"
    first_seen = "2026-12-20 05:15:24"
  condition:
    hash.sha256(0, filesize) == "9d5ded8952e0a330128a38777963a6257be31bbf5ee5f2bf8e6cba858435296a"
}

rule MalwareBazaar_unknown_002_f95044f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 05:12:05"
  condition:
    hash.sha256(0, filesize) == "f95044f96bb35ed30fbf1f42a2ba0e70fc5a5153bd26e122244714ebc673567f"
}

rule MalwareBazaar_unknown_003_894c3494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "894c349484b38243a73a9b487856e6ff7b1b23e47471eccd7db6583351f38da8"
    family = "unknown"
    file_name = "libcurl.dll"
    file_type = "exe"
    first_seen = "2026-12-20 05:10:04"
  condition:
    hash.sha256(0, filesize) == "894c349484b38243a73a9b487856e6ff7b1b23e47471eccd7db6583351f38da8"
}

rule MalwareBazaar_Hajime_004_aa4498c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae"
    family = "Hajime"
    file_name = "aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae"
    file_type = "elf"
    first_seen = "2026-12-20 05:00:30"
  condition:
    hash.sha256(0, filesize) == "aa4498c74ed309926655261dcbf6f0e230a4165e0e4f869d989d2d45c37582ae"
}

rule MalwareBazaar_VisionBot_005_cdc4802d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdc4802d277b6e4b25a9638794ebc9b8d01131a0b3a9051311fc255929c86aad"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-20 04:50:22"
  condition:
    hash.sha256(0, filesize) == "cdc4802d277b6e4b25a9638794ebc9b8d01131a0b3a9051311fc255929c86aad"
}

rule MalwareBazaar_VisionBot_006_cd1c2eb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd1c2eb54307aa62f32f7c2231f391ce9cf8995eb4c0cb1576d37175e96c2d37"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-20 04:50:04"
  condition:
    hash.sha256(0, filesize) == "cd1c2eb54307aa62f32f7c2231f391ce9cf8995eb4c0cb1576d37175e96c2d37"
}

rule MalwareBazaar_unknown_007_b1eef5c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1eef5c9efe8e1c1b58b219d90dc47867227ecdd6f86a402afda1cd2131df55c"
    family = "unknown"
    file_name = "RuneWild.jar"
    file_type = "jar"
    first_seen = "2026-12-20 04:29:55"
  condition:
    hash.sha256(0, filesize) == "b1eef5c9efe8e1c1b58b219d90dc47867227ecdd6f86a402afda1cd2131df55c"
}

rule MalwareBazaar_unknown_008_82076863
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82076863b67b92b29cc2a03397c102cb9afcd0bbd2f41c85425474f328130242"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 04:24:04"
  condition:
    hash.sha256(0, filesize) == "82076863b67b92b29cc2a03397c102cb9afcd0bbd2f41c85425474f328130242"
}

rule MalwareBazaar_Mirai_009_c9d463ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022"
    family = "Mirai"
    file_name = "bot.i386"
    file_type = "elf"
    first_seen = "2026-12-20 04:12:45"
  condition:
    hash.sha256(0, filesize) == "c9d463effee0a9b5fbdbf30d4225df4ff6d99f452dbf15ab5f699234c742b022"
}

rule MalwareBazaar_Prometei_010_cd58cc0e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49"
    family = "Prometei"
    file_name = "cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49"
    file_type = "elf"
    first_seen = "2026-12-20 03:46:23"
  condition:
    hash.sha256(0, filesize) == "cd58cc0e426e9b15077605c3c7e5df951aeb0ed304851b1d982aef88f3236f49"
}

rule MalwareBazaar_unknown_011_c3873e53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba"
    family = "unknown"
    file_name = "c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba"
    file_type = "sh"
    first_seen = "2026-12-20 03:46:15"
  condition:
    hash.sha256(0, filesize) == "c3873e53973fdd4a4b2270f579500d4b5c9d1bc6341cc9087f4c8bad4b4079ba"
}

rule MalwareBazaar_unknown_012_7757a014
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491"
    family = "unknown"
    file_name = "7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491"
    file_type = "sh"
    first_seen = "2026-12-20 03:46:09"
  condition:
    hash.sha256(0, filesize) == "7757a014cc9f513fb82b40c099979d6548a3c984330de5c97a879bb6b71c9491"
}

rule MalwareBazaar_unknown_013_6d43a85a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69"
    family = "unknown"
    file_name = "6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69"
    file_type = "sh"
    first_seen = "2026-12-20 03:46:03"
  condition:
    hash.sha256(0, filesize) == "6d43a85a348801ca31b3ae0be405fe4a284a0fa2ddb6b10da719fc9890c0ac69"
}

rule MalwareBazaar_unknown_014_89ad7f71
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb"
    family = "unknown"
    file_name = "89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:56"
  condition:
    hash.sha256(0, filesize) == "89ad7f7136237701eeac881ddb8245646d9ad2466c0d884ee3c2c6d4af1e0fdb"
}

rule MalwareBazaar_unknown_015_b63de326
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce"
    family = "unknown"
    file_name = "b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:49"
  condition:
    hash.sha256(0, filesize) == "b63de32617c0f8d6f7421717ccfda6252e95976391c9e63c0c521be23e530cce"
}

rule MalwareBazaar_unknown_016_cd815bec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08"
    family = "unknown"
    file_name = "cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:42"
  condition:
    hash.sha256(0, filesize) == "cd815becc8e10d67f856dab9203114b6b97f3a1f28ee2e88fe5e2b34dcee4a08"
}

rule MalwareBazaar_unknown_017_59d26085
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b"
    family = "unknown"
    file_name = "59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b"
    file_type = "sh"
    first_seen = "2026-12-20 03:45:35"
  condition:
    hash.sha256(0, filesize) == "59d260852c5438151f0374cac29814af9f205b2239465d8bd0d93cc82b387b1b"
}

rule MalwareBazaar_VisionBot_018_b05f9a44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b05f9a443cf274b256b00a0ce9916e1a0ee1d5e37e55d1a4eede8784788d0142"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-20 03:44:18"
  condition:
    hash.sha256(0, filesize) == "b05f9a443cf274b256b00a0ce9916e1a0ee1d5e37e55d1a4eede8784788d0142"
}

rule MalwareBazaar_unknown_019_f57407dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f57407dd0f4851712f7769d8262c5f4ed9bca69e52f04978192108012cce828a"
    family = "unknown"
    file_name = "3.hta"
    file_type = "hta"
    first_seen = "2026-12-20 03:44:06"
  condition:
    hash.sha256(0, filesize) == "f57407dd0f4851712f7769d8262c5f4ed9bca69e52f04978192108012cce828a"
}

rule MalwareBazaar_VisionBot_020_e405ff79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e405ff79d4b6bda9a92cf312aff762feb8a4aabe9d5f9b2ebbfdc099749f6362"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-20 03:44:04"
  condition:
    hash.sha256(0, filesize) == "e405ff79d4b6bda9a92cf312aff762feb8a4aabe9d5f9b2ebbfdc099749f6362"
}

rule MalwareBazaar_unknown_021_472f9296
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "472f92967d0976aad5985a42588b03f9bf2c69a095e33cac92220064023c9ef7"
    family = "unknown"
    file_name = "FOhPeIUnrvs4.apk"
    file_type = "apk"
    first_seen = "2026-12-20 03:33:22"
  condition:
    hash.sha256(0, filesize) == "472f92967d0976aad5985a42588b03f9bf2c69a095e33cac92220064023c9ef7"
}

rule MalwareBazaar_unknown_022_fed1ed99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef"
    family = "unknown"
    file_name = "fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef"
    file_type = "sh"
    first_seen = "2026-12-20 03:26:00"
  condition:
    hash.sha256(0, filesize) == "fed1ed994078ac3eebf3720028909c2df78db8a1668515d0a20cc6a7211936ef"
}

rule MalwareBazaar_unknown_023_5b1c9b0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086"
    family = "unknown"
    file_name = "5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086"
    file_type = "sh"
    first_seen = "2026-12-20 03:25:53"
  condition:
    hash.sha256(0, filesize) == "5b1c9b0ded3bcb504eb3ed3a788a9e38c2d29875bbfe74cf1d8125fc8595b086"
}

rule MalwareBazaar_unknown_024_9cd2371c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da"
    family = "unknown"
    file_name = "9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:47"
  condition:
    hash.sha256(0, filesize) == "9cd2371c68645f728b433ad9c1796fe2ff53ed52dbe7be478c13c053219f93da"
}

rule MalwareBazaar_unknown_025_ebd395bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b"
    family = "unknown"
    file_name = "ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:38"
  condition:
    hash.sha256(0, filesize) == "ebd395bdc107aff307c87d56d0d025f06f045e4e4a1973821a9e49f1b7d8eb6b"
}

rule MalwareBazaar_unknown_026_155e0951
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166"
    family = "unknown"
    file_name = "155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:29"
  condition:
    hash.sha256(0, filesize) == "155e0951ce1e77e27cf6cfa82cd94b19ad0da989e4996a0cf19a9047a5f8e166"
}

rule MalwareBazaar_unknown_027_8271488c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62"
    family = "unknown"
    file_name = "8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62"
    file_type = "elf"
    first_seen = "2026-12-20 03:25:19"
  condition:
    hash.sha256(0, filesize) == "8271488c3c2b0cf98d680a4b898f03c09abe2a662609c8f337236077c5b13a62"
}

rule MalwareBazaar_unknown_028_d7547257
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7547257f4741d0c9fe2b08c618e9003ac4f479c83e2c3f519452953f9855aa9"
    family = "unknown"
    file_name = "fleetd-mipsle"
    file_type = "elf"
    first_seen = "2026-12-20 03:19:57"
  condition:
    hash.sha256(0, filesize) == "d7547257f4741d0c9fe2b08c618e9003ac4f479c83e2c3f519452953f9855aa9"
}

rule MalwareBazaar_unknown_029_16775152
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16775152f6cdd79e740cfc2c56a4e10c547759de0271dbe3f5528f070de6c2b4"
    family = "unknown"
    file_name = "fleetd-mipsle"
    file_type = "elf"
    first_seen = "2026-12-20 03:19:49"
  condition:
    hash.sha256(0, filesize) == "16775152f6cdd79e740cfc2c56a4e10c547759de0271dbe3f5528f070de6c2b4"
}

rule MalwareBazaar_unknown_030_af9a331b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af9a331bffb24eae1fa78813dff6a0995e159c1feee44cc86cd5553a2e1d13d7"
    family = "unknown"
    file_name = "fleetd-mips"
    file_type = "elf"
    first_seen = "2026-12-20 03:19:42"
  condition:
    hash.sha256(0, filesize) == "af9a331bffb24eae1fa78813dff6a0995e159c1feee44cc86cd5553a2e1d13d7"
}

rule MalwareBazaar_unknown_031_6a67be6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a67be6f4dbecb4ba163b8cb69be433550f46bd71a4ba6536b4d76ce42bf4df7"
    family = "unknown"
    file_name = "newps1_041226_stage2.js"
    file_type = "js"
    first_seen = "2026-12-20 03:19:35"
  condition:
    hash.sha256(0, filesize) == "6a67be6f4dbecb4ba163b8cb69be433550f46bd71a4ba6536b4d76ce42bf4df7"
}

rule MalwareBazaar_unknown_032_c27d5654
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c27d565435f9c211f392362942a47c6b697cce6675c57eef13e4f501cbd77bc6"
    family = "unknown"
    file_name = "PS1_081226_stage2.js"
    file_type = "js"
    first_seen = "2026-12-20 03:19:29"
  condition:
    hash.sha256(0, filesize) == "c27d565435f9c211f392362942a47c6b697cce6675c57eef13e4f501cbd77bc6"
}

rule MalwareBazaar_unknown_033_fe44031e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe44031ed570c6819bbd90b37e13003f7715c5f20f35707f6e3687625b1f84ed"
    family = "unknown"
    file_name = "newps1_041226.ps1"
    file_type = "ps1"
    first_seen = "2026-12-20 03:19:23"
  condition:
    hash.sha256(0, filesize) == "fe44031ed570c6819bbd90b37e13003f7715c5f20f35707f6e3687625b1f84ed"
}

rule MalwareBazaar_unknown_034_ab68d593
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab68d593a41632be8eb739ffe944653bdf3f5d17757cea9abc5dc37c4d651cd3"
    family = "unknown"
    file_name = "PS1_081226.ps1"
    file_type = "ps1"
    first_seen = "2026-12-20 03:19:18"
  condition:
    hash.sha256(0, filesize) == "ab68d593a41632be8eb739ffe944653bdf3f5d17757cea9abc5dc37c4d651cd3"
}

rule MalwareBazaar_unknown_035_bdbf5d05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd"
    family = "unknown"
    file_name = "psk7.ps1"
    file_type = "ps1"
    first_seen = "2026-12-20 03:19:12"
  condition:
    hash.sha256(0, filesize) == "bdbf5d05c9b2b1778874725a3d0d81c6b88a6ed232f99243cbfedb6c8fc79fbd"
}

rule MalwareBazaar_Prometei_036_b271e101
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b271e10132710b750491e2504b2cd5c75ab90ce3633d254e774864d9ec07679d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 03:12:03"
  condition:
    hash.sha256(0, filesize) == "b271e10132710b750491e2504b2cd5c75ab90ce3633d254e774864d9ec07679d"
}

rule MalwareBazaar_WannaCry_037_54418267
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958"
    family = "WannaCry"
    file_name = "f30a8fd3a06e90cb5029d77c8ba230d7"
    file_type = "dll"
    first_seen = "2026-12-20 03:09:43"
  condition:
    hash.sha256(0, filesize) == "54418267547c0e48959569e7e6c994e10572a762a1878981e90b6199ffbc3958"
}

rule MalwareBazaar_unknown_038_07abc3ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07abc3ee5584e9dabc5f4b1b78f4a8a4534c708be777c5decd9e050a6e8f0493"
    family = "unknown"
    file_name = "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
    file_type = "elf"
    first_seen = "2026-12-20 03:09:27"
  condition:
    hash.sha256(0, filesize) == "07abc3ee5584e9dabc5f4b1b78f4a8a4534c708be777c5decd9e050a6e8f0493"
}

rule MalwareBazaar_unknown_039_bb9afffc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be"
    family = "unknown"
    file_name = "bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be"
    file_type = "elf"
    first_seen = "2026-12-20 03:09:12"
  condition:
    hash.sha256(0, filesize) == "bb9afffcaa91dd1aeb33523c1250d866029df4a758f7c0f8cfeec7cc52b982be"
}

rule MalwareBazaar_unknown_040_812b0a2a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4"
    family = "unknown"
    file_name = "812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4"
    file_type = "elf"
    first_seen = "2026-12-20 03:09:06"
  condition:
    hash.sha256(0, filesize) == "812b0a2a1c239f89220f25b5d03104ae2c8d3a09a839bf645f0991d92d5261d4"
}

rule MalwareBazaar_unknown_041_ac177eac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4"
    family = "unknown"
    file_name = "ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:59"
  condition:
    hash.sha256(0, filesize) == "ac177eac8bcb038e692f2cbec62f82e759585bd656a7efc09e895203bb05c2a4"
}

rule MalwareBazaar_unknown_042_73814d7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e"
    family = "unknown"
    file_name = "73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:53"
  condition:
    hash.sha256(0, filesize) == "73814d7e747df44163eb2b7f65dfa2813f5b09fecde6f1b7ac1ad31fd92a6f6e"
}

rule MalwareBazaar_unknown_043_c71b8ab5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578"
    family = "unknown"
    file_name = "c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:47"
  condition:
    hash.sha256(0, filesize) == "c71b8ab5dbbd4dc2fdaaf188c1e2289a9ecf52bc1e1eeac0ef1a6f20ced0a578"
}

rule MalwareBazaar_unknown_044_a00c3a5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6"
    family = "unknown"
    file_name = "a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:40"
  condition:
    hash.sha256(0, filesize) == "a00c3a5b0dc2d106af18d01794af28793b779157eea9162076de194f832265f6"
}

rule MalwareBazaar_unknown_045_8677097c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
    family = "unknown"
    file_name = "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:34"
  condition:
    hash.sha256(0, filesize) == "8677097c08e002e7dd7c48e87bb3e4392ee99cb091d09f14724b5585ecdcdc1c"
}

rule MalwareBazaar_unknown_046_428ca554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac"
    family = "unknown"
    file_name = "428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:27"
  condition:
    hash.sha256(0, filesize) == "428ca554480ecc0366714ca5bfeea53b18b5a7dec21eef330332bcaf031c93ac"
}

rule MalwareBazaar_unknown_047_33a8887c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
    family = "unknown"
    file_name = "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:21"
  condition:
    hash.sha256(0, filesize) == "33a8887c3273f1530d5de815e62a16f2b472417b28f12cd6fa8f1775a81b8b8a"
}

rule MalwareBazaar_unknown_048_f612b11d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799"
    family = "unknown"
    file_name = "f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:15"
  condition:
    hash.sha256(0, filesize) == "f612b11d19b06b3aa1c61d2eb76e4a9f1837a6aa33857c2fb4ccf9f9e0eae799"
}

rule MalwareBazaar_unknown_049_5a708015
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d"
    family = "unknown"
    file_name = "5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:08"
  condition:
    hash.sha256(0, filesize) == "5a7080150290ce31f2d2e58157483befa2fbd82413f74512e817643417ad014d"
}

rule MalwareBazaar_unknown_050_4d72ab61
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754"
    family = "unknown"
    file_name = "4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754"
    file_type = "elf"
    first_seen = "2026-12-20 03:08:02"
  condition:
    hash.sha256(0, filesize) == "4d72ab61a3351a2b9cc7cf6af37168fc58c0858f77910b04825b8abd7abc5754"
}

rule MalwareBazaar_unknown_051_46547abb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f"
    family = "unknown"
    file_name = "46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:55"
  condition:
    hash.sha256(0, filesize) == "46547abbc09af3a30adc803babd05f768bc6a5c9188b97e26de0cecfcad9d05f"
}

rule MalwareBazaar_unknown_052_185ba7d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66"
    family = "unknown"
    file_name = "185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:49"
  condition:
    hash.sha256(0, filesize) == "185ba7d95dee4c5ab999b738895ca950e47aa1dc818bf9d95f2ebe3023adbb66"
}

rule MalwareBazaar_unknown_053_deef56ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2"
    family = "unknown"
    file_name = "deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:43"
  condition:
    hash.sha256(0, filesize) == "deef56ff54fa8a89f5122f98efdce3c9d04f19df3dcd462e5b643d1d4e5540a2"
}

rule MalwareBazaar_unknown_054_3b00091c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54"
    family = "unknown"
    file_name = "3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54"
    file_type = "elf"
    first_seen = "2026-12-20 03:07:36"
  condition:
    hash.sha256(0, filesize) == "3b00091cef2997731e93793c4013748f7a800ff26517d13a79c69be4018b3f54"
}

rule MalwareBazaar_unknown_055_75038d32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6"
    family = "unknown"
    file_name = "75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6"
    file_type = "exe"
    first_seen = "2026-12-20 03:00:59"
  condition:
    hash.sha256(0, filesize) == "75038d32f7a4e1db5d5b8099b5f947b4d3f4a9efe3f83c24083a07873aab72f6"
}

rule MalwareBazaar_Mirai_056_3bc4b754
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8"
    family = "Mirai"
    file_name = "3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8"
    file_type = "elf"
    first_seen = "2026-12-20 03:00:38"
  condition:
    hash.sha256(0, filesize) == "3bc4b754aaec08e198d92966cbd0ded435ca3a140113d6672eca7725553c5ff8"
}

rule MalwareBazaar_unknown_057_bd7b70d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db"
    family = "unknown"
    file_name = "bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db"
    file_type = "elf"
    first_seen = "2026-12-20 03:00:14"
  condition:
    hash.sha256(0, filesize) == "bd7b70d4e008d6430d36977faec4f1d30f2446ad891d10fd59366e2eb008c4db"
}

rule MalwareBazaar_unknown_058_50439334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef"
    family = "unknown"
    file_name = "504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef"
    file_type = "elf"
    first_seen = "2026-12-20 03:00:09"
  condition:
    hash.sha256(0, filesize) == "504393347593eb0b0eb68efbddd76539a6c499a308189a60fd262cdc667e16ef"
}

rule MalwareBazaar_unknown_059_3241bed6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d"
    family = "unknown"
    file_name = "3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d"
    file_type = "sh"
    first_seen = "2026-12-20 02:57:21"
  condition:
    hash.sha256(0, filesize) == "3241bed66b2b4af878be399a1697f64d55ed69694f17274923e9407c88e1d12d"
}

rule MalwareBazaar_Snowlight_060_c6b91ff4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57"
    family = "Snowlight"
    file_name = "c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:55:51"
  condition:
    hash.sha256(0, filesize) == "c6b91ff4ffa47fbbfbb077e2834f6494eef88ae61cc713e38a5e1507db737d57"
}

rule MalwareBazaar_unknown_061_5cc14bb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105"
    family = "unknown"
    file_name = "5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:50:51"
  condition:
    hash.sha256(0, filesize) == "5cc14bb5deca52988863191712fdb5400b5d60ff48e8ae2e54d7b22ec9f96105"
}

rule MalwareBazaar_unknown_062_d7092e31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7092e31895c4a0b89a8090c88f6afe5c276ad8faff8e15402f9bf8a56134e73"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:50:05"
  condition:
    hash.sha256(0, filesize) == "d7092e31895c4a0b89a8090c88f6afe5c276ad8faff8e15402f9bf8a56134e73"
}

rule MalwareBazaar_unknown_063_01b1531b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf"
    family = "unknown"
    file_name = "01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:48:29"
  condition:
    hash.sha256(0, filesize) == "01b1531b950efc6569e04e38dbc83b10b254ae2f8e976a8241f14f2db52efadf"
}

rule MalwareBazaar_ConnectWise_064_0eedb402
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f"
    family = "ConnectWise"
    file_name = "0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:47:29"
  condition:
    hash.sha256(0, filesize) == "0eedb4028f039ab831c8d11c99471d853b1472dd7b01e5f188735aeb9859804f"
}

rule MalwareBazaar_unknown_065_ca668fc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920"
    family = "unknown"
    file_name = "ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:42:15"
  condition:
    hash.sha256(0, filesize) == "ca668fc558181561250052d9588aae860d82a5e6fd354d0efa3ce375fe539920"
}

rule MalwareBazaar_Snowlight_066_935a8b2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6"
    family = "Snowlight"
    file_name = "935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:36:12"
  condition:
    hash.sha256(0, filesize) == "935a8b2f963b83095096e76ba2199980ca9c121689fa39783e2cb470244260c6"
}

rule MalwareBazaar_Snowlight_067_276c45bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567"
    family = "Snowlight"
    file_name = "276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:36:08"
  condition:
    hash.sha256(0, filesize) == "276c45bcf2d67e4683b57f23f9f9931004df652a3f09ac776964998680b87567"
}

rule MalwareBazaar_Snowlight_068_a2dae16f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53"
    family = "Snowlight"
    file_name = "a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:33:14"
  condition:
    hash.sha256(0, filesize) == "a2dae16f8e73915e12f8512c76e34ef4acf751b0f2f338a1581d807ee6238e53"
}

rule MalwareBazaar_Snowlight_069_1bb9ef66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d"
    family = "Snowlight"
    file_name = "1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:31:07"
  condition:
    hash.sha256(0, filesize) == "1bb9ef6619662b8b85414dce317b2407a0ad04d7985cad459a915fbd16484a6d"
}

rule MalwareBazaar_Mirai_070_f46505ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934"
    family = "Mirai"
    file_name = "f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:28:14"
  condition:
    hash.sha256(0, filesize) == "f46505adca048eeec2f065b887a0b1f20a49ed4e5b491f40fa2fff9e3a5b7934"
}

rule MalwareBazaar_VisionBot_071_235df301
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "235df301d42aee173eebc66af20169bda36739f1e627f7c931aa366b74326cf0"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-20 02:27:18"
  condition:
    hash.sha256(0, filesize) == "235df301d42aee173eebc66af20169bda36739f1e627f7c931aa366b74326cf0"
}

rule MalwareBazaar_VisionBot_072_36ca147f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36ca147f3c582ebc7fcf7e11aae319f06c8fcaf83d81bc19817b72b65b1f1b1e"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-20 02:27:03"
  condition:
    hash.sha256(0, filesize) == "36ca147f3c582ebc7fcf7e11aae319f06c8fcaf83d81bc19817b72b65b1f1b1e"
}

rule MalwareBazaar_Snowlight_073_63ae2ea3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e"
    family = "Snowlight"
    file_name = "63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:23:11"
  condition:
    hash.sha256(0, filesize) == "63ae2ea302eff0ec840cf4940e2b5746e117757fb04a835d22045a73d093fa8e"
}

rule MalwareBazaar_Mirai_074_46724bac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46"
    family = "Mirai"
    file_name = "46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:23:07"
  condition:
    hash.sha256(0, filesize) == "46724bac331d65dba09b14968c4870900f965006987cb0ecf37241735ef29b46"
}

rule MalwareBazaar_Prometei_075_984cf2ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "984cf2adfbbdbc47879a74d000b4e858e44fd29ffd4c612d3cf8ffa0f6519906"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:15:06"
  condition:
    hash.sha256(0, filesize) == "984cf2adfbbdbc47879a74d000b4e858e44fd29ffd4c612d3cf8ffa0f6519906"
}

rule MalwareBazaar_VisionBot_076_858d6b3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "858d6b3a5272ed15a7a4fec6ef6b093341d9ec20617b841c157685a3cae5d051"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:27"
  condition:
    hash.sha256(0, filesize) == "858d6b3a5272ed15a7a4fec6ef6b093341d9ec20617b841c157685a3cae5d051"
}

rule MalwareBazaar_VisionBot_077_cbdd9b6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbdd9b6b1d29f65638b9c2ed7907296ca8da4f1b1786161d816842f2054dd09f"
    family = "VisionBot"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:10"
  condition:
    hash.sha256(0, filesize) == "cbdd9b6b1d29f65638b9c2ed7907296ca8da4f1b1786161d816842f2054dd09f"
}

rule MalwareBazaar_VisionBot_078_7f918774
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f9187740a8d36aaf166f2905e73237fd481f75945ac94967802f738222e4d84"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:07"
  condition:
    hash.sha256(0, filesize) == "7f9187740a8d36aaf166f2905e73237fd481f75945ac94967802f738222e4d84"
}

rule MalwareBazaar_VisionBot_079_d416ade6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d416ade664f91972455d8eb2e73bd48946226279f6c12eb7f76fd01bb25816ef"
    family = "VisionBot"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-20 02:14:04"
  condition:
    hash.sha256(0, filesize) == "d416ade664f91972455d8eb2e73bd48946226279f6c12eb7f76fd01bb25816ef"
}

rule MalwareBazaar_VisionBot_080_69e92314
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69e923141bd04b5e6694733c6ba915ef894217a61174ac03c2f3a50fecba95e3"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-20 02:12:05"
  condition:
    hash.sha256(0, filesize) == "69e923141bd04b5e6694733c6ba915ef894217a61174ac03c2f3a50fecba95e3"
}

rule MalwareBazaar_VisionBot_081_14f85a5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14f85a5f06e25820098693c5f51266f9388d54ac3d1a4109395a37bb5e04645e"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-20 02:11:23"
  condition:
    hash.sha256(0, filesize) == "14f85a5f06e25820098693c5f51266f9388d54ac3d1a4109395a37bb5e04645e"
}

rule MalwareBazaar_unknown_082_2b92b0e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b"
    family = "unknown"
    file_name = "2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:11:20"
  condition:
    hash.sha256(0, filesize) == "2b92b0e0f50c229bd5bc67a124f937ec090fdb41afe90770a9d6353e1a31746b"
}

rule MalwareBazaar_VisionBot_083_ba48deb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba48deb4ae01737b4d2dba75acf3b253c443d9f93a9923c48653f933f91a426a"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-20 02:11:04"
  condition:
    hash.sha256(0, filesize) == "ba48deb4ae01737b4d2dba75acf3b253c443d9f93a9923c48653f933f91a426a"
}

rule MalwareBazaar_unknown_084_3fb284ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fb284ca01373624952b39d963d0bd6de76c35bf721170931cbadec93137b638"
    family = "unknown"
    file_name = "r.sh"
    file_type = "sh"
    first_seen = "2026-12-20 02:08:16"
  condition:
    hash.sha256(0, filesize) == "3fb284ca01373624952b39d963d0bd6de76c35bf721170931cbadec93137b638"
}

rule MalwareBazaar_Mirai_085_bd588e66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd588e6666e52406efe73c37de7318cc08a0dc9fba887a2e944d96dedde5225c"
    family = "Mirai"
    file_name = "main_mpsl"
    file_type = "elf"
    first_seen = "2026-12-20 02:08:06"
  condition:
    hash.sha256(0, filesize) == "bd588e6666e52406efe73c37de7318cc08a0dc9fba887a2e944d96dedde5225c"
}

rule MalwareBazaar_Mirai_086_66ab92ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66ab92eec7808cf8fb52b5b5f12acc567b6f474cdaad76f4d9dc9a11e8fa683c"
    family = "Mirai"
    file_name = "main_mips"
    file_type = "elf"
    first_seen = "2026-12-20 02:08:03"
  condition:
    hash.sha256(0, filesize) == "66ab92eec7808cf8fb52b5b5f12acc567b6f474cdaad76f4d9dc9a11e8fa683c"
}

rule MalwareBazaar_Snowlight_087_0bc4ea2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b"
    family = "Snowlight"
    file_name = "0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:07:04"
  condition:
    hash.sha256(0, filesize) == "0bc4ea2d64fd065ab54dba8266fb8c70a77171e7dcf5a23ba5fdf754f81fcd8b"
}

rule MalwareBazaar_Mirai_088_47c18f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47c18f5379c278de7bf8c765b853a8386e69f5c9a735bf1673bbd0cc7728b76c"
    family = "Mirai"
    file_name = "main_arm5"
    file_type = "elf"
    first_seen = "2026-12-20 02:06:05"
  condition:
    hash.sha256(0, filesize) == "47c18f5379c278de7bf8c765b853a8386e69f5c9a735bf1673bbd0cc7728b76c"
}

rule MalwareBazaar_VisionBot_089_4da4e593
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4da4e5931af919a70b8528147b670830585d7c17af18b81ec7a34b3cbeac34c5"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-20 02:05:31"
  condition:
    hash.sha256(0, filesize) == "4da4e5931af919a70b8528147b670830585d7c17af18b81ec7a34b3cbeac34c5"
}

rule MalwareBazaar_unknown_090_8ba95700
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e"
    family = "unknown"
    file_name = "8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e"
    file_type = "sh"
    first_seen = "2026-12-20 02:05:29"
  condition:
    hash.sha256(0, filesize) == "8ba9570004c0dac532c8f0e86fd5df64d86c5e6d016cad58fc839ef13eee497e"
}

rule MalwareBazaar_Prometei_091_8bd27e44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bd27e4448d5267d18e802d7fcb5367ff449fcc7cdd3463b027f8ad27740fc41"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:05:06"
  condition:
    hash.sha256(0, filesize) == "8bd27e4448d5267d18e802d7fcb5367ff449fcc7cdd3463b027f8ad27740fc41"
}

rule MalwareBazaar_VisionBot_092_e4dbb8c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4dbb8c0d068321961e57af3c9867796529392c8c85b8871c0a0369ebcabb591"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-20 02:05:03"
  condition:
    hash.sha256(0, filesize) == "e4dbb8c0d068321961e57af3c9867796529392c8c85b8871c0a0369ebcabb591"
}

rule MalwareBazaar_ConnectWise_093_4524fbcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7"
    family = "ConnectWise"
    file_name = "4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7.exe"
    file_type = "exe"
    first_seen = "2026-12-20 02:04:01"
  condition:
    hash.sha256(0, filesize) == "4524fbcfe684ac18e0cbd30d3d8e73d154297aab4231c51f886bf4822aba9ed7"
}

rule MalwareBazaar_unknown_094_80525092
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
    family = "unknown"
    file_name = "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
    file_type = "sh"
    first_seen = "2026-12-20 02:03:30"
  condition:
    hash.sha256(0, filesize) == "80525092375ebff69da6b46834a0ceb11a54672cb06976a27e88f2bfbbdf406e"
}

rule MalwareBazaar_unknown_095_7c08d388
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c08d388adc557d2b6d27f06bb49636304580df8eb4bb42571df85e045cc62ab"
    family = "unknown"
    file_name = "arm8"
    file_type = "elf"
    first_seen = "2026-12-20 02:03:08"
  condition:
    hash.sha256(0, filesize) == "7c08d388adc557d2b6d27f06bb49636304580df8eb4bb42571df85e045cc62ab"
}

rule MalwareBazaar_Mirai_096_0a428449
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538"
    family = "Mirai"
    file_name = "0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538.elf"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:55"
  condition:
    hash.sha256(0, filesize) == "0a428449eeb7a443171b1e67687ea13052ce576cbcc472af62bf7c1498550538"
}

rule MalwareBazaar_VisionBot_097_0f3b34af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f3b34afaa39ab616fa02f07ded3c5e2906971aaa555fb320a55a2e0b403e380"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:30"
  condition:
    hash.sha256(0, filesize) == "0f3b34afaa39ab616fa02f07ded3c5e2906971aaa555fb320a55a2e0b403e380"
}

rule MalwareBazaar_Prometei_098_944de8ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "944de8ee86aee5055270ec08c0628bf073f6c98862840ec71f91612b7edafed0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:15"
  condition:
    hash.sha256(0, filesize) == "944de8ee86aee5055270ec08c0628bf073f6c98862840ec71f91612b7edafed0"
}

rule MalwareBazaar_VisionBot_099_91a3d2c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91a3d2c6ca9070f30d95e3f61fefd218c3da5d6e73defd1929723cf31ca0460b"
    family = "VisionBot"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:13"
  condition:
    hash.sha256(0, filesize) == "91a3d2c6ca9070f30d95e3f61fefd218c3da5d6e73defd1929723cf31ca0460b"
}

rule MalwareBazaar_VisionBot_100_4d5c16f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d5c16f200038f613a9e8df99df6f6f64f3e00b805e0cea507157e7cb2cab469"
    family = "VisionBot"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-20 02:02:10"
  condition:
    hash.sha256(0, filesize) == "4d5c16f200038f613a9e8df99df6f6f64f3e00b805e0cea507157e7cb2cab469"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
