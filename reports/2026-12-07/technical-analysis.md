# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-07

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 670 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 670 |
| Unique family labels | 16 |
| Unique file types | 8 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 43 |
| DDoSAgent | 18 |
| Mirai | 16 |
| Prometei | 9 |
| CoinMiner | 2 |
| RemusStealer | 2 |
| DonutLoader | 1 |
| DarkCloud | 1 |
| RemcosRAT | 1 |
| FormBook | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 74 |
| exe | 8 |
| js | 8 |
| hta | 5 |
| jar | 2 |
| lnk | 1 |
| sh | 1 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `3986e8ffa0e95678`

| Field | Value |
|---|---|
| SHA-256 | `3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75` |
| Family label | `Mirai` |
| File name | `3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75` |
| File type | `elf` |
| First seen | `2026-12-07 08:24:17` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `67d1569965644d18d2300961a5732825` |
| SHA-1 | `9fc6f05ca25e3d3de4976001c37d47d2c7cc7f01` |
| SHA-256 | `3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75` |
| SHA3-384 | `7dc7cc286a209f430128bd27f1f5b04997beed3583edc2ebe131520b95509e87a5ff552b9ac2e9f71acc70d812a57480` |
| TLSH | `T1651182562F803F6BD9B3CD31445E3B4537DD8066F16563E08224A910BD3DB54E2E24E4` |
| SSDEEP | `12:B/ogIl0/MRgUPk5oY2RmCwl1c3Rmm1kRm3l1+o6DpH1D9l+vlyiBf2QknDT1Yl9d:uY23H/ki9mpHRWIixZuDa9mCn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_001_3986e8ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75"
    family = "Mirai"
    file_name = "3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75"
    file_type = "elf"
    first_seen = "2026-12-07 08:24:17"
  condition:
    hash.sha256(0, filesize) == "3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75"
}
```

### Sample 2: `0edbe6f47b587fa3`

| Field | Value |
|---|---|
| SHA-256 | `0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5` |
| Family label | `Mirai` |
| File name | `0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5` |
| File type | `elf` |
| First seen | `2026-12-07 08:24:13` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22c941243ba84ea6eb5e5e3005431960` |
| SHA-1 | `e4fb0b775ce52032aedbc8850768678173112d5e` |
| SHA-256 | `0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5` |
| SHA3-384 | `0c096395ac61eeba5b0ee342a1c41e41ce2be3d054b3abca8242ef0408094084201f32d78640ab124d85b22847448c02` |
| TLSH | `T1DC0147A6A7926E6ACC4003B7ECAF6B00E3666F45C59EF417E76202190C7F21A1F32156` |
| SSDEEP | `12:BrLyzX4llMQvsJ/gP9qDhiabSIv6TQoKnGzT0rU93FSy44VzLqrkIdHZptx/:JColMlgP9qD0at6EoKGMrUlFSy4WzLC/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_002_0edbe6f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5"
    family = "Mirai"
    file_name = "0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5"
    file_type = "elf"
    first_seen = "2026-12-07 08:24:13"
  condition:
    hash.sha256(0, filesize) == "0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5"
}
```

### Sample 3: `f1f8e05a0dd0f544`

| Field | Value |
|---|---|
| SHA-256 | `f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26` |
| Family label | `Mirai` |
| File name | `f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26` |
| File type | `elf` |
| First seen | `2026-12-07 08:24:08` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1aef4b4620c7b114745f11f99f40c771` |
| SHA-1 | `4d6860083c4644058a03569a562c3dfe59b35eb4` |
| SHA-256 | `f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26` |
| SHA3-384 | `341af11e3552672be1dd8a0cbd72ab9ee2b49edf733519b5727b3f1ab3abbae70d2c005d5416757d7d72c4245b95583f` |
| TLSH | `T1CC014C972F803B6BCD72CD31444A6B462BE58425A55673A0C228A920BC3DB94E5E24D8` |
| SSDEEP | `12:B/ogIl0/MRgUPk5oY2RmCwl1c3Rmm1kRm3l1+o6DpH1D9l+vlyiBf2z:uY23H/ki9mpHRWIixY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_f1f8e05a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26"
    family = "Mirai"
    file_name = "f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26"
    file_type = "elf"
    first_seen = "2026-12-07 08:24:08"
  condition:
    hash.sha256(0, filesize) == "f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26"
}
```

### Sample 4: `0a17361a9e053160`

| Field | Value |
|---|---|
| SHA-256 | `0a17361a9e053160813109aae2c868b6c864fa6f70c783f059f85de8d2ca7dd4` |
| Family label | `unknown` |
| File name | `Factura01225da1d8f2a1b0.lnk` |
| File type | `lnk` |
| First seen | `2026-12-07 08:21:30` |
| Reporter | `abuse_ch` |
| Tags | `lnk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9de8b7be14bc492a389961438bb5163f` |
| SHA-1 | `dbb34b0cf92dfe9d7a3c971bec4bd65295efe0b5` |
| SHA-256 | `0a17361a9e053160813109aae2c868b6c864fa6f70c783f059f85de8d2ca7dd4` |
| SHA3-384 | `c8a73deb59718d151e9de67b19d55a00a41cba240b6b5fd0a95f20d5b566a1ee240c52cf2f395bf70b74bad3fce70e36` |
| TLSH | `T1C4418E6424D54214F333EF795FE8A65FC97FB8E3FA625A5D0040C54A260AA00E875F3A` |
| SSDEEP | `48:8l/7/CJIVKqD9giNf4oCDj7+5MSNs34ald:8l/DCJIdD9PN1CD3+Ps34u` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `lnk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_0a17361a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a17361a9e053160813109aae2c868b6c864fa6f70c783f059f85de8d2ca7dd4"
    family = "unknown"
    file_name = "Factura01225da1d8f2a1b0.lnk"
    file_type = "lnk"
    first_seen = "2026-12-07 08:21:30"
  condition:
    hash.sha256(0, filesize) == "0a17361a9e053160813109aae2c868b6c864fa6f70c783f059f85de8d2ca7dd4"
}
```

### Sample 5: `4baa8fffbe74a876`

| Field | Value |
|---|---|
| SHA-256 | `4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56` |
| Family label | `unknown` |
| File name | `4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56.bin` |
| File type | `exe` |
| First seen | `2026-12-07 08:11:45` |
| Reporter | `harperjohns` |
| Tags | `exe, REF2859, REVSTEALER, SetupCenter, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19407ad55533bed8a472aa8882fe9db0` |
| SHA-1 | `c9e2b79d5c01beba85e057ecbb6c694359cce08c` |
| SHA-256 | `4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56` |
| SHA3-384 | `860b283156e88bafbc1fc17054379bdfbea970b098ab0183375c8561a0cd2faef0320208335557c5555bb442204a8317` |
| IMPHASH | `b1827353687b2e4993d70a08a77423c8` |
| TLSH | `T1658723C295D983F8C7834668A14713CAA5D0705EC9EE9A1D36CB5C037932EEB4289F77` |
| SSDEEP | `786432:QLwwZPngNQNWOu/EhvcdaxT/Bz8gnO2/JP9r6:rwRgqNWOuqpzzNhP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_4baa8fff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56"
    family = "unknown"
    file_name = "4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56.bin"
    file_type = "exe"
    first_seen = "2026-12-07 08:11:45"
  condition:
    hash.sha256(0, filesize) == "4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56"
}
```

### Sample 6: `3f6d53af92aec254`

| Field | Value |
|---|---|
| SHA-256 | `3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193` |
| Family label | `unknown` |
| File name | `3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193.bin` |
| File type | `exe` |
| First seen | `2026-12-07 08:11:23` |
| Reporter | `harperjohns` |
| Tags | `exe, REF2859, REVSTEALER, SetupCenter, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2985066073b62d536e017534e58a04e2` |
| SHA-1 | `46df4a0542c5f90b36f79874a90eeb083c297360` |
| SHA-256 | `3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193` |
| SHA3-384 | `c250e73d0e8ffb66d4fe15965dbae7ecf9d37bd9e2394e5d8012eac1f72eea0f0a9fb1e086cb1d351ccd7ea36c5c12a2` |
| IMPHASH | `823703dd14801914e497d994969b2e11` |
| TLSH | `T19B46126966C21275F027E7B8C5826A2EF2B63B5187B44DCF37D99AC00F33152A57E306` |
| SSDEEP | `98304:eJ0GBIA0U7RqiDGHkD+Ym7JX4smNvRa/aB7xlEZ6a90Z3nOUEizO8eI6ui:eJtBn0UtqlkDJm7JX4smFRCGFeERZeIu` |
| ICON-DHASH | `fcb8c8f0f0c8c0c0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_3f6d53af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193"
    family = "unknown"
    file_name = "3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193.bin"
    file_type = "exe"
    first_seen = "2026-12-07 08:11:23"
  condition:
    hash.sha256(0, filesize) == "3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193"
}
```

### Sample 7: `170419c66bc2fd41`

| Field | Value |
|---|---|
| SHA-256 | `170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75` |
| Family label | `Mirai` |
| File name | `170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75` |
| File type | `elf` |
| First seen | `2026-12-07 07:54:03` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41755510eccb2dd203d34269d41a472a` |
| SHA-1 | `5b713b327ab9644e7cd5a1e43b79b9923344489d` |
| SHA-256 | `170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75` |
| SHA3-384 | `ae0e8c3fc13e43c4a3122abf3633a765c40b026f28deaf83cbc8716c76822b3303d6af3a4bcc9c1199a70e4f6cd168af` |
| TLSH | `T176014CA667926D5ACC4003B7DCAF6B00E3566F45C59EF417E76202190C7F21A1F32156` |
| SSDEEP | `12:BrLyxX4llMQvsJ/gP9qDhiabSIv6TQoKnGzT0rU93FSy44VzLqrkIdHZptx/:JYolMlgP9qD0at6EoKGMrUlFSy4WzLC/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_170419c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75"
    family = "Mirai"
    file_name = "170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75"
    file_type = "elf"
    first_seen = "2026-12-07 07:54:03"
  condition:
    hash.sha256(0, filesize) == "170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75"
}
```

### Sample 8: `dc1c7d58c83dd76a`

| Field | Value |
|---|---|
| SHA-256 | `dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6` |
| Family label | `unknown` |
| File name | `dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6` |
| File type | `exe` |
| First seen | `2026-12-07 07:39:48` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e6bcbf5f16029c775e383eb693f23ca` |
| SHA-1 | `b54e38e48f2f8fd2ae5e8f74dba988da884f0444` |
| SHA-256 | `dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6` |
| SHA3-384 | `68005e5d56dbd920d3359a986199a4f402ce257d1938ca7a73c3da4cbeead283c2674c34adae2c08d62517a53bae3577` |
| IMPHASH | `e8a9ad327564c478648ebe8210a02bc3` |
| TLSH | `T1F0D33B5C62A540B9E1E6823889518E4396767C31CB6C9FEF0764E3FA1F336D04D3AB61` |
| SSDEEP | `3072:DMQEuxt7r0WPA0XZdrqIHOFrEc5HaqOvmgIndUQ:/EuxtX1PAmRw+chDpp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_dc1c7d58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6"
    family = "unknown"
    file_name = "dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6"
    file_type = "exe"
    first_seen = "2026-12-07 07:39:48"
  condition:
    hash.sha256(0, filesize) == "dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6"
}
```

### Sample 9: `ad6ab7569795f192`

| Field | Value |
|---|---|
| SHA-256 | `ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3` |
| Family label | `Mirai` |
| File name | `ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3` |
| File type | `elf` |
| First seen | `2026-12-07 07:23:55` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.miraidown` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `727c0a732ed21fde6fbbd6eb5eb2905e` |
| SHA-1 | `772ac246f1224964e0961f014647b82b8909d82f` |
| SHA-256 | `ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3` |
| SHA3-384 | `5c78d1c6f20c53737cf7db5cb6e3ce70c4741005d30747d63faa6172cecf2c6dfb45639591cd25febcafd018a1d427a9` |
| TLSH | `T10721DC9BA3D3BD2BCC540273DCAF5710E352AE84868EF513E72216180C2F31A1F3209A` |
| SSDEEP | `24:JColMlgP9qD0at6EoKGMrUlFSy4WzLCkIddx2HuGIDZ7T7z:JColMOFqDPtRrkFSy4WzLmGI53z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_ad6ab756
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3"
    family = "Mirai"
    file_name = "ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3"
    file_type = "elf"
    first_seen = "2026-12-07 07:23:55"
  condition:
    hash.sha256(0, filesize) == "ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3"
}
```

### Sample 10: `af39aaeecac23f62`

| Field | Value |
|---|---|
| SHA-256 | `af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684` |
| Family label | `unknown` |
| File name | `af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684` |
| File type | `elf` |
| First seen | `2026-12-07 07:23:52` |
| Reporter | `vlasovmichael` |
| Tags | `downloader.bitrep, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8281983635305611f70267cbb68bd64` |
| SHA-1 | `b4e9d86eb2c199148ecffe4130967fdc91205a36` |
| SHA-256 | `af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684` |
| SHA3-384 | `20b9ab4777e5a2238c6ea88febbcf1afd26d21b99160d803e2a72d73e696e658c1e290396ad2408b4a6a89c780b3219f` |
| TLSH | `T1361147A797D37D6ACC500273DC6F9B10A3639E55869EF503E67202181C2E30B1F2209A` |
| SSDEEP | `24:JYolMlgP9qD0at6EoKGMrUlFSy4WzL+7T7z:JYolMOFqDPtRrkFSy4WzLk3z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_af39aaee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684"
    family = "unknown"
    file_name = "af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684"
    file_type = "elf"
    first_seen = "2026-12-07 07:23:52"
  condition:
    hash.sha256(0, filesize) == "af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684"
}
```

### Sample 11: `fe8557743ff96232`

| Field | Value |
|---|---|
| SHA-256 | `fe8557743ff9623249c8f95ae072e9e53560f173feeea245a91534a20a596f57` |
| Family label | `unknown` |
| File name | `2` |
| File type | `elf` |
| First seen | `2026-12-07 07:22:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `da3b3f28e09edf6414b33dc756127379` |
| SHA-1 | `539b830c899345e37d0b0325c00c1ae665a3fab4` |
| SHA-256 | `fe8557743ff9623249c8f95ae072e9e53560f173feeea245a91534a20a596f57` |
| SHA3-384 | `e449bad4163885af61c0839c1ed465f9bd0ff1aa20454ebb2622aff533a0bb018e1cefba6c9f441636fd1b40618f49d1` |
| TLSH | `T15D564A03ECA555E9C1EDE1348A62D262BA717C496B3123D33F50F7682F76BC0AA79704` |
| TELFHASH | `t11e324b705ebc387476a5da2073a6b974567729a566f838f110239d84ffc1e801cb2c37` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:OP9Qxj3qdeD8sgwzn0Nsg8DRjcrDNLYvj7joDQhAtK0IVoWzoe4QPKOKDKBNH5EJ:Olc2Q9wNLY/8ZY0O7nEJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_fe855774
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe8557743ff9623249c8f95ae072e9e53560f173feeea245a91534a20a596f57"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-07 07:22:23"
  condition:
    hash.sha256(0, filesize) == "fe8557743ff9623249c8f95ae072e9e53560f173feeea245a91534a20a596f57"
}
```

### Sample 12: `976fb12b15b903b0`

| Field | Value |
|---|---|
| SHA-256 | `976fb12b15b903b0cba4e57fc01d8e7403c725b58c45f9857111a1dc41a1f6ed` |
| Family label | `Mirai` |
| File name | `twget.sh` |
| File type | `sh` |
| First seen | `2026-12-07 07:21:26` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `342b9a638f15639385e33e2960180cf5` |
| SHA-1 | `68d84d1e46c768f457f76e204767774867f9976f` |
| SHA-256 | `976fb12b15b903b0cba4e57fc01d8e7403c725b58c45f9857111a1dc41a1f6ed` |
| SHA3-384 | `4eeb877ffa32c17cfe6a96a546399e104d081c7a375f88fe7c3a2dfc2a9f663e3cf80a3e865feca5d33d87965580c554` |
| TLSH | `T1260180CC42916574CA56DDE37E63496814C8C8E26A700F6CAC8908F16889BDCF460FC9` |
| SSDEEP | `12:5yjWKrvRGpEAaa6EAaaWK3BEAaaWdBEAaaWnyEAaaW1EAaaWK3BEAaL:Rg+EPE7K3BE7HE7nyE71E7K3BEz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_976fb12b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "976fb12b15b903b0cba4e57fc01d8e7403c725b58c45f9857111a1dc41a1f6ed"
    family = "Mirai"
    file_name = "twget.sh"
    file_type = "sh"
    first_seen = "2026-12-07 07:21:26"
  condition:
    hash.sha256(0, filesize) == "976fb12b15b903b0cba4e57fc01d8e7403c725b58c45f9857111a1dc41a1f6ed"
}
```

### Sample 13: `7f6f2f42679aa2a0`

| Field | Value |
|---|---|
| SHA-256 | `7f6f2f42679aa2a083d7f511091efd230571d4ff626aadeab93ee9829042ef14` |
| Family label | `Mirai` |
| File name | `t.arm7` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dfa59d37df7011ce81b68b5fca9a1c7c` |
| SHA-1 | `568a68825aa76361d006218faf1f931e0ab095eb` |
| SHA-256 | `7f6f2f42679aa2a083d7f511091efd230571d4ff626aadeab93ee9829042ef14` |
| SHA3-384 | `12f557e567e3c745416a53f1f0e82f64b8f49ecf48642ce08b1ebf375e7a20ab4996115df9ef41b7e6170b23b0f250ee` |
| TLSH | `T14A240747FD916B21C2D3977BFE0F854973534BEDE3BAB22299141B32268749B0E27406` |
| TELFHASH | `t183019c74fe40255ce7f580aa11fe705f17acb0cd2a2a35e1ca6dbb0b5072c45311a42f` |
| SSDEEP | `3072:1kWuFqH4UxLf8H7FONqRvTQmacHMdWuBBwL/Ej2xQgsVnQk:2dcH4Udf8wNqFsmacHMdWCBWECx/vk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_7f6f2f42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f6f2f42679aa2a083d7f511091efd230571d4ff626aadeab93ee9829042ef14"
    family = "Mirai"
    file_name = "t.arm7"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:24"
  condition:
    hash.sha256(0, filesize) == "7f6f2f42679aa2a083d7f511091efd230571d4ff626aadeab93ee9829042ef14"
}
```

### Sample 14: `99510175e9381051`

| Field | Value |
|---|---|
| SHA-256 | `99510175e93810511686c75eac0ed62893bc04a0c8daa7f2ca381823630ceb7a` |
| Family label | `Mirai` |
| File name | `t.arm5` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bcee66c1baa29cc731ff9ec38fbd0288` |
| SHA-1 | `c54d9bd9323ef33a1b0163adaa9d48c4801dba95` |
| SHA-256 | `99510175e93810511686c75eac0ed62893bc04a0c8daa7f2ca381823630ceb7a` |
| SHA3-384 | `1c3fc144a03fe549365ffbc5f117e59eee27d249cf32dff5c9dfa7360f8294d5aa1bbbc9caf3270e5eb8e5abdf5420de` |
| TLSH | `T1E1143A9DB8426621CAD01677FE1F024C335557E8E2DA7303AA287BE5F78F42B0D5A631` |
| TELFHASH | `t19af0ac3adfa00a8857c4990bc06ff21892e8309d1a456c97e55ccb4fdca7bd2b438426` |
| SSDEEP | `3072:ANbtUoYtQ20Hf5I+H6745LnVd0Epif9zd01rr58sYugsVnQvdmD:ANbtUo40/5IE674Vd0WwJ01h8suvM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_014_99510175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99510175e93810511686c75eac0ed62893bc04a0c8daa7f2ca381823630ceb7a"
    family = "Mirai"
    file_name = "t.arm5"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:20"
  condition:
    hash.sha256(0, filesize) == "99510175e93810511686c75eac0ed62893bc04a0c8daa7f2ca381823630ceb7a"
}
```

### Sample 15: `333619945f60b4fe`

| Field | Value |
|---|---|
| SHA-256 | `333619945f60b4fede005f1fa4fbe3c56ab246d283076c0a0a48c7c3a470bd74` |
| Family label | `unknown` |
| File name | `2` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36c036065f2378298ae278eb8393eb17` |
| SHA-1 | `c843d38ba1f92964e70ed38b083171fda2c8fadf` |
| SHA-256 | `333619945f60b4fede005f1fa4fbe3c56ab246d283076c0a0a48c7c3a470bd74` |
| SHA3-384 | `9e8359b45056f2808f818168795834c5af0475f18bad5da5576fda4787110f26151c6d7085c364b00b08d912e3f14ec1` |
| TLSH | `T11595332FF1254FB8D41757BD5647E96310380CC5378AC9B04AE52A3BEE620F92BA19C7` |
| SSDEEP | `49152:ZOzmIy8+sJwuiHVvL+4kfWzO8TF5oqaVx+b/Idj2IK+kYc:ZOaIy8D+ui1vBCWaVYzIV2IK+kYc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_33361994
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "333619945f60b4fede005f1fa4fbe3c56ab246d283076c0a0a48c7c3a470bd74"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:17"
  condition:
    hash.sha256(0, filesize) == "333619945f60b4fede005f1fa4fbe3c56ab246d283076c0a0a48c7c3a470bd74"
}
```

### Sample 16: `8f1c52a364aae208`

| Field | Value |
|---|---|
| SHA-256 | `8f1c52a364aae208664b409b1567749c4714bd4bdecc2751690a2b4b88099099` |
| Family label | `Mirai` |
| File name | `t.mips` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `760631f2d13537d035dcfb185bb845cb` |
| SHA-1 | `967f41a5dcaaa23cc9d5d26026eef6f440a16be9` |
| SHA-256 | `8f1c52a364aae208664b409b1567749c4714bd4bdecc2751690a2b4b88099099` |
| SHA3-384 | `2c406a75d524484191b25546af670cbaaee6fd145330e3b2ae40f4917e1048bf5ec89d95f299bc3b02590eddf1405b04` |
| TLSH | `T1B424080B6E318F2DF169963447F38A25D35A23C61BA9C686C19EF5041F243DD2D1FBA8` |
| TELFHASH | `t130217c1c097423f097711ddd5aedff76e5a070cf4a222e338e00e8adaa6d9428e00c1c` |
| SSDEEP | `3072:Z3Xl7cDRtefc+hE2yt1oUO2aZhmugsVnQ0rta:VXSRcfZEp1MHyJv0r8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_8f1c52a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f1c52a364aae208664b409b1567749c4714bd4bdecc2751690a2b4b88099099"
    family = "Mirai"
    file_name = "t.mips"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:13"
  condition:
    hash.sha256(0, filesize) == "8f1c52a364aae208664b409b1567749c4714bd4bdecc2751690a2b4b88099099"
}
```

### Sample 17: `219d8366a33b0ec1`

| Field | Value |
|---|---|
| SHA-256 | `219d8366a33b0ec14b202d196c2c2eb84afe925f070f14f59710e7deaadf289f` |
| Family label | `Mirai` |
| File name | `t.mpsl` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d4f7617ff049535f65b1c254e3f1b8a` |
| SHA-1 | `303f42a95e13571f5ff8e8b5fb819f8b0cf0310c` |
| SHA-256 | `219d8366a33b0ec14b202d196c2c2eb84afe925f070f14f59710e7deaadf289f` |
| SHA3-384 | `7e6d40dc3a41ffbe350ca12f8b9076394381c61a901724b28cdc67d2abc99003d38810067fd7415dd30328b68b0edcdc` |
| TLSH | `T15C340A0FAF512EB7DC1FCC330995274A31DCD49A2AA52B372638D919FB5720B49E3864` |
| SSDEEP | `3072:qfvN6cFpducIVP4tSnsXQ+X/cPgsVnQiy:q3HLucBAiTviy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_219d8366
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "219d8366a33b0ec14b202d196c2c2eb84afe925f070f14f59710e7deaadf289f"
    family = "Mirai"
    file_name = "t.mpsl"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:09"
  condition:
    hash.sha256(0, filesize) == "219d8366a33b0ec14b202d196c2c2eb84afe925f070f14f59710e7deaadf289f"
}
```

### Sample 18: `d8db453a53e072c5`

| Field | Value |
|---|---|
| SHA-256 | `d8db453a53e072c58e98136f0c5e13f9507c448b8ec366957dad53891ba54e6d` |
| Family label | `Mirai` |
| File name | `t.arm6` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `033eee66497df92b093c3cd23bbb16a3` |
| SHA-1 | `5bd7a1fb36e7f1aad66fe8936f0bb6f824cdcd8c` |
| SHA-256 | `d8db453a53e072c58e98136f0c5e13f9507c448b8ec366957dad53891ba54e6d` |
| SHA3-384 | `90c03d7b3b5d2e7b30ca18400567b20ebe01be79c2f3077c9312903274559978e766d6d19369a98cd14690d024c8e65f` |
| TLSH | `T1F2141A46A881BB66D2C3433AFE1F0249B3136BE8E3DA72239D545A30774747B0F6A517` |
| TELFHASH | `t124012672af151aa963e09086519c7d1a0fecb59e27112591e6ec335b8062ad5703e42e` |
| SSDEEP | `3072:RkAY7cDYRsPhkUynMPO/5EUayAdg02FkWbur3zMgsVnQe:eAykYRs5kU0/5EUaHdgWWi3rve` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_d8db453a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8db453a53e072c58e98136f0c5e13f9507c448b8ec366957dad53891ba54e6d"
    family = "Mirai"
    file_name = "t.arm6"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:06"
  condition:
    hash.sha256(0, filesize) == "d8db453a53e072c58e98136f0c5e13f9507c448b8ec366957dad53891ba54e6d"
}
```

### Sample 19: `bbf5527a5666de34`

| Field | Value |
|---|---|
| SHA-256 | `bbf5527a5666de34044741b3644633e7a47bacb9e7dcfa8051ae6b677d769950` |
| Family label | `Mirai` |
| File name | `t.arm` |
| File type | `elf` |
| First seen | `2026-12-07 07:21:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de8614ee642ada514bbc46c69b6d2736` |
| SHA-1 | `889adede53390060adcfa8d367e3ad01f19a04eb` |
| SHA-256 | `bbf5527a5666de34044741b3644633e7a47bacb9e7dcfa8051ae6b677d769950` |
| SHA3-384 | `b257d4cc37e2b49bc8dd9168271f99597848331b6b41cc64c0e4b65cece3ea0f6a38aa0d205b0d1e62a369ba5d80a958` |
| TLSH | `T1D3141886BF896D1AC5C2923BEE0F02C93F1547D8D3DE7302993C8B793A6721A0E57615` |
| TELFHASH | `t19af0ac3adfa00a8857c4990bc06ff21892e8309d1a456c97e55ccb4fdca7bd2b438426` |
| SSDEEP | `6144:PmTvyvwo85sWU7+ld0WmZU0ROviy7ueOCM:Pmuvwo85sWU7edzYtmiy7ueOCM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_bbf5527a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbf5527a5666de34044741b3644633e7a47bacb9e7dcfa8051ae6b677d769950"
    family = "Mirai"
    file_name = "t.arm"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:03"
  condition:
    hash.sha256(0, filesize) == "bbf5527a5666de34044741b3644633e7a47bacb9e7dcfa8051ae6b677d769950"
}
```

### Sample 20: `0863e7afd5f370a6`

| Field | Value |
|---|---|
| SHA-256 | `0863e7afd5f370a68e549b88405ef997a579c8d106d0b82a30f1839e58c16bb1` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 07:18:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8dae163fd4f94b67fe08d1260f93ed9b` |
| SHA-1 | `decd572b8ac32feaf02dcc7a77c691718739f82f` |
| SHA-256 | `0863e7afd5f370a68e549b88405ef997a579c8d106d0b82a30f1839e58c16bb1` |
| SHA3-384 | `d0f05943a3332c0a8243368d1e1249acaa06fcc661e61c8ad9b90ee8a583d4c53394f7616c724aadb172f712fdee8ee9` |
| TLSH | `T16A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS7:SDjxB4m5n8XlaPWi+d+a4TjxQP4t` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_020_0863e7af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0863e7afd5f370a68e549b88405ef997a579c8d106d0b82a30f1839e58c16bb1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 07:18:05"
  condition:
    hash.sha256(0, filesize) == "0863e7afd5f370a68e549b88405ef997a579c8d106d0b82a30f1839e58c16bb1"
}
```

### Sample 21: `81e60b200f11f71e`

| Field | Value |
|---|---|
| SHA-256 | `81e60b200f11f71e7c79e3dfdb4f0de9158c6cbcaee7351b6749d81f246fd8f4` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 07:16:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `951437e53e6b7d98d2f62b6ad3cef799` |
| SHA-1 | `f3d194a936cfcd005cec96203e0b91828e8c4f38` |
| SHA-256 | `81e60b200f11f71e7c79e3dfdb4f0de9158c6cbcaee7351b6749d81f246fd8f4` |
| SHA3-384 | `04ced20d0ec304f4f4f9734cc9c5856bc75b72297a2d677e70f7e5254f0531176de8b221397046ab2fc6566be0bbc6b4` |
| TLSH | `T1EC556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSG:SDjxB4m5n8XlaPWi+d+a4TjxQP4w` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_021_81e60b20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81e60b200f11f71e7c79e3dfdb4f0de9158c6cbcaee7351b6749d81f246fd8f4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 07:16:03"
  condition:
    hash.sha256(0, filesize) == "81e60b200f11f71e7c79e3dfdb4f0de9158c6cbcaee7351b6749d81f246fd8f4"
}
```

### Sample 22: `3ff2637775bf7d18`

| Field | Value |
|---|---|
| SHA-256 | `3ff2637775bf7d18f1f48c08bb0d27436299bf971e474139c5cd82cc6320fd3d` |
| Family label | `unknown` |
| File name | `fuck_niggers_8.hta` |
| File type | `hta` |
| First seen | `2026-12-07 07:12:03` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7168bff59b1ed9a666f875bfc861fb2d` |
| SHA-1 | `8eccdb31454f870dc9af307f960fdac8c53b4e36` |
| SHA-256 | `3ff2637775bf7d18f1f48c08bb0d27436299bf971e474139c5cd82cc6320fd3d` |
| SHA3-384 | `7369fdbd2e14b4324ab75e151af727421ee248ff213f3a59def9b974e40f698a5f679236955902effdef503d52f12055` |
| TLSH | `T1EF42294CBE9072B4F32303DE37AF69A9132561CB2488C144FA4D9DE4AF0A38C5557B6E` |
| SSDEEP | `192:sSp7wNsGeTHQpD+da6+888+UV7tDoj/pxzVJpEDb/yQVWwp3FwsS:sSp74+/DV7k/3VJpEDbyQV1p3Fwt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_3ff26377
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ff2637775bf7d18f1f48c08bb0d27436299bf971e474139c5cd82cc6320fd3d"
    family = "unknown"
    file_name = "fuck_niggers_8.hta"
    file_type = "hta"
    first_seen = "2026-12-07 07:12:03"
  condition:
    hash.sha256(0, filesize) == "3ff2637775bf7d18f1f48c08bb0d27436299bf971e474139c5cd82cc6320fd3d"
}
```

### Sample 23: `91c9f55201e0815c`

| Field | Value |
|---|---|
| SHA-256 | `91c9f55201e0815ce66836730625490a9f30fa77b1225dede586a35de0e906e3` |
| Family label | `unknown` |
| File name | `ttt.hta` |
| File type | `hta` |
| First seen | `2026-12-07 07:09:03` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0efd34e538c70921bb835776c590006e` |
| SHA-1 | `e98a6bb1c6546e99394f2046653690f6be06f135` |
| SHA-256 | `91c9f55201e0815ce66836730625490a9f30fa77b1225dede586a35de0e906e3` |
| SHA3-384 | `784b14fb648f7a30df3c9d4cb66d2f9980e9638f70977e1b8c1efe84b74d4ea607f8dff66ca2f9929ab978489b6401aa` |
| TLSH | `T18D421A4CBE9072B4F32303EE37AF69A9136461DB1488C144FA4D9EE46F0A38C5557B6E` |
| SSDEEP | `192:sNvNsGeTHQpD+da6+888+UV7tDoj/pxzRpEDb/yQVWwp+FXLS:sNf+/DV7k/3RpEDbyQV1p+FXO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_91c9f552
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91c9f55201e0815ce66836730625490a9f30fa77b1225dede586a35de0e906e3"
    family = "unknown"
    file_name = "ttt.hta"
    file_type = "hta"
    first_seen = "2026-12-07 07:09:03"
  condition:
    hash.sha256(0, filesize) == "91c9f55201e0815ce66836730625490a9f30fa77b1225dede586a35de0e906e3"
}
```

### Sample 24: `cbbee9b383bd36ce`

| Field | Value |
|---|---|
| SHA-256 | `cbbee9b383bd36ce7591a2529fe1a67f5fa018d3897b3dea820f2155361e3966` |
| Family label | `unknown` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:49` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4d4b55053ff837bdd8acb1b53b35f05` |
| SHA-1 | `01ab9dc703b8988dee4a4a28722b5b89e25d73b4` |
| SHA-256 | `cbbee9b383bd36ce7591a2529fe1a67f5fa018d3897b3dea820f2155361e3966` |
| SHA3-384 | `868fc5903b09f97db540d99ad0a115adae7b964b4229fe79e5a229c9a9a2bb908881600f1e6bb11ef0e46cd898c8c34b` |
| TLSH | `T18D561851FECB14F6E943193004ABB26F63305D054F28DBD7EA447F6AF97BA91183224A` |
| TELFHASH | `t190d2deb3059ca8ec63f0840797af7520cef6e07726f078b159e7b9c09672d526636878` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:/weslFSAmo5e0fdaCKWdL24pDOdtdlP52V/3rEjuso3+JPHnJOqO25E5:ElFSAm8dsIOrdF4Vw9emE5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_cbbee9b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbbee9b383bd36ce7591a2529fe1a67f5fa018d3897b3dea820f2155361e3966"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:49"
  condition:
    hash.sha256(0, filesize) == "cbbee9b383bd36ce7591a2529fe1a67f5fa018d3897b3dea820f2155361e3966"
}
```

### Sample 25: `880fab81f21fd3d1`

| Field | Value |
|---|---|
| SHA-256 | `880fab81f21fd3d15a514ad29b4df15b01eb1a5bbf9bc858b9189be3643b61b2` |
| Family label | `unknown` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `73bfc8fc6e2c25804efb87762ea5a54f` |
| SHA-1 | `8e70e93a34fcd9c67b365f5fa32c44e188d7cd8f` |
| SHA-256 | `880fab81f21fd3d15a514ad29b4df15b01eb1a5bbf9bc858b9189be3643b61b2` |
| SHA3-384 | `903ff1a5151acdc8a22b7668009a9ef3e15b9e0e19ccd41969904819a3b69de16ac18be2687508ea63a4e4439b844946` |
| TLSH | `T139560797B9D24942C4E83677B8BE80C473635EBA9B8752166D05FE383EBE1D90E34314` |
| TELFHASH | `t1c1e0d8a5df0d33c85be14250468d266c89dc3dfc03807b998e5d6a9b09574cfb04a419` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Ouzel0naLYcTuQEDAXTVVoZNvn1KYy0ONGZVdLmk/pXg5Ev:XzScBcJe1XZVdF/piEv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_880fab81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "880fab81f21fd3d15a514ad29b4df15b01eb1a5bbf9bc858b9189be3643b61b2"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:43"
  condition:
    hash.sha256(0, filesize) == "880fab81f21fd3d15a514ad29b4df15b01eb1a5bbf9bc858b9189be3643b61b2"
}
```

### Sample 26: `ddfd0ff841a67229`

| Field | Value |
|---|---|
| SHA-256 | `ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f` |
| Family label | `unknown` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9698c23b8ac2f96f3f134a6908a84904` |
| SHA-1 | `1ccb6eda37e69ac433a885783f1304d078dbcd1e` |
| SHA-256 | `ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f` |
| SHA3-384 | `259140d0ce3d6c988a29bd1818d65b81fa257902c3fe5886472eed385ccd58deacda4e167bca54e97956586a9fb164be` |
| TLSH | `T10156F797B8924947C4E83677BCBE80C433635EB99B8752666D05FE383ABE5D90E34304` |
| TELFHASH | `t1d9e0d8a15f2e338c27e09489194a066d8ad839b817557b4c9f2d261b5aa34cb3089429` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:uQgUPFYVLNoXPhoo0Sb5t+CUCpIxZSdHuUrXg/WS+iRzHwM2E9OR1Wu1g2LRg5EE:uQgtR8wK/TFLuVWS+KcLoEE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_ddfd0ff8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:26"
  condition:
    hash.sha256(0, filesize) == "ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f"
}
```

### Sample 27: `c6a5ece52e2ceab9`

| Field | Value |
|---|---|
| SHA-256 | `c6a5ece52e2ceab90a371fa8da426b542e66bb96ef35f5a2c080ae097529d792` |
| Family label | `DDoSAgent` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:21` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `491df596a038fae1a00991186fc49e78` |
| SHA-1 | `f959d3c3f1baff22024ac980d29cc4a66fab0ab1` |
| SHA-256 | `c6a5ece52e2ceab90a371fa8da426b542e66bb96ef35f5a2c080ae097529d792` |
| SHA3-384 | `144f68f4df693537128016e5670ef187bde72c59321763e712c7a12fc7e3a4851b4456c782258613a6d05e9107d2d95c` |
| TLSH | `T18F461797B9D24942C4E43A7BBCBE81C432631EBA9BC752565D05FE383ABE1D90E34314` |
| TELFHASH | `t14fe0d8a5ef0d23cc5be04390428d166c8dd93afc4340bb998e5e169709639cb7056419` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:2GoRkf2DcjnnJQRbaGofNZFTtcJijfpn1fdqZXr5t8YsEI11l5ED:3oRdsJ2+7P3fd7DED` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_027_c6a5ece5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6a5ece52e2ceab90a371fa8da426b542e66bb96ef35f5a2c080ae097529d792"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:21"
  condition:
    hash.sha256(0, filesize) == "c6a5ece52e2ceab90a371fa8da426b542e66bb96ef35f5a2c080ae097529d792"
}
```

### Sample 28: `27f271718975d66f`

| Field | Value |
|---|---|
| SHA-256 | `27f271718975d66f8151db57b7eda60a064ecb5a517a0a744d1976bf0eda2c46` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e50e47d1b91484aacc40c6d065d33d4` |
| SHA-1 | `2d188782f94de4de191fabf1c197ad5302c26bc1` |
| SHA-256 | `27f271718975d66f8151db57b7eda60a064ecb5a517a0a744d1976bf0eda2c46` |
| SHA3-384 | `4a5701270ebfc428a8b4b2c6b4a4b993bccea44a26dd1193dbbe8c3d93c295e7e4e59b728359ddb19b9a8fd95b9625e3` |
| TLSH | `T15C564B42FA092FE5C924493389A74DA127666D586B314B42E744F3BFACF33060F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:QQW1akakLcIuInQrrBl/EAbnF1rYZFIvxjRnHR4CmCkp6vw35EA:9W1akakYIxurBl/brYwKDwCEA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_27f27171
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27f271718975d66f8151db57b7eda60a064ecb5a517a0a744d1976bf0eda2c46"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:16"
  condition:
    hash.sha256(0, filesize) == "27f271718975d66f8151db57b7eda60a064ecb5a517a0a744d1976bf0eda2c46"
}
```

### Sample 29: `d63c007cf22bf342`

| Field | Value |
|---|---|
| SHA-256 | `d63c007cf22bf3421dbbd8e99209721f11dba456ffb5b28023b8ccf01b0f7e00` |
| Family label | `DDoSAgent` |
| File name | `l11` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:09` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0a74de92909c1deb6cbf497a6199313d` |
| SHA-1 | `978ef07e04f8eacad4340ceb62774861df611b6a` |
| SHA-256 | `d63c007cf22bf3421dbbd8e99209721f11dba456ffb5b28023b8ccf01b0f7e00` |
| SHA3-384 | `14d8da7df747b51363a3d0037e189338fe5044c53d8f8de1cfa4af13da5cbd5ece98bf860d9412fa8d986df7d042ce90` |
| TLSH | `T156466D81F748E126EA4A0B3248730B70B3616D46C1F4896F5719F72F09B26F66A4FED4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:M5n3qFe0yzZlQeC8ey3eXMuVtQupnijqJIjCdiEnX2nEjE1:MB3qFAFlQ0ey3eXMuVtQupnijqJXCnf1` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_029_d63c007c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d63c007cf22bf3421dbbd8e99209721f11dba456ffb5b28023b8ccf01b0f7e00"
    family = "DDoSAgent"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:09"
  condition:
    hash.sha256(0, filesize) == "d63c007cf22bf3421dbbd8e99209721f11dba456ffb5b28023b8ccf01b0f7e00"
}
```

### Sample 30: `8d02494790c31490`

| Field | Value |
|---|---|
| SHA-256 | `8d02494790c314900b395185758ae39eb8d3ab3f4c97da3350630fac75d489ed` |
| Family label | `unknown` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-07 07:08:02` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49f1cf4a19973157d085d3a082913b6b` |
| SHA-1 | `760932445131279106ffa68abe309ccc788ec744` |
| SHA-256 | `8d02494790c314900b395185758ae39eb8d3ab3f4c97da3350630fac75d489ed` |
| SHA3-384 | `3f32ea6462ea24c04f39992379295b41dfeb9fc343bced181e41f50e49504270e7984ebb9b5b24455631d15c115a2407` |
| TLSH | `T1C4560797B8D24942C4E83677B8BE80C473635EBA9B8752566D05FE383EBE1D90E34314` |
| TELFHASH | `t162e092655e0d23cc6fe04695429c42a88de939fc03106f88ce6e364a05568da7099819` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:sP8Mk0sLeKmyyB7GaHjs0qx0w91lToAiB5el9ZthAqO9PS+UIPQg5Ei:M8wSCJoUns5AqOFLPZEi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_8d024947
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d02494790c314900b395185758ae39eb8d3ab3f4c97da3350630fac75d489ed"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:02"
  condition:
    hash.sha256(0, filesize) == "8d02494790c314900b395185758ae39eb8d3ab3f4c97da3350630fac75d489ed"
}
```

### Sample 31: `49fe8a678ba70808`

| Field | Value |
|---|---|
| SHA-256 | `49fe8a678ba70808cc70df28a21ea042777fcfb334889ad61199346371541db0` |
| Family label | `unknown` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:58` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `387f870572c9f73045984e55b2b72bcf` |
| SHA-1 | `083b119a3954cb6787aec93f17cb473000a621d4` |
| SHA-256 | `49fe8a678ba70808cc70df28a21ea042777fcfb334889ad61199346371541db0` |
| SHA3-384 | `a4255ea855283ddd4dcb1a1439fbacc1e58190af38775fbc7e536c4f1d10057607f2e628017ded23aa53bca57f68c09a` |
| TLSH | `T1016618137B1CE70FC22922341DB2DAD4276A1C8641D79927B391F719E9F20AC996ECF1` |
| TELFHASH | `t15e9002160845644c65640c74692cf20167e0ae12d0380828fa681d87040c414230c468` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:vjYjdEI+jXrxB87/EHEqNucxVnUC+AvaYX5CW1F749oU+t+T3GRbHHEt5Ey:DBEyUvYXqiU+t+T3GRbnEjEy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_49fe8a67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49fe8a678ba70808cc70df28a21ea042777fcfb334889ad61199346371541db0"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:58"
  condition:
    hash.sha256(0, filesize) == "49fe8a678ba70808cc70df28a21ea042777fcfb334889ad61199346371541db0"
}
```

### Sample 32: `305870551d4ff514`

| Field | Value |
|---|---|
| SHA-256 | `305870551d4ff514192e6f3d2acd5df766fe6106b745a6fdc01d377274a43f4f` |
| Family label | `unknown` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:53` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c225c7cef9c0dc2c25a22a802b9360c` |
| SHA-1 | `35f5d2fc3446a0eb569b4b5674a73ce3e48e1d60` |
| SHA-256 | `305870551d4ff514192e6f3d2acd5df766fe6106b745a6fdc01d377274a43f4f` |
| SHA3-384 | `bbf7f4c2ad05bc5465f7b735e53140e66464c0bdd9938d509f9f93885aa84b7749caa519935564ded9973a9b23e09c02` |
| TLSH | `T15D460897B8D24942C4E4367BBCBE81C433635EBA9B8B52565D05FE383ABE1D90E34314` |
| TELFHASH | `t174e0d8555e0d33cd6be08655434c05ad9de93efc03907fa88f6dba5a04938ce7099829` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:5xD77Sfg7Cr1VY6yB26AJtse9hvfFvIOO5EG:rD7e9VDyqvIOEEG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_30587055
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "305870551d4ff514192e6f3d2acd5df766fe6106b745a6fdc01d377274a43f4f"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:53"
  condition:
    hash.sha256(0, filesize) == "305870551d4ff514192e6f3d2acd5df766fe6106b745a6fdc01d377274a43f4f"
}
```

### Sample 33: `a040204515ad7c44`

| Field | Value |
|---|---|
| SHA-256 | `a040204515ad7c44060292f9538b150c1d49496623eaa4be98de8993b3b3b1b6` |
| Family label | `DDoSAgent` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:49` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72e9a5aa87de442efcd40911f0e1c7d9` |
| SHA-1 | `5055abd61fad36de67baff161073e1a8620a323f` |
| SHA-256 | `a040204515ad7c44060292f9538b150c1d49496623eaa4be98de8993b3b3b1b6` |
| SHA3-384 | `8f72965af623e7fac79f1faecc1789f536d903256581800daacaf28855938c4d5dc6e1e8e409642a213d9205d3b6a4dd` |
| TLSH | `T1FE467C55BC1D7562D5C8BA742B7212D4723ABC095F82C3232A14FB7CAAF6758CF23261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:vrab6Bv9Qwr8l5mh2gwtaDAvGh/w09nkhO5k5EX:vGb6Bv9/wl5mhPwtERY9kWEX` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_033_a0402045
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a040204515ad7c44060292f9538b150c1d49496623eaa4be98de8993b3b3b1b6"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:49"
  condition:
    hash.sha256(0, filesize) == "a040204515ad7c44060292f9538b150c1d49496623eaa4be98de8993b3b3b1b6"
}
```

### Sample 34: `94cbe76e3fa1bf0e`

| Field | Value |
|---|---|
| SHA-256 | `94cbe76e3fa1bf0e32ba1f13cd2a07dff3dde73a58062a8193ecaa67fd77958a` |
| Family label | `DDoSAgent` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:45` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2e81948962e08185e9f68c826de402b8` |
| SHA-1 | `3242484bcc51b1705c21400fce6d513a6813ce26` |
| SHA-256 | `94cbe76e3fa1bf0e32ba1f13cd2a07dff3dde73a58062a8193ecaa67fd77958a` |
| SHA3-384 | `f1fa118e0e347b261ccfe36cf7527d823bf26829e480c4ee07de4616f04cb878f0adc976e6907c77897e777d97674dd3` |
| TLSH | `T1DB464C03EC9555E9C0AAE6308672D253BA71BC456B3527D32F60F7792F72BC0AA78350` |
| TELFHASH | `t123528c715dbc34b5a696da11f3a6b474963329a062f834f05073ad85ffc1e801caac77` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Jova61Sl6l1FIsVm/MU5AVzeHA81sXCZkTQQqMzPImFmasMwPKOKDKWS5Ev:JGdeiGA8OX+HMOIoEv` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_034_94cbe76e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94cbe76e3fa1bf0e32ba1f13cd2a07dff3dde73a58062a8193ecaa67fd77958a"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:45"
  condition:
    hash.sha256(0, filesize) == "94cbe76e3fa1bf0e32ba1f13cd2a07dff3dde73a58062a8193ecaa67fd77958a"
}
```

### Sample 35: `aa5e4fd7404d33c2`

| Field | Value |
|---|---|
| SHA-256 | `aa5e4fd7404d33c224292633f752c820c7e3d8f5bb1ebcd47f6871931b39335a` |
| Family label | `DDoSAgent` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:41` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc6f62788828253c3e6205b0f13a5ef6` |
| SHA-1 | `b3770c17aefa6a892d2bb4f653f6d0b20047d5b2` |
| SHA-256 | `aa5e4fd7404d33c224292633f752c820c7e3d8f5bb1ebcd47f6871931b39335a` |
| SHA3-384 | `30eae3a87f276223eeb94a6f3ad84e3fd4474b734caa5d6433f1fe6a3836f0f59898f33bc56892aaa302c5e19a71af3e` |
| TLSH | `T1F7464B42FB082F95C964493389F74E9127A26D556B31A783E704F27EA8F33060F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:7JWgarYiie3u1WuEGrLnBjzDI6O6dEcXnHRZ05+pZ5EK:dWgarYXe3u1xEG3nBrTEmPEK` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_035_aa5e4fd7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa5e4fd7404d33c224292633f752c820c7e3d8f5bb1ebcd47f6871931b39335a"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:41"
  condition:
    hash.sha256(0, filesize) == "aa5e4fd7404d33c224292633f752c820c7e3d8f5bb1ebcd47f6871931b39335a"
}
```

### Sample 36: `ce56e2af3d6d91b8`

| Field | Value |
|---|---|
| SHA-256 | `ce56e2af3d6d91b8c73bf8acaf954674cbd20c7f20b2af9d9457ba57d83d110e` |
| Family label | `unknown` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `45c4bff07c9bdcfb0e730bde69027e6f` |
| SHA-1 | `7c5037f4da9bdb26ed21bd468334942abf352dee` |
| SHA-256 | `ce56e2af3d6d91b8c73bf8acaf954674cbd20c7f20b2af9d9457ba57d83d110e` |
| SHA3-384 | `502ba0dfd64b11d61dd1571ed1cff27025ebce604a1843f2ed127847d139cf08572ef827e8aa6dde6ea69b24ebd70b5b` |
| TLSH | `T176565A45FC1D7462E6C976352F7652953239BC089F82C3236618BB7DAAF2358CF23261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:LPZ8xZSMOKqWcYEvQRK0M7VtLXk+EWFBjcMP35Ez:Lx8xUMO6YvQRK0iVtTp4MxEz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_ce56e2af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce56e2af3d6d91b8c73bf8acaf954674cbd20c7f20b2af9d9457ba57d83d110e"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:36"
  condition:
    hash.sha256(0, filesize) == "ce56e2af3d6d91b8c73bf8acaf954674cbd20c7f20b2af9d9457ba57d83d110e"
}
```

### Sample 37: `7674af6c6e2b3552`

| Field | Value |
|---|---|
| SHA-256 | `7674af6c6e2b3552265190dfd9ad528baa81354dcf609d91b6b4bde283895673` |
| Family label | `DDoSAgent` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:32` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8cadfb81a8db20f38881a3000f781578` |
| SHA-1 | `d0ab83efc718a1c2deb4982778c6008b35716cc5` |
| SHA-256 | `7674af6c6e2b3552265190dfd9ad528baa81354dcf609d91b6b4bde283895673` |
| SHA3-384 | `80db91ddaa12756e9f3f4f278e4fe3a31ad44fec3713bf4acedd7c781639b7e5238d4c918484dc267f7f03438d32589e` |
| TLSH | `T1C466E805BCC42BA6C46C4B7590FEC95622709D144AF14A3626A4FBEDBCB62397F078DC` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:qcT2uE5o0QNGE1pTAR4+oa+eDEbPwlghLX6WS0tF5EQ:FMR4S4NzRt7EQ` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_037_7674af6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7674af6c6e2b3552265190dfd9ad528baa81354dcf609d91b6b4bde283895673"
    family = "DDoSAgent"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:32"
  condition:
    hash.sha256(0, filesize) == "7674af6c6e2b3552265190dfd9ad528baa81354dcf609d91b6b4bde283895673"
}
```

### Sample 38: `8dc0c19819f6feae`

| Field | Value |
|---|---|
| SHA-256 | `8dc0c19819f6feae65b46db9628717ee7858f3f4ecc7ba29f82a325127d01f13` |
| Family label | `unknown` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a58c79057591f3de1be789414a5ee1d5` |
| SHA-1 | `befcefb00b2090bfcd24153900e15d9760f12b0e` |
| SHA-256 | `8dc0c19819f6feae65b46db9628717ee7858f3f4ecc7ba29f82a325127d01f13` |
| SHA3-384 | `8f10b87ab5ca68bb3f5664ed608021bd308e3dd0b542c674c047c09dcbdfaa39c1bf607dfb0a245c2584487c47fe1427` |
| TLSH | `T1438533742697B7DFD24F68F02D76007620A876DADBF1206B14F639F6866380D3B189C6` |
| SSDEEP | `49152:/MbOBR2w3qb4zMGJJFs4F4xat/BavQt7YscloZnj:/9T36aJa4ZsQtBj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_8dc0c198
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8dc0c19819f6feae65b46db9628717ee7858f3f4ecc7ba29f82a325127d01f13"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:28"
  condition:
    hash.sha256(0, filesize) == "8dc0c19819f6feae65b46db9628717ee7858f3f4ecc7ba29f82a325127d01f13"
}
```

### Sample 39: `72b9f536e4c3c7f6`

| Field | Value |
|---|---|
| SHA-256 | `72b9f536e4c3c7f6cd53bb9f67c292f99209f41ed081b85a401566ab38dd19b1` |
| Family label | `DDoSAgent` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:26` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37b697daad441d5069dc50d1f745567e` |
| SHA-1 | `df26af161f2a7f5c199d313413000564b61312b2` |
| SHA-256 | `72b9f536e4c3c7f6cd53bb9f67c292f99209f41ed081b85a401566ab38dd19b1` |
| SHA3-384 | `618ff15f4eba49d9b55365b5701c175c728b2d371464a93d0db9919c636fbd59db906defd45b2eb81cd6a0a2f50c4855` |
| TLSH | `T123461897B9D24942C4E43A7BBCBD81C432630EBA9B8B52565D05FE3C3ABE1D90E35314` |
| TELFHASH | `t113e0d8f55f6e33cc17d1c4880a5a066dcedc35f813407b4c8f1a371b4a624cb319862a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:EjvXmLvTh/838wbVgTahJG0tHTXKLpMttPqA32aNM3+xTN16W0V3SJ5E9:EjOlyKTCJG0W13+4yE9` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_039_72b9f536
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72b9f536e4c3c7f6cd53bb9f67c292f99209f41ed081b85a401566ab38dd19b1"
    family = "DDoSAgent"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:26"
  condition:
    hash.sha256(0, filesize) == "72b9f536e4c3c7f6cd53bb9f67c292f99209f41ed081b85a401566ab38dd19b1"
}
```

### Sample 40: `37d08a7f43bc8018`

| Field | Value |
|---|---|
| SHA-256 | `37d08a7f43bc80184f30cff223b6b3c5eadca7d928395d9300ab18d1eb9be35b` |
| Family label | `unknown` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:26` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ec2c5018882247caa82186cf078e094` |
| SHA-1 | `91fb8502ff6c58ca6fc5f7536c31c5bd276fa430` |
| SHA-256 | `37d08a7f43bc80184f30cff223b6b3c5eadca7d928395d9300ab18d1eb9be35b` |
| SHA3-384 | `215f2436a0c0425f4f5cd3c22636e4e23fbb2c3f50485aa8a3d008a406ebd6118162d27705a79734ea24d26fa052e242` |
| TLSH | `T16856F8C1ED91D28AC63D6D31EFD6EFDCE26A2E315D885A4AD9C8F33E1CB214480E5560` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:p+2fBYhdM0H11wUwbGplA/1zT8lmTSh8133E1g7AevhGBhqDHHDt5Eq:p+2fBYhdzH11GbGpIilmmcOqDnDjEq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_37d08a7f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37d08a7f43bc80184f30cff223b6b3c5eadca7d928395d9300ab18d1eb9be35b"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:26"
  condition:
    hash.sha256(0, filesize) == "37d08a7f43bc80184f30cff223b6b3c5eadca7d928395d9300ab18d1eb9be35b"
}
```

### Sample 41: `3ae3301b760aa772`

| Field | Value |
|---|---|
| SHA-256 | `3ae3301b760aa772a5ccfb1d3000e66b986c7a7dcbe7df263b5b27bcfde4615f` |
| Family label | `unknown` |
| File name | `14` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:22` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f8d14a3db80d70d1193d1a72d338b6f` |
| SHA-1 | `2d6e3ee135681c8b28e203b156ffae57bf2c28a9` |
| SHA-256 | `3ae3301b760aa772a5ccfb1d3000e66b986c7a7dcbe7df263b5b27bcfde4615f` |
| SHA3-384 | `2e625e6c66494480df796b4b6e9a46b2032fbb3cbe392322bc802cd3fd4eb0eaf058ff85b6a1375db931ac3aa47a096d` |
| TLSH | `T17F566B0EFD648F61C6A403B689B902881371AD036FC74B03A239F77CBDB66D4DD46A95` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:0Mo9OV6yvdwWIFJJ3PS2PcT5ahrxgF3wS8p1ERkg5En:pV4WIFJJ3PS2tslEn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_3ae3301b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ae3301b760aa772a5ccfb1d3000e66b986c7a7dcbe7df263b5b27bcfde4615f"
    family = "unknown"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:22"
  condition:
    hash.sha256(0, filesize) == "3ae3301b760aa772a5ccfb1d3000e66b986c7a7dcbe7df263b5b27bcfde4615f"
}
```

### Sample 42: `87d99a8f0f70a6a1`

| Field | Value |
|---|---|
| SHA-256 | `87d99a8f0f70a6a166c7f675a81ca2372c0af3981132b735d347a4ee5d33bae4` |
| Family label | `unknown` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7af0b1cd1ee43d364c5660202bda2dcf` |
| SHA-1 | `4555d93eaf61489a9d3be0f7e5b6143d8e10b75b` |
| SHA-256 | `87d99a8f0f70a6a166c7f675a81ca2372c0af3981132b735d347a4ee5d33bae4` |
| SHA3-384 | `324da1be1bc7d1e92d00fc20621a643f696a7d0d74d8354ef90080f334b83c0384b8b51fc46de7d1f7392ec20b6f89d4` |
| TLSH | `T1BB8533EAB4319870712958B7FA7EBB3A502864FC4D2CF1D9A3F9B2051999C1321F8C57` |
| SSDEEP | `49152:hV5L7rCgcDMubD3ONGRN680Z2+MUrzwDnwqL:hznOBYuPOcRN680g+MUrzwDn1L` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_87d99a8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87d99a8f0f70a6a166c7f675a81ca2372c0af3981132b735d347a4ee5d33bae4"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:19"
  condition:
    hash.sha256(0, filesize) == "87d99a8f0f70a6a166c7f675a81ca2372c0af3981132b735d347a4ee5d33bae4"
}
```

### Sample 43: `e0e8842d42287475`

| Field | Value |
|---|---|
| SHA-256 | `e0e8842d422874755efe7dafa1ed0f3e85092b5124bfc8a667a85e25ed199e1d` |
| Family label | `unknown` |
| File name | `xlite` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:17` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `451a7c303b5d1ef84b3e2ba1324feb8a` |
| SHA-1 | `9aed65fc352b76ad53163c7403bb4d59160feb4b` |
| SHA-256 | `e0e8842d422874755efe7dafa1ed0f3e85092b5124bfc8a667a85e25ed199e1d` |
| SHA3-384 | `1f0f8eee986db71f29b7f74f884702a20e30d9130bdcec68cad879eec2f8562ad281f3efe13815e4e77abf534f62db90` |
| TLSH | `T133564B13ED9555E5C0AAE23086729253BA717C496B3523D33FA0F7382F76BD06AB9340` |
| TELFHASH | `t1fc529c714dbc7475a29ada11f3a3b4b4863719a532f838f05023ad95ffc1e801caa877` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:V6CCSoawLj/xeCg5gkqa9p9tgQqn38QGqRBQlL27C3EKkQOSksM5PKOKDKWT5E0:VVJ9Tgf8QNRX2eIlE0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_e0e8842d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0e8842d422874755efe7dafa1ed0f3e85092b5124bfc8a667a85e25ed199e1d"
    family = "unknown"
    file_name = "xlite"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:17"
  condition:
    hash.sha256(0, filesize) == "e0e8842d422874755efe7dafa1ed0f3e85092b5124bfc8a667a85e25ed199e1d"
}
```

### Sample 44: `b6afc64722fd7620`

| Field | Value |
|---|---|
| SHA-256 | `b6afc64722fd762053f906abb47c8f7c3630e69799c865bf94b8c122c3d20674` |
| Family label | `unknown` |
| File name | `13` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:13` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `26b27f85af9b0e075e42b17cf83b887b` |
| SHA-1 | `82625afc2764e88d186a9ef401cf3871e28cf79b` |
| SHA-256 | `b6afc64722fd762053f906abb47c8f7c3630e69799c865bf94b8c122c3d20674` |
| SHA3-384 | `52eaa97367bb1ff1c7bbf3807c939463abc72b998310855ffca441ee2c3f0d6ce176acf7e97c99cd21c120aef76f780a` |
| TLSH | `T16266F6C1E9A1D24AC63D6D31EFD6EFD8E26A2F315C885A4AC9C8F73E1CB314580B5560` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:r7P40v8ZIpKg6AS2oanXBdw3Rm9iiOk7fck33ED8HdgmZNLHnkezZHHDt5E7:r7P40v8ZuKjAJnqmkDyzrZnDjE7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_b6afc647
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6afc64722fd762053f906abb47c8f7c3630e69799c865bf94b8c122c3d20674"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:13"
  condition:
    hash.sha256(0, filesize) == "b6afc64722fd762053f906abb47c8f7c3630e69799c865bf94b8c122c3d20674"
}
```

### Sample 45: `f0d352c943a61868`

| Field | Value |
|---|---|
| SHA-256 | `f0d352c943a61868fe9e8b2cfb6b6b6d3d5e1cb588d24a4ca15e663d6f79b552` |
| Family label | `unknown` |
| File name | `8` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d33d290903640a7ff1af87a7892055a9` |
| SHA-1 | `969bb899a39814756eae91cbfce38c8b751b794a` |
| SHA-256 | `f0d352c943a61868fe9e8b2cfb6b6b6d3d5e1cb588d24a4ca15e663d6f79b552` |
| SHA3-384 | `8b3dc0269df34dc2a68885a6565bb0cbeb2c39c84d8b169b2dac38f961972c94f87faa51b6237346652ecde139c157c6` |
| TLSH | `T15166E908AD843BEAC42C4B7454EACA5222705D144AF14B7A25A5FFEDBC772797F0788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:IAOLTtIC34bPlKCFs8zEkQ1F1FNNp8btqkU1S0Hg5En:RO+Fs8wkQ7Z1yEn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_f0d352c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0d352c943a61868fe9e8b2cfb6b6b6d3d5e1cb588d24a4ca15e663d6f79b552"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:09"
  condition:
    hash.sha256(0, filesize) == "f0d352c943a61868fe9e8b2cfb6b6b6d3d5e1cb588d24a4ca15e663d6f79b552"
}
```

### Sample 46: `82c4a652e2a70158`

| Field | Value |
|---|---|
| SHA-256 | `82c4a652e2a70158b4bbdb244e52797c0f05dd1a6098790b044cf1b6b48ca8c7` |
| Family label | `unknown` |
| File name | `l10` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `86389d27e8e99a81c74ef3768583c189` |
| SHA-1 | `38463743639ccd201971da620158c39e17b394d0` |
| SHA-256 | `82c4a652e2a70158b4bbdb244e52797c0f05dd1a6098790b044cf1b6b48ca8c7` |
| SHA3-384 | `8affa25a2b633384ec782cb94c8dcfc753adedaccfd726066508845525a8321e19daba8285c947a62261018cb30673d4` |
| TLSH | `T12A561910AEC26F66C19C137455EE625663543E458A91033323B8E7FC3EB773CAF9A948` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:bFphHRCoLyy3SQuvtmdvFSan08nHGb0rbGmOQRS5EJ:bLhxLLyy3SQuvcWRSqmroEJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_82c4a652
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82c4a652e2a70158b4bbdb244e52797c0f05dd1a6098790b044cf1b6b48ca8c7"
    family = "unknown"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:05"
  condition:
    hash.sha256(0, filesize) == "82c4a652e2a70158b4bbdb244e52797c0f05dd1a6098790b044cf1b6b48ca8c7"
}
```

### Sample 47: `81ced61d2585b87d`

| Field | Value |
|---|---|
| SHA-256 | `81ced61d2585b87de20e060cd5f41f94c1b77270ead099ef4ba64d964607be77` |
| Family label | `DDoSAgent` |
| File name | `l9` |
| File type | `elf` |
| First seen | `2026-12-07 07:07:02` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db2765a1f92d9dd6468ced5e9046dbc2` |
| SHA-1 | `c533eff83bfe4ca77af1910a49fb33d8cc3d6dbc` |
| SHA-256 | `81ced61d2585b87de20e060cd5f41f94c1b77270ead099ef4ba64d964607be77` |
| SHA3-384 | `d29fd75f51bdca12b45f0ebd0a10c6f458ca2bd060b33b48eae2d647b1d5baf3c01245e7a1b5fcdd4a24c40c36b67039` |
| TLSH | `T13C56F7627F54EE0FE69521348ABAC23533E53E1181F060368616FB1D1EBE2B09D5BDD8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:OGWj16zHYlkIhHI5ZvY69HSbWubR7hHHEt5EY:OGUk2frThhnEjEY` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_047_81ced61d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81ced61d2585b87de20e060cd5f41f94c1b77270ead099ef4ba64d964607be77"
    family = "DDoSAgent"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:02"
  condition:
    hash.sha256(0, filesize) == "81ced61d2585b87de20e060cd5f41f94c1b77270ead099ef4ba64d964607be77"
}
```

### Sample 48: `f2b2a8fe0a9812b8`

| Field | Value |
|---|---|
| SHA-256 | `f2b2a8fe0a9812b8f30b27e879e979485652edb317065ba934bb714be9cbdcf0` |
| Family label | `unknown` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:59` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5635f35cf54245c795d37242e3dfc543` |
| SHA-1 | `3b20e73bef543be2ab191c77f09666de7e1f65b6` |
| SHA-256 | `f2b2a8fe0a9812b8f30b27e879e979485652edb317065ba934bb714be9cbdcf0` |
| SHA3-384 | `44b82b0d6fe250f77de2f377837d91ff93d897eede3e7326fc6775136f832e6da109aafb3f3ae46e3caac435ec606689` |
| TLSH | `T1FE8533D824C12E84EF85D2FE8BCDB6E73776B74841DF73309A156A4C316980E5A34EA1` |
| SSDEEP | `49152:nfyXZq5ktVgxJGdQJ1/+aOSCPOEZQS8Gc:nr5maeQJ1mbPDdc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_f2b2a8fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2b2a8fe0a9812b8f30b27e879e979485652edb317065ba934bb714be9cbdcf0"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:59"
  condition:
    hash.sha256(0, filesize) == "f2b2a8fe0a9812b8f30b27e879e979485652edb317065ba934bb714be9cbdcf0"
}
```

### Sample 49: `0fc41e74c5014b75`

| Field | Value |
|---|---|
| SHA-256 | `0fc41e74c5014b75512ee6f09d29884011d387694aa4c6fc4fb4696bdbaf0c51` |
| Family label | `DDoSAgent` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:56` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `29f1a48103c01ee00f57e21cc1b5cd5f` |
| SHA-1 | `51e45cbb2ff1418c8a007ed876f0daef27bd7760` |
| SHA-256 | `0fc41e74c5014b75512ee6f09d29884011d387694aa4c6fc4fb4696bdbaf0c51` |
| SHA3-384 | `9482eef121b7c740875b0254ece46d594384101545a79cba77b18d894a076706e7876e43370382fdaf764314cad9e992` |
| TLSH | `T12B7533BEC7D29961DA814EF3A7493EC0A8D183789FC9161FE3A06B5C7CA315E5119C83` |
| SSDEEP | `49152:yVqibVC+2cxFDZONncDRPiTm4b9IsRP5GpNK9e:yVqrcHQ1cDRPiVqNKQ` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_049_0fc41e74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fc41e74c5014b75512ee6f09d29884011d387694aa4c6fc4fb4696bdbaf0c51"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:56"
  condition:
    hash.sha256(0, filesize) == "0fc41e74c5014b75512ee6f09d29884011d387694aa4c6fc4fb4696bdbaf0c51"
}
```

### Sample 50: `34192feeb2dd1d28`

| Field | Value |
|---|---|
| SHA-256 | `34192feeb2dd1d2875aa121eb7a417495aa5a7979681b85be07c515a298d67a8` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:54` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fce4d64f49c988ee3d86f009bccfaff7` |
| SHA-1 | `7a95100941e622d9438ab231141f86979e33f5f6` |
| SHA-256 | `34192feeb2dd1d2875aa121eb7a417495aa5a7979681b85be07c515a298d67a8` |
| SHA3-384 | `abfc1c25f49d51ea09cf77a73841943cdd4f50f496d96da54224ffa413a129ea72dee63e8fb5fddbcd4fa4f26ce5d36c` |
| TLSH | `T1438533E2034D745EE26B11624521BDDC54E0F12D8B5DCF6ED98281F03EE29EA61B90BB` |
| SSDEEP | `49152:a5sxOkZv+KDT6FtZmrC+PbyMvVgYCFuD8k:qsx31duFtErCU0S8k` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_34192fee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34192feeb2dd1d2875aa121eb7a417495aa5a7979681b85be07c515a298d67a8"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:54"
  condition:
    hash.sha256(0, filesize) == "34192feeb2dd1d2875aa121eb7a417495aa5a7979681b85be07c515a298d67a8"
}
```

### Sample 51: `a480ced125dbc1d3`

| Field | Value |
|---|---|
| SHA-256 | `a480ced125dbc1d3471b52b3d623184562f85b2a0546b0eb44da95984feedc54` |
| Family label | `unknown` |
| File name | `xfull` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:51` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3535d050702a997475e8622e3aa467b4` |
| SHA-1 | `0936bea72c92c4d7fbf59e8b2e5b74136cea071c` |
| SHA-256 | `a480ced125dbc1d3471b52b3d623184562f85b2a0546b0eb44da95984feedc54` |
| SHA3-384 | `f16095cc9eb7aea28aec604052c5ccc51584d36bd22f609677a86390e2738f5c3439268f375122fa0a680bbb1e63558a` |
| TLSH | `T1AA564A03ECA555E9C1ADE1348A629262BB717C496B3123D33F50F7782F76BC0AA79704` |
| TELFHASH | `t10b324b705ebc3874b6a5da2173a6b974563729a166fc38f11023ad85ffc1e801ca2c37` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:QzBS5u7Sf3TtJDYizpWK6jm1LPRPrm/1NUiZBBnCHrGEkngDYHe4JPKOKDKBbH5n:Q1AGu1LstNrZB4Mz7FEa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_a480ced1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a480ced125dbc1d3471b52b3d623184562f85b2a0546b0eb44da95984feedc54"
    family = "unknown"
    file_name = "xfull"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:51"
  condition:
    hash.sha256(0, filesize) == "a480ced125dbc1d3471b52b3d623184562f85b2a0546b0eb44da95984feedc54"
}
```

### Sample 52: `68349c27b158c979`

| Field | Value |
|---|---|
| SHA-256 | `68349c27b158c9798f73bab30dfebb1662a9216a8d970ebf5a153c1a262d7fb7` |
| Family label | `DDoSAgent` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:48` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a6d04ef834886197e6b612eeb9af268` |
| SHA-1 | `b6cc69475fa0ede02750e8a5463a8455edce9610` |
| SHA-256 | `68349c27b158c9798f73bab30dfebb1662a9216a8d970ebf5a153c1a262d7fb7` |
| SHA3-384 | `61b260c0a5dfdaf1bea38f8047e94ceb009247fa3ba69ec460b2269f696dacf3e5dbd9ce6e175231d0a5c4f52251fb4e` |
| TLSH | `T1DE466C0AFD558F61C6A403B689F812846370AD02AFC75713A234F73CBCB7798EE56685` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:EXqcxPmvV/bUuME7VO3xInKTErWGEXwY8p1E7jiUkw5Ey:ODxuJYuME7VibG8Ey` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_052_68349c27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68349c27b158c9798f73bab30dfebb1662a9216a8d970ebf5a153c1a262d7fb7"
    family = "DDoSAgent"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:48"
  condition:
    hash.sha256(0, filesize) == "68349c27b158c9798f73bab30dfebb1662a9216a8d970ebf5a153c1a262d7fb7"
}
```

### Sample 53: `a789fa994bc9a180`

| Field | Value |
|---|---|
| SHA-256 | `a789fa994bc9a180a03947487d2518f669071eb43e4ecf65d9836130a3ac4488` |
| Family label | `CoinMiner` |
| File name | `linux` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:45` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c10c71445b858af1ccc96aba91fee816` |
| SHA-1 | `5241818d088af9dd63a241838e3d19adbf0698b1` |
| SHA-256 | `a789fa994bc9a180a03947487d2518f669071eb43e4ecf65d9836130a3ac4488` |
| SHA3-384 | `80f112f4e3ea0d27e0f620b2e59361e694b2df2f50a003044d292ec49ce0b81939e976e630b787d719b78b825736ef5f` |
| TLSH | `T1F4D54B47B6F354FCC1AAC834475BD5A3BD3078A442217A7F7588EA312F66E205B2DB21` |
| TELFHASH | `t1d2021eb08af931b062e6c91af362f1756b7328a552fd36b01522bd95df90f850c7ac13` |
| SSDEEP | `49152:tHH5KWEsfYq2DuYGAuX28l3vXGFjIun9Ln4xqI8YP90F5TilKH/IQeeN+23wTxsG:9TfYq2D0D2hlyq1YP94fIQP+23wN` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_053_a789fa99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a789fa994bc9a180a03947487d2518f669071eb43e4ecf65d9836130a3ac4488"
    family = "CoinMiner"
    file_name = "linux"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:45"
  condition:
    hash.sha256(0, filesize) == "a789fa994bc9a180a03947487d2518f669071eb43e4ecf65d9836130a3ac4488"
}
```

### Sample 54: `3b592ef93574c26d`

| Field | Value |
|---|---|
| SHA-256 | `3b592ef93574c26d0bfe5feae1c1db343ac5f9916dfd7b31ce67e8d52fb02755` |
| Family label | `DDoSAgent` |
| File name | `l11` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5915841e4886229a026e631e99cb0f1` |
| SHA-1 | `5e660ae334eb11a7806914d97b641b98d52bb2f0` |
| SHA-256 | `3b592ef93574c26d0bfe5feae1c1db343ac5f9916dfd7b31ce67e8d52fb02755` |
| SHA3-384 | `4c14c399fe011736c2c36b23c1cbef05f9d07caf5dc27930dfa27725be2f3406e4b6603f35321659b0776a79d36e8520` |
| TLSH | `T10675339B902CC446C712AE967B9CAF66F3E66F5F120042A778BAE541C4BF08C3CDD525` |
| SSDEEP | `24576:H6QY4zLnMV4V3OrFpaBtmvQORci+5dn2kGX1sd8BHEDKRTIsl+rQPt:H6v4zLEoBIvQOHs2z188BHsKRTIXe` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_054_3b592ef9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b592ef93574c26d0bfe5feae1c1db343ac5f9916dfd7b31ce67e8d52fb02755"
    family = "DDoSAgent"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:42"
  condition:
    hash.sha256(0, filesize) == "3b592ef93574c26d0bfe5feae1c1db343ac5f9916dfd7b31ce67e8d52fb02755"
}
```

### Sample 55: `5f17786bd042dec5`

| Field | Value |
|---|---|
| SHA-256 | `5f17786bd042dec5fe3bd5866015a1691d3c0ef203d1782996d022de8507c360` |
| Family label | `unknown` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d1ec47377548606ea4915a2b56885a4` |
| SHA-1 | `7639f2e31fe2f36f2a7a26062f0704ec9e90c12e` |
| SHA-256 | `5f17786bd042dec5fe3bd5866015a1691d3c0ef203d1782996d022de8507c360` |
| SHA3-384 | `b727f987d0622a1eb3ff48cec695471020653553448b8426c37bd1af88a4bf9abc34887a244f5326f83e8657e372ce79` |
| TLSH | `T1BD853332EFE6B46C06349D99DF9086094C16A74EC3DE33697D125B316FB25A6703E02D` |
| SSDEEP | `49152:MRIXxSsFz0JVw8t0Ji6zhoHUOt1hs3PnpPBFaLjcI:/xSsYwQOi6zeHRLqpPBzI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_5f17786b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f17786bd042dec5fe3bd5866015a1691d3c0ef203d1782996d022de8507c360"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:39"
  condition:
    hash.sha256(0, filesize) == "5f17786bd042dec5fe3bd5866015a1691d3c0ef203d1782996d022de8507c360"
}
```

### Sample 56: `cc1ebd866acf9986`

| Field | Value |
|---|---|
| SHA-256 | `cc1ebd866acf998658146fa7e173b680bbdd036738faafc17de3db87d59e09fb` |
| Family label | `unknown` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d329b85c10cbccbb2fa405788acb5e28` |
| SHA-1 | `8ae6666fed7ad1ce1e6d5d6167b58afa38515c32` |
| SHA-256 | `cc1ebd866acf998658146fa7e173b680bbdd036738faafc17de3db87d59e09fb` |
| SHA3-384 | `576e572e7ab4d00766d95a7d66e3e84070a7491ec6826940664800e8b7a6a0aba1ee67493e6bc6c909712e846f53db6b` |
| TLSH | `T1D77533329E6670A0D7F8C62BA71977012BC2B12AD1896741F6ABC4115C3F7BDB1C634B` |
| SSDEEP | `24576:3vlaE9/ZExFTQVwIc901r+wvg1MLMB2Z5Mj32uQgwzRFK9Pz6CIHHosG:flaETE7TVl21TV95xuozSlbInxG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_cc1ebd86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc1ebd866acf998658146fa7e173b680bbdd036738faafc17de3db87d59e09fb"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:37"
  condition:
    hash.sha256(0, filesize) == "cc1ebd866acf998658146fa7e173b680bbdd036738faafc17de3db87d59e09fb"
}
```

### Sample 57: `ac4a89200855eef3`

| Field | Value |
|---|---|
| SHA-256 | `ac4a89200855eef3b4f137a6681de40d234a5a871228615ff1dc3fa248441a05` |
| Family label | `unknown` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `830ce7ffbd51c54beb0878a3407bfa7d` |
| SHA-1 | `469eb9e36661b6a84a0beade4265d7043291b58f` |
| SHA-256 | `ac4a89200855eef3b4f137a6681de40d234a5a871228615ff1dc3fa248441a05` |
| SHA3-384 | `a14946180ed102bc3d1c1bbbbf108b889a8094f03ba70114fd0c7e355b74597ca93fe0fdd5ad13a66b391268300b6406` |
| TLSH | `T1C87533E3C3D6AD9159C08EE27B3E80E44A27B417EC354817D94702EB3C4592B6F7356A` |
| SSDEEP | `49152:Ui1PM5BTe5atOQGt37PbbwhRaE9jSUAJ8ZfI:pPM5EEpA7Pbbw9XAeZfI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_ac4a8920
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac4a89200855eef3b4f137a6681de40d234a5a871228615ff1dc3fa248441a05"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:34"
  condition:
    hash.sha256(0, filesize) == "ac4a89200855eef3b4f137a6681de40d234a5a871228615ff1dc3fa248441a05"
}
```

### Sample 58: `dac5910cc3579cda`

| Field | Value |
|---|---|
| SHA-256 | `dac5910cc3579cda4ebe28e6c574c9779f793ff25afef32795afe1ddc3a37752` |
| Family label | `DDoSAgent` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `57c4d6ff93a077e32854def16409269b` |
| SHA-1 | `bc97f9fab9d0b972f0cf734da7182b8c240f69ff` |
| SHA-256 | `dac5910cc3579cda4ebe28e6c574c9779f793ff25afef32795afe1ddc3a37752` |
| SHA3-384 | `eeba3257d8ccd54ac845c016043ba5b2ddd044615a1320932a30d200b304df5ac8137d820e9323e676f0f843d8a18ead` |
| TLSH | `T1D075339CBAAFF842EF54EF59F54BDF5F2114015E7232A80163C47891BC83A5F4B2AA50` |
| SSDEEP | `49152:MGklTKcpjfxfndCMts0KV1M4gpZr/pjPyFrgaiLf+h0m:YlTXd5GWTPyFu40m` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_058_dac5910c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dac5910cc3579cda4ebe28e6c574c9779f793ff25afef32795afe1ddc3a37752"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:31"
  condition:
    hash.sha256(0, filesize) == "dac5910cc3579cda4ebe28e6c574c9779f793ff25afef32795afe1ddc3a37752"
}
```

### Sample 59: `0086dfeddd65b61f`

| Field | Value |
|---|---|
| SHA-256 | `0086dfeddd65b61f33dda2538d7c0ab7c1061410c9bd3e4033988229ba80e6a5` |
| Family label | `DDoSAgent` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `368cc6d663c94153143faab3720d30d7` |
| SHA-1 | `de52e603c4414565bbdb18cee34dae4f8e0a4836` |
| SHA-256 | `0086dfeddd65b61f33dda2538d7c0ab7c1061410c9bd3e4033988229ba80e6a5` |
| SHA3-384 | `75e11940995340b011001dc2bf1fffe163df896c3cb84332f5753995d21c62b4131b3bb98ab6a1c10b15f3dfc7e979eb` |
| TLSH | `T16095337D5047F8FF8F29BCAC1F18A18570584F5A6313E435A1EC36C8C22658DEA8D5AA` |
| SSDEEP | `49152:BdirmE+0xPnnhCaed+25sXCc+Ca0+ZHawZB2a3Pm70Bt97:nirmCFnhCqbSc+JHa2/Q0Bz7` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_059_0086dfed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0086dfeddd65b61f33dda2538d7c0ab7c1061410c9bd3e4033988229ba80e6a5"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:28"
  condition:
    hash.sha256(0, filesize) == "0086dfeddd65b61f33dda2538d7c0ab7c1061410c9bd3e4033988229ba80e6a5"
}
```

### Sample 60: `59c4a3e738363441`

| Field | Value |
|---|---|
| SHA-256 | `59c4a3e738363441d8b2724a457cff6503b5212977e1a89e6740c4e6eeed2e55` |
| Family label | `DDoSAgent` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c40000f180258170163e03849d61538` |
| SHA-1 | `9065ad1f38ed6e1e2ecddce2db61e279f09c55b9` |
| SHA-256 | `59c4a3e738363441d8b2724a457cff6503b5212977e1a89e6740c4e6eeed2e55` |
| SHA3-384 | `3547f13c2b9eb34edefe31eebd551cfa1ac700afb3caa3f852f654e8f983f145480237d846a5d7ca6eaa0a72c7e03984` |
| TLSH | `T1F67533D1C358C695B332A4341EE88DFE810AA815A2487C5CEF37BCA77E194C76B19F52` |
| SSDEEP | `49152:n+yhtUry4OnVUHo550N2+9OYKpbQpWqp94hVViNy46NmLeyj:n+mK+5Vp550NIYKEv4nhmL5j` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_060_59c4a3e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59c4a3e738363441d8b2724a457cff6503b5212977e1a89e6740c4e6eeed2e55"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:26"
  condition:
    hash.sha256(0, filesize) == "59c4a3e738363441d8b2724a457cff6503b5212977e1a89e6740c4e6eeed2e55"
}
```

### Sample 61: `89d9cc6c06dba2ff`

| Field | Value |
|---|---|
| SHA-256 | `89d9cc6c06dba2ff914af3dfb1d9b10aa3c95226eddab37bcb4c284a7bc623fd` |
| Family label | `unknown` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f95ab8fde1ad2a3926f2f5c9bd2c70f7` |
| SHA-1 | `698113ee40bb94add10db9c485be7f7e9943dfab` |
| SHA-256 | `89d9cc6c06dba2ff914af3dfb1d9b10aa3c95226eddab37bcb4c284a7bc623fd` |
| SHA3-384 | `e2f01b75484d4bb3858e82e7d64413052a77da88b1e93a2581d73ca6b2e7e8297b9f88243d340bbea49b773a8fdb5329` |
| TLSH | `T1EE8533476C549DC3D79FE06196038DC29E3AF5BCBD03C0D8B56C5DE4AB606342EAA29C` |
| SSDEEP | `49152:GcU+ZbK/hVwcyQnU+xRW5r3gqnVYDn5H5o8zG:GZLZgQU+xReVYD5H9zG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_89d9cc6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89d9cc6c06dba2ff914af3dfb1d9b10aa3c95226eddab37bcb4c284a7bc623fd"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:23"
  condition:
    hash.sha256(0, filesize) == "89d9cc6c06dba2ff914af3dfb1d9b10aa3c95226eddab37bcb4c284a7bc623fd"
}
```

### Sample 62: `5fed75541e3b8ef9`

| Field | Value |
|---|---|
| SHA-256 | `5fed75541e3b8ef91e474c5e934a8d8cbca94922f1eced45ef8492eeb714766a` |
| Family label | `DDoSAgent` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8eb93c73706c786bd3636ecd5f302b52` |
| SHA-1 | `66b1ab27a43120ec19a741ee20f41de885f6c9dc` |
| SHA-256 | `5fed75541e3b8ef91e474c5e934a8d8cbca94922f1eced45ef8492eeb714766a` |
| SHA3-384 | `0d87fa04e6bac65541edc9ec611b29b7513bb81b72107fcefa23bf686dccc58c407cfc5b532d0491541f034f9649cf2c` |
| TLSH | `T1F8753389F43028FE54C56086A8BB78AB2B5022ECFEA627AD1E50F5305D7152D504FFDE` |
| SSDEEP | `49152:Z9hRAEIcJgu+7NLgdv9XR1xfTKz/V2Xm8tbwteRwQC:ZmTVgdVXZi/V2XmXv` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_062_5fed7554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fed75541e3b8ef91e474c5e934a8d8cbca94922f1eced45ef8492eeb714766a"
    family = "DDoSAgent"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:20"
  condition:
    hash.sha256(0, filesize) == "5fed75541e3b8ef91e474c5e934a8d8cbca94922f1eced45ef8492eeb714766a"
}
```

### Sample 63: `0dd25560b34f1d5f`

| Field | Value |
|---|---|
| SHA-256 | `0dd25560b34f1d5fc3592db83481a02e9a14e249f9797e46f33baa596cc914e6` |
| Family label | `DDoSAgent` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:19` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `093824c327668f054ffd300c41a7889a` |
| SHA-1 | `be3bc8a03f384d022e29c599352400fc5d13d3b2` |
| SHA-256 | `0dd25560b34f1d5fc3592db83481a02e9a14e249f9797e46f33baa596cc914e6` |
| SHA3-384 | `aac6837ac32b55ad64314da1749d9bc376f5c63049927e1b27364d4d42fee50e9f08c589d72a14d7724864a4ea65c997` |
| TLSH | `T1C4461710FECB54F6E9031A3114ABE26F63315D058F28DBD7EA507F2AF97B6911836209` |
| TELFHASH | `t162d2e0b3059d94ec67f08407866f7520cff6e4372ae0387159e7b8c19a72d539a36878` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:18FOjEg8ckG4wh3MTWVgv+Ja00f9h0cSGOMk23K8eT3XHNy5EX:MOjEg88rZMmJ0fz0jq2NIEX` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_063_0dd25560
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0dd25560b34f1d5fc3592db83481a02e9a14e249f9797e46f33baa596cc914e6"
    family = "DDoSAgent"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:19"
  condition:
    hash.sha256(0, filesize) == "0dd25560b34f1d5fc3592db83481a02e9a14e249f9797e46f33baa596cc914e6"
}
```

### Sample 64: `29738ff3d0050534`

| Field | Value |
|---|---|
| SHA-256 | `29738ff3d00505340554d45cfe60e518bd5ec74fdd09e6257a533873a56ef649` |
| Family label | `unknown` |
| File name | `9` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:17` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ab02b3c2ecdaf4a754f557b1adec2b2` |
| SHA-1 | `4746b52232d63a199a0fd2925d30d06ab53ba9b5` |
| SHA-256 | `29738ff3d00505340554d45cfe60e518bd5ec74fdd09e6257a533873a56ef649` |
| SHA3-384 | `3e676bdf8384c4aed289369df93e77bff0320bb1a20a26bcb0a67005a11bcd0326c94a30be96c825963dd478a8f21793` |
| TLSH | `T15C6619527F98EE0FD2A431394EB7C23873D53D0181E060369666FB1D2EBE2A09957DD8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:pvsye9DzwIojnfjXSNvvcRv6qnY+M7qbYHHEt5EO:pvsajn5pa2UnEjEO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_29738ff3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29738ff3d00505340554d45cfe60e518bd5ec74fdd09e6257a533873a56ef649"
    family = "unknown"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:17"
  condition:
    hash.sha256(0, filesize) == "29738ff3d00505340554d45cfe60e518bd5ec74fdd09e6257a533873a56ef649"
}
```

### Sample 65: `cd2221ee280aade9`

| Field | Value |
|---|---|
| SHA-256 | `cd2221ee280aade9f9258f9e2eb579b8ff52c2a02ddff5cf4ac93ffe99038a30` |
| Family label | `DDoSAgent` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b4939bfc3c8a1327f8381f6c12850b9d` |
| SHA-1 | `bcdc2d3d18a7d7e0c290401f4554f7963d5e85fa` |
| SHA-256 | `cd2221ee280aade9f9258f9e2eb579b8ff52c2a02ddff5cf4ac93ffe99038a30` |
| SHA3-384 | `0e167b85ca5542fb028d988e1303718762e5efa96c1c1b41c7ccd741ece0267058f1dbd86f83595e6127735c151b1081` |
| TLSH | `T14C7533A5D64A68E0D05FB8904B4E03856D9FCC6A9F972DAE3B1DE8E073CB1503FD5224` |
| SSDEEP | `49152:3/51DzYbEX25mNdyV6iht7a1Nb8zcDJcK18:3/TYbELdw3QDYcDD8` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_065_cd2221ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd2221ee280aade9f9258f9e2eb579b8ff52c2a02ddff5cf4ac93ffe99038a30"
    family = "DDoSAgent"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:14"
  condition:
    hash.sha256(0, filesize) == "cd2221ee280aade9f9258f9e2eb579b8ff52c2a02ddff5cf4ac93ffe99038a30"
}
```

### Sample 66: `8d0cf169d28711ed`

| Field | Value |
|---|---|
| SHA-256 | `8d0cf169d28711ed1cecfda8f7d5949f7b76622825ba460eb53cad90282158ab` |
| Family label | `unknown` |
| File name | `11` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c06474bb694b05c3de7a5a4699b75267` |
| SHA-1 | `6a967137467e122dcb5f72078c7cd0adf2adf2c2` |
| SHA-256 | `8d0cf169d28711ed1cecfda8f7d5949f7b76622825ba460eb53cad90282158ab` |
| SHA3-384 | `0ce27dc58405630156a7659b51c5a63068425d85ec5d2d180cdd0c7a8bf96989f9f0cee3a493d7384714d39985cacf9f` |
| TLSH | `T1D4565B81FB48A126D95B0A324CB30B70B3612D82D1F4896F9709F71F49B26F6994FED4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:EjwiywI2CJ+jy8zSowvxwzducnLE2BGWa73nEjEz:Ejwl2/GW+GdVLRqnfz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_8d0cf169
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d0cf169d28711ed1cecfda8f7d5949f7b76622825ba460eb53cad90282158ab"
    family = "unknown"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:11"
  condition:
    hash.sha256(0, filesize) == "8d0cf169d28711ed1cecfda8f7d5949f7b76622825ba460eb53cad90282158ab"
}
```

### Sample 67: `681b3689f4b609ea`

| Field | Value |
|---|---|
| SHA-256 | `681b3689f4b609eac96f9bf4355698fe09f1f123651696c75eb4f43fcf28df7c` |
| Family label | `unknown` |
| File name | `10` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c5af3ce4625b5e840349dcce179130d9` |
| SHA-1 | `589c4637d2eb1cba6572bcd239c423c3171b349b` |
| SHA-256 | `681b3689f4b609eac96f9bf4355698fe09f1f123651696c75eb4f43fcf28df7c` |
| SHA3-384 | `8561d3e8ce83a12181117222425aa3682926c80b8ec537fb6d8caa5e48bc9741da506d933df0ea87d77668f2aa9ddaa6` |
| TLSH | `T1DD661A25ADC22B56C1DC037945FE626662603E454B95472323F4FBF83A7773CAF4A888` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:SONxRfN/IwACrq0sOK78xnYQ57NbQkKpg5EQ:SanFAwACOQ5HEQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_681b3689
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "681b3689f4b609eac96f9bf4355698fe09f1f123651696c75eb4f43fcf28df7c"
    family = "unknown"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:07"
  condition:
    hash.sha256(0, filesize) == "681b3689f4b609eac96f9bf4355698fe09f1f123651696c75eb4f43fcf28df7c"
}
```

### Sample 68: `e465160bb25db497`

| Field | Value |
|---|---|
| SHA-256 | `e465160bb25db49723ba777042bfaa5f6735bf879204efdcedb38406d31ab6bd` |
| Family label | `DDoSAgent` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-07 07:06:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4dabdfc69086677918bff1d872e79af` |
| SHA-1 | `e4fe74aaf02e0c3b31fde9b2a9e8927783f81428` |
| SHA-256 | `e465160bb25db49723ba777042bfaa5f6735bf879204efdcedb38406d31ab6bd` |
| SHA3-384 | `a70e1b060bfbed35183aaaf8663235d6b3ce8eceb3956581f9641a0e9a8b0691cf79d8c2a5d5218978dc6f368acbfe82` |
| TLSH | `T1128533A3482A449A7E290A2570C72EAC4F7E0F7D439A866CD9D4F25510D6EF03E3D17B` |
| SSDEEP | `49152:7VyvlXW37+hY7bfArFn4hhxU2/LuA1qQqs3uu0jbc8A:p+XW37+SmFsW2zuaqa+O` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_068_e465160b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e465160bb25db49723ba777042bfaa5f6735bf879204efdcedb38406d31ab6bd"
    family = "DDoSAgent"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:04"
  condition:
    hash.sha256(0, filesize) == "e465160bb25db49723ba777042bfaa5f6735bf879204efdcedb38406d31ab6bd"
}
```

### Sample 69: `2d4b8132ececfa51`

| Field | Value |
|---|---|
| SHA-256 | `2d4b8132ececfa519cc5532c52a4afd6de787c9517f0880a7292dba0c4a458d5` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 07:02:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `15e18925561c5089d5d62a6c90a1136e` |
| SHA-1 | `91cd7e877d81053d2a1db7ca319b955a3112adcd` |
| SHA-256 | `2d4b8132ececfa519cc5532c52a4afd6de787c9517f0880a7292dba0c4a458d5` |
| SHA3-384 | `2459eacb6540acb7c7449c7887fbdc8b3c0f31d83ed03b7cf8032568c6c94c7f1a420a5b7a24429f754ecdcdb68d3a0e` |
| TLSH | `T1EE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSF:SDjxB4m5n8XlaPWi+d+a4TjxQP4X` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_069_2d4b8132
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d4b8132ececfa519cc5532c52a4afd6de787c9517f0880a7292dba0c4a458d5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 07:02:05"
  condition:
    hash.sha256(0, filesize) == "2d4b8132ececfa519cc5532c52a4afd6de787c9517f0880a7292dba0c4a458d5"
}
```

### Sample 70: `02f254d2f427b104`

| Field | Value |
|---|---|
| SHA-256 | `02f254d2f427b1043a586f9c938f4b9df5bae9ea30c50be018b83fc858baaffb` |
| Family label | `DonutLoader` |
| File name | `PO-F2098P4M2S 30.11.2026.xlsx Updated 05.12.2026.JS` |
| File type | `js` |
| First seen | `2026-12-07 06:55:02` |
| Reporter | `lowmal3` |
| Tags | `DonutLoader, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d78e23963e2b5550aebf339ed3b0a1d9` |
| SHA-1 | `e485088bd1ab98d258488b02664a928e2e030fe3` |
| SHA-256 | `02f254d2f427b1043a586f9c938f4b9df5bae9ea30c50be018b83fc858baaffb` |
| SHA3-384 | `0518d17bd025219eaf91d40e93b6fb902eb2c699f50727a2109f72254af5d2dcbb3419fea76c913886b7a169949f5add` |
| TLSH | `T1D71690435FCBF472E62D672CD5369A204B0A6C0325C6EF3E30A8524CF665A17775CAE2` |
| SSDEEP | `98304:6LHvkKAB6zXoaVxp3MwvEj/F4iCJKS+am6N7BsVw5AekziGVyejVbniEPE:+wW+aL1JaziNew9` |

#### Technical Assessment

- The sample is tracked as `DonutLoader` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DonutLoader_070_02f254d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02f254d2f427b1043a586f9c938f4b9df5bae9ea30c50be018b83fc858baaffb"
    family = "DonutLoader"
    file_name = "PO-F2098P4M2S 30.11.2026.xlsx Updated 05.12.2026.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:55:02"
  condition:
    hash.sha256(0, filesize) == "02f254d2f427b1043a586f9c938f4b9df5bae9ea30c50be018b83fc858baaffb"
}
```

### Sample 71: `41f9c17d72f958f5`

| Field | Value |
|---|---|
| SHA-256 | `41f9c17d72f958f557b6151fe7d682cc78498512ec90c7a92485714922903338` |
| Family label | `unknown` |
| File name | `PRODUCTS LIST.pdf.JS` |
| File type | `js` |
| First seen | `2026-12-07 06:54:42` |
| Reporter | `lowmal3` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6239eb7c6dba86aa8b6344422ffb7135` |
| SHA-1 | `0c77ea13dfd29c47c3c0cea5750ed219e3bcab1f` |
| SHA-256 | `41f9c17d72f958f557b6151fe7d682cc78498512ec90c7a92485714922903338` |
| SHA3-384 | `d7249926a0c48ed87b384da325cd4bfc74f6ad7dcc0daf7cdbc61670adc491af86389ade0966e1340deb300ac064473e` |
| TLSH | `T1AF16054313E8DE74562E9BCCD27D98609F9A6D4215C9DB3E306C920C7B5480BAFA8DD3` |
| SSDEEP | `98304:lfPpq8vUxtn4aGTxLh7c928UZ90HiKHsOKXlkLyFfa9FPUfWNIiXWI3wQdfyIMtU:BPpqjxLG9Jc9Sv5esfV5lUFPUSXWIvdX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_41f9c17d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41f9c17d72f958f557b6151fe7d682cc78498512ec90c7a92485714922903338"
    family = "unknown"
    file_name = "PRODUCTS LIST.pdf.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:54:42"
  condition:
    hash.sha256(0, filesize) == "41f9c17d72f958f557b6151fe7d682cc78498512ec90c7a92485714922903338"
}
```

### Sample 72: `18a2a34f009f3d20`

| Field | Value |
|---|---|
| SHA-256 | `18a2a34f009f3d20931f81f2c7b6bc10a99ee8fc5749a1076a0aeb0e13d60ff1` |
| Family label | `DarkCloud` |
| File name | `Purchase Interest – Product Specifications & Required Quantities.js` |
| File type | `js` |
| First seen | `2026-12-07 06:54:26` |
| Reporter | `lowmal3` |
| Tags | `DarkCloud, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27fed57d651426ffcb66a88c09cfccb6` |
| SHA-1 | `82c79935e0b6f6094931c22e37c866da2475688b` |
| SHA-256 | `18a2a34f009f3d20931f81f2c7b6bc10a99ee8fc5749a1076a0aeb0e13d60ff1` |
| SHA3-384 | `055a454157fc5e21be7502689588a020b1685c4e08f11c84568154fbcc045fc301ef838090973d6e7f70d0f8ed202b76` |
| TLSH | `T1F4A41294F354F35310746ED89EAD218926DCBA1C427B0AD66983C05B2DBBFEC1D18DB2` |
| SSDEEP | `12288:RP0TbZoRrqhiH+s/YnWgXTqNLS5IvXuYr2pWgvzEGHE:RP0PZox2JuNO5yXuYypW4E` |

#### Technical Assessment

- The sample is tracked as `DarkCloud` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DarkCloud_072_18a2a34f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18a2a34f009f3d20931f81f2c7b6bc10a99ee8fc5749a1076a0aeb0e13d60ff1"
    family = "DarkCloud"
    file_name = "Purchase Interest – Product Specifications & Required Quantities.js"
    file_type = "js"
    first_seen = "2026-12-07 06:54:26"
  condition:
    hash.sha256(0, filesize) == "18a2a34f009f3d20931f81f2c7b6bc10a99ee8fc5749a1076a0aeb0e13d60ff1"
}
```

### Sample 73: `361a63fb3a9bf5d0`

| Field | Value |
|---|---|
| SHA-256 | `361a63fb3a9bf5d01f4545306f7e4e60d81441132a79a6e4e59bdd0740a96fb7` |
| Family label | `RemcosRAT` |
| File name | `Afla_GmbH_Purchase_Order_2160_2110921_Amendment_Updated_2026-12-6_pdf.js` |
| File type | `js` |
| First seen | `2026-12-07 06:54:07` |
| Reporter | `lowmal3` |
| Tags | `js, RemcosRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d9335d91dc7e4683575f2fe6ec4507c` |
| SHA-1 | `cedf685c48c08ced9a039d55f91f5687cdabcecd` |
| SHA-256 | `361a63fb3a9bf5d01f4545306f7e4e60d81441132a79a6e4e59bdd0740a96fb7` |
| SHA3-384 | `4dd804351658a9dfb73a42d1fbe89f71f0aeb6e19f500eb6dfbd5753d31a9897404b323edff502bbc03a2825d382f149` |
| TLSH | `T18EC422B99F3017A50013A0DF71B927BDFB60D6C45F72110EA0B839A358629F5AF2C4B8` |
| SSDEEP | `12288:klYt2NPzrdnLpGHsinC6A8j3iQKY5ScH4ect1gzQiMwKS8mMOL:kO2Fzx0HsmjUQKYhdAYTMy` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_073_361a63fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "361a63fb3a9bf5d01f4545306f7e4e60d81441132a79a6e4e59bdd0740a96fb7"
    family = "RemcosRAT"
    file_name = "Afla_GmbH_Purchase_Order_2160_2110921_Amendment_Updated_2026-12-6_pdf.js"
    file_type = "js"
    first_seen = "2026-12-07 06:54:07"
  condition:
    hash.sha256(0, filesize) == "361a63fb3a9bf5d01f4545306f7e4e60d81441132a79a6e4e59bdd0740a96fb7"
}
```

### Sample 74: `e6c0bf30f3b7b5c0`

| Field | Value |
|---|---|
| SHA-256 | `e6c0bf30f3b7b5c0f42f915df3176b041c3f3e87a248c43b285fe032285efba0` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 06:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ecf1614cd65fe88ffe12e62367f21123` |
| SHA-1 | `beccb826b92d5776acc8e56ff7d293743c0154b9` |
| SHA-256 | `e6c0bf30f3b7b5c0f42f915df3176b041c3f3e87a248c43b285fe032285efba0` |
| SHA3-384 | `e0cdac495982e882ac1242b66e18dbce494bebc84c72d62ff60c69ae4e5702b800e08e79a0c7ea4df865bce017645e92` |
| TLSH | `T117556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSF:SDjxB4m5n8XlaPWi+d+a4TjxQP4f` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_e6c0bf30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6c0bf30f3b7b5c0f42f915df3176b041c3f3e87a248c43b285fe032285efba0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:54:04"
  condition:
    hash.sha256(0, filesize) == "e6c0bf30f3b7b5c0f42f915df3176b041c3f3e87a248c43b285fe032285efba0"
}
```

### Sample 75: `b7524d2fdae31ccc`

| Field | Value |
|---|---|
| SHA-256 | `b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d` |
| Family label | `unknown` |
| File name | `b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d` |
| File type | `elf` |
| First seen | `2026-12-07 06:53:49` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3c56b0c4fccf6220c6ef7887b22d8d1` |
| SHA-1 | `6b61ae37d3664fbb7c8e2690eb881f69b83f76d1` |
| SHA-256 | `b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d` |
| SHA3-384 | `d303b4cf81ed405e7f7a83d42e34ec33b18304ee2ecd77ae8cfec13410f6a955d63ac9566c5f9cecabcc0fcaa2296325` |
| TLSH | `T16A1166A667D27D2BCC900277DCAF9760F3626E45C69EF413F71222250C6E61B5F3214A` |
| SSDEEP | `24:JYolMlgP9qD0at6EoKGMrUlFSy4WzLruGIfNf8:JYolMOFqDPtRrkFSy4WzLyGIfNE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_b7524d2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d"
    family = "unknown"
    file_name = "b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d"
    file_type = "elf"
    first_seen = "2026-12-07 06:53:49"
  condition:
    hash.sha256(0, filesize) == "b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d"
}
```

### Sample 76: `e62aa97f583049e2`

| Field | Value |
|---|---|
| SHA-256 | `e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014` |
| Family label | `Mirai` |
| File name | `e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014` |
| File type | `elf` |
| First seen | `2026-12-07 06:53:45` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `85e31819adc5d756c3d05910e8f71801` |
| SHA-1 | `187b755e9bbd663424fe02f9a10ebd43b3cb3775` |
| SHA-256 | `e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014` |
| SHA3-384 | `f2da5e7b4c286ea7611601d9cba2225c6f4ba2d1d11453f080710fb72e14be9905961e2f0ab8eb1178f87ca61d3db136` |
| TLSH | `T1B9117D9AB3D7BD7BCC58013759576321A350E984460EF353D7353B2D1C2F2591A214AF` |
| SSDEEP | `12:BrLyxX4llMQvMFSy44VzLqrkIdHZptx2HzCZU3Iy6B2BOilcd0N7rS0N7z:JYolM/FSy4WzLCkIddx2HuGIfNfc7T7z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_e62aa97f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014"
    family = "Mirai"
    file_name = "e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014"
    file_type = "elf"
    first_seen = "2026-12-07 06:53:45"
  condition:
    hash.sha256(0, filesize) == "e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014"
}
```

### Sample 77: `4c4b4aa970505457`

| Field | Value |
|---|---|
| SHA-256 | `4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c` |
| Family label | `Mirai` |
| File name | `4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c` |
| File type | `elf` |
| First seen | `2026-12-07 06:53:42` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62b8b0c15fd5c61c93528527aac249bd` |
| SHA-1 | `6146ab64c355867d70c294f5678a05a454669904` |
| SHA-256 | `4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c` |
| SHA3-384 | `c4b36bf2da813bc01e6b6e3edf1ec500445ce5341fb2ff63f9835dc1b7e4d3734f57fe104ec02225bead98690dda1c1c` |
| TLSH | `T1AC21C09AA3D3BD2BCC540137DCAF5320B362AE91865FF553E72226190C2F20A1F2205A` |
| SSDEEP | `24:JColM+at6EoKGMrUlFSy4WzLCkIddx2HuGID1Nfc7T7z:JColMFtRrkFSy4WzLmGIRNy3z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_4c4b4aa9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c"
    family = "Mirai"
    file_name = "4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c"
    file_type = "elf"
    first_seen = "2026-12-07 06:53:42"
  condition:
    hash.sha256(0, filesize) == "4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c"
}
```

### Sample 78: `b6bbec5b0d869d81`

| Field | Value |
|---|---|
| SHA-256 | `b6bbec5b0d869d81aeea0b0a374f22689d678acfb4bd8f2d4a0be9c3448ba7f8` |
| Family label | `FormBook` |
| File name | `SC_TR11670000_pdf.JS` |
| File type | `js` |
| First seen | `2026-12-07 06:53:38` |
| Reporter | `lowmal3` |
| Tags | `FormBook, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea6063a6a79ee1788fb141be315431fa` |
| SHA-1 | `6cb15626aac2ae50846c1252d520828e2e11906c` |
| SHA-256 | `b6bbec5b0d869d81aeea0b0a374f22689d678acfb4bd8f2d4a0be9c3448ba7f8` |
| SHA3-384 | `df5ff47e82999f86cad6cdfd25fcb13fc90c96d85f3bdba3a56d9075a0877afb8c13d4996ef236a85ca9aeb93093b2c2` |
| TLSH | `T16C95499716E8EFA3D43A78DC4F4DD9D90F85CD5CE46200B2362C986C5A691E81EC0F6B` |
| SSDEEP | `49152:BmrD4/LFPFHdvg57aJvNAOjF6N2Me3b6aOd:BmrD4/LRFHdvY7apNAOjF6N2Me3b65d` |

#### Technical Assessment

- The sample is tracked as `FormBook` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FormBook_078_b6bbec5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6bbec5b0d869d81aeea0b0a374f22689d678acfb4bd8f2d4a0be9c3448ba7f8"
    family = "FormBook"
    file_name = "SC_TR11670000_pdf.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:53:38"
  condition:
    hash.sha256(0, filesize) == "b6bbec5b0d869d81aeea0b0a374f22689d678acfb4bd8f2d4a0be9c3448ba7f8"
}
```

### Sample 79: `c0246c8dd12a08c9`

| Field | Value |
|---|---|
| SHA-256 | `c0246c8dd12a08c95a22983d00ff681b9f3cb13993be00c5ff8c8e2e59240ed4` |
| Family label | `XWorm` |
| File name | `XScan12062026.JS` |
| File type | `js` |
| First seen | `2026-12-07 06:53:22` |
| Reporter | `lowmal3` |
| Tags | `js, XWorm` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7f3d10ddf25568763b7ccfb7ff622e4` |
| SHA-1 | `1482c0671159a114b6e3692c6ca39113a3411474` |
| SHA-256 | `c0246c8dd12a08c95a22983d00ff681b9f3cb13993be00c5ff8c8e2e59240ed4` |
| SHA3-384 | `18e08f7eb1a2aa87200ba9bf1ff6e6570306af3156e0a22754f3ac012d59632538824c6504b7e77491e7654003c1e38e` |
| TLSH | `T12575B09713E8DE70272E9BCCDA3D94605F4A2D5185C9DB3E30AC821E761880B9F98DD7` |
| SSDEEP | `49152:BD/xHj/AVkRvOul0OPf4fkUAEQ69k3c8z:BD/xHj/skRvOul0OPf4fkUAZ69k3c8z` |

#### Technical Assessment

- The sample is tracked as `XWorm` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_XWorm_079_c0246c8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0246c8dd12a08c95a22983d00ff681b9f3cb13993be00c5ff8c8e2e59240ed4"
    family = "XWorm"
    file_name = "XScan12062026.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:53:22"
  condition:
    hash.sha256(0, filesize) == "c0246c8dd12a08c95a22983d00ff681b9f3cb13993be00c5ff8c8e2e59240ed4"
}
```

### Sample 80: `094d8ff1f62a2555`

| Field | Value |
|---|---|
| SHA-256 | `094d8ff1f62a255534c366a24303471fd326a1694d3b38fe7e2dfa1aaa4c0d22` |
| Family label | `VIPKeylogger` |
| File name | `ING0987654323456789098765.JS` |
| File type | `js` |
| First seen | `2026-12-07 06:53:02` |
| Reporter | `lowmal3` |
| Tags | `js, VIPKeylogger` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6570937fa8d79b693b39ca5d67ff70ec` |
| SHA-1 | `183f1ef919aadf3f9699aff02c13d6025faf67e8` |
| SHA-256 | `094d8ff1f62a255534c366a24303471fd326a1694d3b38fe7e2dfa1aaa4c0d22` |
| SHA3-384 | `13f25560eb899a82fc1b56b402466e8f2209805034911b169672a8b6d3d9cfc6b8c210b44bbeaf23633ae0f9e9914f4b` |
| TLSH | `T1C185050323DEDD71266EABCCD2BE98219F4AAD5116C5DB3C306C520C7694A0B6F98DD3` |
| SSDEEP | `49152:lW65ADyICzvkV8WM8YbD1TXbdbQKSUrTqlsuGTB5F/ni:lW65ADbEv48WM8YbD1TXbGKSUrTqOTB6` |

#### Technical Assessment

- The sample is tracked as `VIPKeylogger` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VIPKeylogger_080_094d8ff1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "094d8ff1f62a255534c366a24303471fd326a1694d3b38fe7e2dfa1aaa4c0d22"
    family = "VIPKeylogger"
    file_name = "ING0987654323456789098765.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:53:02"
  condition:
    hash.sha256(0, filesize) == "094d8ff1f62a255534c366a24303471fd326a1694d3b38fe7e2dfa1aaa4c0d22"
}
```

### Sample 81: `2645d8f31e5b8fae`

| Field | Value |
|---|---|
| SHA-256 | `2645d8f31e5b8fae74cbb62ef323928aa36e83afb5d65a09d7bc66003a224523` |
| Family label | `AgentTesla` |
| File name | `COMPROBANTES DE PAGO..js` |
| File type | `js` |
| First seen | `2026-12-07 06:52:32` |
| Reporter | `lowmal3` |
| Tags | `AgentTesla, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ac7a68a101a1d6ce8d92f7ee68ac8429` |
| SHA-1 | `c15e270aed66e9680fa3574029520fd5ddd20768` |
| SHA-256 | `2645d8f31e5b8fae74cbb62ef323928aa36e83afb5d65a09d7bc66003a224523` |
| SHA3-384 | `e3ba5c671498ad2efddc4dabcc979e51ecaf65c227cb3d9944907ecf85ef08c9c38a74206f57d9620d62e2c450cd4c47` |
| TLSH | `T152347702E6D60DA490F1AF852A33EA3395972547DC3AE385BDAFA34407735418AD0BDF` |
| SSDEEP | `1536:mMzlX0VXKInikhWPPcSFmePH5AKcS04PnFOWMqy5PcSFpzbN:mMzlX0VXKInLMqePH5AxS0DW/szbN` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_081_2645d8f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2645d8f31e5b8fae74cbb62ef323928aa36e83afb5d65a09d7bc66003a224523"
    family = "AgentTesla"
    file_name = "COMPROBANTES DE PAGO..js"
    file_type = "js"
    first_seen = "2026-12-07 06:52:32"
  condition:
    hash.sha256(0, filesize) == "2645d8f31e5b8fae74cbb62ef323928aa36e83afb5d65a09d7bc66003a224523"
}
```

### Sample 82: `cacc52c90ad8618a`

| Field | Value |
|---|---|
| SHA-256 | `cacc52c90ad8618ab04f2da8f9d731e772c4c9dd2b948e56c325335b43c2caf2` |
| Family label | `unknown` |
| File name | `fuck_niggers_45.hta` |
| File type | `hta` |
| First seen | `2026-12-07 06:44:06` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6f3ed42e32d17ea38c27faa21cd95b9` |
| SHA-1 | `3e96583917395a9469678797a0cb09ca4e7b1a24` |
| SHA-256 | `cacc52c90ad8618ab04f2da8f9d731e772c4c9dd2b948e56c325335b43c2caf2` |
| SHA3-384 | `8eadfa6aab7df2275a4e71791b39ab37963602e3b167aee70886901df80be0dd673f7eca442de1b8fbe50124e5ddfdcf` |
| TLSH | `T12242075CBE9073B0F32207DE37AF29A9136461DB2488C440FA4D9DE4AF0A38C5557B6E` |
| SSDEEP | `192:s5PNsGeTHQpD+da6+888+UV7tDoj/pxz8pEDb/yQVWwpgFMwS:s5/+/DV7k/38pEDbyQV1pgFMp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_cacc52c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cacc52c90ad8618ab04f2da8f9d731e772c4c9dd2b948e56c325335b43c2caf2"
    family = "unknown"
    file_name = "fuck_niggers_45.hta"
    file_type = "hta"
    first_seen = "2026-12-07 06:44:06"
  condition:
    hash.sha256(0, filesize) == "cacc52c90ad8618ab04f2da8f9d731e772c4c9dd2b948e56c325335b43c2caf2"
}
```

### Sample 83: `aa6600bb6523624e`

| Field | Value |
|---|---|
| SHA-256 | `aa6600bb6523624e4f07903b2d9e768056dd6611e59863e13bdd76afadb4b07b` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 06:44:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f8a5af74f7153129d61aeb79c0c1ed6` |
| SHA-1 | `e3ac8e1eb98734bf7239622754513b076915bfb8` |
| SHA-256 | `aa6600bb6523624e4f07903b2d9e768056dd6611e59863e13bdd76afadb4b07b` |
| SHA3-384 | `b666e51e720356bee788b559ecb598d0312fa646e449f2a2b97453ad19a7b927e127c06a4d76c3fca4405d29c10761c4` |
| TLSH | `T155556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSY:SDjxB4m5n8XlaPWi+d+a4TjxQP4i` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_083_aa6600bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa6600bb6523624e4f07903b2d9e768056dd6611e59863e13bdd76afadb4b07b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:44:04"
  condition:
    hash.sha256(0, filesize) == "aa6600bb6523624e4f07903b2d9e768056dd6611e59863e13bdd76afadb4b07b"
}
```

### Sample 84: `f99075139b3fdaf6`

| Field | Value |
|---|---|
| SHA-256 | `f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155` |
| Family label | `SalatStealer` |
| File name | `f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155` |
| File type | `dll` |
| First seen | `2026-12-07 06:43:11` |
| Reporter | `anonymous` |
| Tags | `dll, SalatStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a40ca9ddbb559eb3452f7a1ba25c021e` |
| SHA-1 | `dd16b0be7f7267ff0a3ab43fed4dff202705a9d0` |
| SHA-256 | `f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155` |
| SHA3-384 | `0989943c48306a0257f7faa3cc6421d68caf6651f949048235f88453ce52c4904af33e36df2e1a455284b07f61f09d0f` |
| TLSH | `T117C65D51FE8B54FDE9031831406BA23F23315E058B24DBDBEB54BA6AFC77692187B604` |
| SSDEEP | `49152:fv/ytwKtQ0+9Ip9HY82vvL0DX/wcjc2TQ1qTEhJV/G6kNUvvE7qChDUI4GeAsMjx:/owKtHdBYrvLcvwHVGW0+CuI47j` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_084_f9907513
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
    family = "SalatStealer"
    file_name = "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
    file_type = "dll"
    first_seen = "2026-12-07 06:43:11"
  condition:
    hash.sha256(0, filesize) == "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
}
```

### Sample 85: `162001fcee2749bf`

| Field | Value |
|---|---|
| SHA-256 | `162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445` |
| Family label | `unknown` |
| File name | `don12089.hta` |
| File type | `hta` |
| First seen | `2026-12-07 06:35:09` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54f82929ffb6884ca27d65410bc88a65` |
| SHA-1 | `d4872e1a2be05826bbbb7c29a8b82d81fad4f95d` |
| SHA-256 | `162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445` |
| SHA3-384 | `b77001ae56640ecba0448484848130aa8f2da57eadf55d30d365218108f9c44437b60068ef2d401b7627c23297b27998` |
| TLSH | `T1FA42194CBE9032B4F32303DE37AF69A9136861DB2488C544F64D9DE4AF0A38C5557B6E` |
| SSDEEP | `192:sU0NsGeTHQpD+da6+888+UV7tDoj/pxzJpEDb/yQVWwpLFMYbS:sUs+/DV7k/3JpEDbyQV1pLFne` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_162001fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445"
    family = "unknown"
    file_name = "don12089.hta"
    file_type = "hta"
    first_seen = "2026-12-07 06:35:09"
  condition:
    hash.sha256(0, filesize) == "162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445"
}
```

### Sample 86: `680c345161679c09`

| Field | Value |
|---|---|
| SHA-256 | `680c345161679c095226422417044d047f09e1ab2003105856163a3ea81ec4af` |
| Family label | `unknown` |
| File name | `7` |
| File type | `elf` |
| First seen | `2026-12-07 06:35:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `990374d3b837dc05c2336cd7f4137218` |
| SHA-1 | `36379a4103a5847911edb25c2d2df5344cf091c3` |
| SHA-256 | `680c345161679c095226422417044d047f09e1ab2003105856163a3ea81ec4af` |
| SHA3-384 | `f1e389ee0a0f258eaabdde1a6b9739ca34ea958ea847548ede83671e81c3ddceece4a4bd1ae854cd4762c6fe7e96cb33` |
| TLSH | `T1636606137B28EB0FC66922341CB1DAD427A92C4945D69517B385F30AF9F20AD4DAECF1` |
| TELFHASH | `t16d9002120445944c65640c746d3cf21266e1ed1691340818bb151d82100c418230c868` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:cYpAiGDdgOjz7ebzYOSOE4NiMK2QvbtuE8bOPtDfg+SrjGHHEt5E5Y:vSN2eY+yanEjEO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_680c3451
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "680c345161679c095226422417044d047f09e1ab2003105856163a3ea81ec4af"
    family = "unknown"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-07 06:35:07"
  condition:
    hash.sha256(0, filesize) == "680c345161679c095226422417044d047f09e1ab2003105856163a3ea81ec4af"
}
```

### Sample 87: `a1f2300faccc5204`

| Field | Value |
|---|---|
| SHA-256 | `a1f2300faccc52045edb514c19d85e2cde52b382dc68734388118e64b76d13b9` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 06:35:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `756c6ed1f9a26dfd16d47169df78e95b` |
| SHA-1 | `feb9f89684d022858b8e78ac4c363032e3f8b3c3` |
| SHA-256 | `a1f2300faccc52045edb514c19d85e2cde52b382dc68734388118e64b76d13b9` |
| SHA3-384 | `217f8b88f68e6ecee43d5a0a36d35b60341ff21c6d7d804b41c924b87d702b0a47411a54e55c343f895fd25ff883781b` |
| TLSH | `T1AE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS6:SDjxB4m5n8XlaPWi+d+a4TjxQP4g` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_087_a1f2300f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1f2300faccc52045edb514c19d85e2cde52b382dc68734388118e64b76d13b9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:35:03"
  condition:
    hash.sha256(0, filesize) == "a1f2300faccc52045edb514c19d85e2cde52b382dc68734388118e64b76d13b9"
}
```

### Sample 88: `e843c1fba7eb442a`

| Field | Value |
|---|---|
| SHA-256 | `e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406` |
| Family label | `Mirai` |
| File name | `e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406.elf` |
| File type | `elf` |
| First seen | `2026-12-07 06:30:40` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `99e1da0a8ae59faf1b8196e1196ff7c2` |
| SHA-1 | `66d77a13727395b66a59936f8cb99c3690a1ac8c` |
| SHA-256 | `e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406` |
| SHA3-384 | `117e4f7ad8e0a27d36d9b47eee596e5854b4639af477536eabe5ccc4fd1058e5462b6297d2a163872794c43e34989863` |
| TLSH | `T1E3157D5AF2B370FCC067C030436BDB62A935F46911226E7B26C4DA352D62E711B29F76` |
| TELFHASH | `t118914c704bf624a0a5dbd611a312f1f65e761c3a62de35b86b22bdd4df06f401c76823` |
| SSDEEP | `12288:l0H+Vo72Po6Ku7dXrNJWqKYEiPUUccS6RRPkMMWmyXaIxd5k:+eVo72Po6KWd7NJWqlPUUcUReMMXY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_e843c1fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406"
    family = "Mirai"
    file_name = "e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406.elf"
    file_type = "elf"
    first_seen = "2026-12-07 06:30:40"
  condition:
    hash.sha256(0, filesize) == "e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406"
}
```

### Sample 89: `a3c3cd5262071239`

| Field | Value |
|---|---|
| SHA-256 | `a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588` |
| Family label | `CoinMiner` |
| File name | `a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588.exe` |
| File type | `exe` |
| First seen | `2026-12-07 06:30:34` |
| Reporter | `Tuxxin` |
| Tags | `CoinMiner, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9bed49d454eadd389cc3a813d268cb50` |
| SHA-1 | `eb9b972a924c7a0893542568fd16ef4870748c4b` |
| SHA-256 | `a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588` |
| SHA3-384 | `4734ada71cce320c90e2ece335486eb9afa83172a35a38a6631d4a27567a2b3ea81ceff107ec598302363921322f8450` |
| IMPHASH | `3eaf5807ffab1e2f73dcc6c476f60324` |
| TLSH | `T15A423A0BAE968121E7E00DB1187E824B85BD3C733BD5AC8FE740B5862D727A0D471A7D` |
| SSDEEP | `192:POeTbgORaKM84zleg7zLimmPJxTZ3lk9nAthBHNOk:2ITkG4z0ABoZK9nABck` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_089_a3c3cd52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588"
    family = "CoinMiner"
    file_name = "a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588.exe"
    file_type = "exe"
    first_seen = "2026-12-07 06:30:34"
  condition:
    hash.sha256(0, filesize) == "a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588"
}
```

### Sample 90: `7e17720f6db6be41`

| Field | Value |
|---|---|
| SHA-256 | `7e17720f6db6be4102509cf13869ad4f2e1fd3b760f62c1a5fa8fb4ad564ce46` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 06:30:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3df4accfc1adae8bfbd0c194676cd265` |
| SHA-1 | `a4b4c003c1d2884dd6bfa5bf5bd13f19a7478ceb` |
| SHA-256 | `7e17720f6db6be4102509cf13869ad4f2e1fd3b760f62c1a5fa8fb4ad564ce46` |
| SHA3-384 | `cbd41927883d40468d727ee15e46c91ebe4a092df14a695e3648e7a7e3203c1ec3ef9bc595ea0e188930dca50654917d` |
| TLSH | `T16F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSU:SDjxB4m5n8XlaPWi+d+a4TjxQP4C` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_090_7e17720f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e17720f6db6be4102509cf13869ad4f2e1fd3b760f62c1a5fa8fb4ad564ce46"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:30:04"
  condition:
    hash.sha256(0, filesize) == "7e17720f6db6be4102509cf13869ad4f2e1fd3b760f62c1a5fa8fb4ad564ce46"
}
```

### Sample 91: `a7e8952b18c4b0cb`

| Field | Value |
|---|---|
| SHA-256 | `a7e8952b18c4b0cb9f54caca4968ea15a21b7249a1b93bc753b7271b7e06fe71` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-07 06:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `70a4e1efe40a1e8878b8fd5f281b1d82` |
| SHA-1 | `c5dc044c61a0c9a7807b9f69ed8f13028fa4fa43` |
| SHA-256 | `a7e8952b18c4b0cb9f54caca4968ea15a21b7249a1b93bc753b7271b7e06fe71` |
| SHA3-384 | `d2ff1f14de05c37ed71d42ba76b9abf46d182a27c95bb53521420ccdc397f00844b4f7946e8b5ffb0006396ce360299a` |
| TLSH | `T1E5556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSz:SDjxB4m5n8XlaPWi+d+a4TjxQP4x` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_091_a7e8952b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7e8952b18c4b0cb9f54caca4968ea15a21b7249a1b93bc753b7271b7e06fe71"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:28:04"
  condition:
    hash.sha256(0, filesize) == "a7e8952b18c4b0cb9f54caca4968ea15a21b7249a1b93bc753b7271b7e06fe71"
}
```

### Sample 92: `98c75a46361a7a46`

| Field | Value |
|---|---|
| SHA-256 | `98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098` |
| Family label | `unknown` |
| File name | `rooming.hta` |
| File type | `hta` |
| First seen | `2026-12-07 06:26:03` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0099c5d3076e70d4d0a3881b8490ea9b` |
| SHA-1 | `04dd45ffcf465ec1d93435f49e1ab7b543e7c96b` |
| SHA-256 | `98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098` |
| SHA3-384 | `a103790175a3bb5a32c6a598b3ca33c9a09f6ad74c48cbe26e6ff4c61adec931dd794cb420877c9ae87504d29ae99479` |
| TLSH | `T1E1421A4CBE9072B4F32307DE77AF69A9136461DB2448C140FA4D9DE46F0A38C5147B6E` |
| SSDEEP | `192:s8ENsGeTHQpD+da6+888+UV7tDoj/pxzapEDb/yQVWwp9Fu5sXS:s8c+/DV7k/3apEDbyQV1p9FS5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_98c75a46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098"
    family = "unknown"
    file_name = "rooming.hta"
    file_type = "hta"
    first_seen = "2026-12-07 06:26:03"
  condition:
    hash.sha256(0, filesize) == "98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098"
}
```

### Sample 93: `e1c13d045dca6263`

| Field | Value |
|---|---|
| SHA-256 | `e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511` |
| Family label | `RemusStealer` |
| File name | `e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511` |
| File type | `exe` |
| First seen | `2026-12-07 05:59:00` |
| Reporter | `LoneNco` |
| Tags | `exe, minecraft, RemusStealer, stealer, unpacked` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b395b5899a3b13341daa07f63d4c0d3` |
| SHA-1 | `e078620fdae586ba020bf8de60a8987bfe9d9e55` |
| SHA-256 | `e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511` |
| SHA3-384 | `271fe464f854de0eb1e25d7a90a39859e417508c04fa4f1212bb905f02ecd2274b2e46918fb16d018d71cfe9f8f90e54` |
| IMPHASH | `de0510482f25644f5d14037b6dc1466f` |
| TLSH | `T16B34285BC35371FCD963C07852663222B731B9294320EEF70792D7319E62AD0AE78A75` |
| SSDEEP | `3072:+LSMuotpsBgXYCbghcvb61SgTQVErsuhh2aRQy3RUo62BM4O+oPSk9u1ufUF:+L/jTseIoghegTQ67XR5hGXA` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_093_e1c13d04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511"
    family = "RemusStealer"
    file_name = "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511"
    file_type = "exe"
    first_seen = "2026-12-07 05:59:00"
  condition:
    hash.sha256(0, filesize) == "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511"
}
```

### Sample 94: `c1513d5198cd497e`

| Field | Value |
|---|---|
| SHA-256 | `c1513d5198cd497e2bff7074bb1b5d92b16f82bbb766d6b4deeca8e725056bce` |
| Family label | `unknown` |
| File name | `loading.jar` |
| File type | `jar` |
| First seen | `2026-12-07 05:58:53` |
| Reporter | `LoneNco` |
| Tags | `discord-token, jar, minecraft, oringo, stealer, wallet-stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3f0c56ec9980a542bce82dda3473fff` |
| SHA-1 | `be745c9cf16651be75764f1ca244294389a36cae` |
| SHA-256 | `c1513d5198cd497e2bff7074bb1b5d92b16f82bbb766d6b4deeca8e725056bce` |
| SHA3-384 | `1e20c52f30e7e5e81650fb1f3612ec7a6d0142b4498c3c77c22a1c98e4d5873b0629339f8d5331936c3d4ca54677779c` |
| TLSH | `T107660127FDAAC929D9978CBB51E2C162642E12D9E80BD07F02E089C55DF1D4A0353FED` |
| SSDEEP | `98304:MIoMc9HwQ51oJcL4fPomfGp4EJWnuFDDNl2bhaJNP9lw5D5RGsj49Q+clIFp5:RoC21ocLC3ffAmuRDmkNlwrGsse+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_c1513d51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1513d5198cd497e2bff7074bb1b5d92b16f82bbb766d6b4deeca8e725056bce"
    family = "unknown"
    file_name = "loading.jar"
    file_type = "jar"
    first_seen = "2026-12-07 05:58:53"
  condition:
    hash.sha256(0, filesize) == "c1513d5198cd497e2bff7074bb1b5d92b16f82bbb766d6b4deeca8e725056bce"
}
```

### Sample 95: `b8854c6255a2f896`

| Field | Value |
|---|---|
| SHA-256 | `b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d` |
| Family label | `Prometei` |
| File name | `b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d` |
| File type | `elf` |
| First seen | `2026-12-07 05:58:36` |
| Reporter | `c2hunter` |
| Tags | `elf, Prometei, wraith` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7860d795bc6750d37ed01ba1ec12285` |
| SHA-1 | `a541d5d8f31749576f36e1236192ec1b5773db30` |
| SHA-256 | `b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d` |
| SHA3-384 | `67a44038271828615956c1811cbfdd66ebbb8618860fc84af0b45d62dd8a815f60ec14691625f2edef1053b2b715281a` |
| TLSH | `T1FCA4237EBAE3213FF8259970770F75CAD010A0E89A6F0A7B931C6A138B3D4525D75872` |
| SSDEEP | `12288:qooQepOXnbyu+aDL9nS19GEMFz3D9p4FRVeTm7H8Vaae:zo7peVVnSizT9pqHoVaae` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_095_b8854c62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d"
    family = "Prometei"
    file_name = "b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d"
    file_type = "elf"
    first_seen = "2026-12-07 05:58:36"
  condition:
    hash.sha256(0, filesize) == "b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d"
}
```

### Sample 96: `d2764fa418f8f321`

| Field | Value |
|---|---|
| SHA-256 | `d2764fa418f8f3216e8348ff9bad076fc771c2c424403a6933658a68f7d8b2a5` |
| Family label | `RemusStealer` |
| File name | `67Client.jar` |
| File type | `jar` |
| First seen | `2026-12-07 05:58:35` |
| Reporter | `LoneNco` |
| Tags | `67client, donutsmp, dropper, jar, minecraft, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `014172bbcd8f3053b5f6539f2f690075` |
| SHA-1 | `1a21c2a8c85094eeccc220fbb8d4723eab07a402` |
| SHA-256 | `d2764fa418f8f3216e8348ff9bad076fc771c2c424403a6933658a68f7d8b2a5` |
| SHA3-384 | `164c3e48769f78fa3ff6b140cd1505387a737274b8beb998eee896d86f3805951c2a9624a272d0ed25d3bd638b3664bf` |
| TLSH | `T1B9A2D0E4EBACD71CD42EAF77D89BC294A4151F1AE689740380325A4C7F91C920DCB5E9` |
| SSDEEP | `384:qjzrGNaEI7OoADSl/9zXGNYBaHNEje8U3hG412Eb/kjhwCNlRw8px:70ioA8BWNGatVI2TkVw8px` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_096_d2764fa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2764fa418f8f3216e8348ff9bad076fc771c2c424403a6933658a68f7d8b2a5"
    family = "RemusStealer"
    file_name = "67Client.jar"
    file_type = "jar"
    first_seen = "2026-12-07 05:58:35"
  condition:
    hash.sha256(0, filesize) == "d2764fa418f8f3216e8348ff9bad076fc771c2c424403a6933658a68f7d8b2a5"
}
```

### Sample 97: `8c9c8be0e1e3a2c2`

| Field | Value |
|---|---|
| SHA-256 | `8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9` |
| Family label | `Mirai` |
| File name | `8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9` |
| File type | `elf` |
| First seen | `2026-12-07 05:53:34` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a14d1288dc4d5e494287a362e0753da6` |
| SHA-1 | `6ed8e9c03b20ded77ec25a3ef10d7559eab399a9` |
| SHA-256 | `8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9` |
| SHA3-384 | `5f5a67f8a8e64e4dcd124ca115cf8910c404ee2db7a683963f4663574184979e394a9e03727577395930b63fd7b919fb` |
| TLSH | `T1E0012BA116D09EBDC4F061BE9C274254B36C4F80E5C77112471C7268AD25D7CAC2B05A` |
| SSDEEP | `12:BAL/4QvktdlzvOGC4aHkmrXnruY4nrzTrPQFklfm+HWRcXdYf9Xhj9VBv:uTcRKGpa7Urz/jlfDZXK1hZV1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_8c9c8be0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9"
    family = "Mirai"
    file_name = "8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9"
    file_type = "elf"
    first_seen = "2026-12-07 05:53:34"
  condition:
    hash.sha256(0, filesize) == "8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9"
}
```

### Sample 98: `beba3a9b8ac6adc4`

| Field | Value |
|---|---|
| SHA-256 | `beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229` |
| Family label | `unknown` |
| File name | `beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229.exe` |
| File type | `exe` |
| First seen | `2026-12-07 05:36:54` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4ea5f590cb8a32c0c32da8fef0683eed` |
| SHA-1 | `e776cf4c1e76fd344b0312ff3353c356a8e9aaa5` |
| SHA-256 | `beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229` |
| SHA3-384 | `611ac0b262d7ebeb5da5c30e05ff12c4448a1af86b427c89f3d0f2499a668d713b588de77501a3692f0357ebca491e3f` |
| IMPHASH | `8ebf8cdff0edfb71b612fb21cbde3410` |
| TLSH | `T18CE60247B6B99530C453907ED2522A06EEF130C213288ACF37999ADD6FD7F94427A732` |
| SSDEEP | `393216:yldeNogqDcG4cAjYnXOUx2ld3BgpXhRht:4GogqDpJUNJ0pRt` |
| ICON-DHASH | `927196cc68bb9490` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_beba3a9b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229"
    family = "unknown"
    file_name = "beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229.exe"
    file_type = "exe"
    first_seen = "2026-12-07 05:36:54"
  condition:
    hash.sha256(0, filesize) == "beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229"
}
```

### Sample 99: `accf5fdeeeed4285`

| Field | Value |
|---|---|
| SHA-256 | `accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20` |
| Family label | `DarkShell` |
| File name | `accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20.exe` |
| File type | `exe` |
| First seen | `2026-12-07 05:35:39` |
| Reporter | `Tuxxin` |
| Tags | `DarkShell, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ef2f9e1fc682df0ea89f3203b0f72dd3` |
| SHA-1 | `d71c878d7450e18aef2afcc6efe15132c56ba52e` |
| SHA-256 | `accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20` |
| SHA3-384 | `47db7eb17e54c392896ec53d2e795a2710c9b53e06dd8e5f02c165716859682235de7f888f9f5bdaa4371dbe35471cb7` |
| IMPHASH | `52a50953470aca3ca4fbe37892e79f93` |
| TLSH | `T1D654128F8A22E5B8EC615474147B6A3F9E387E53492FDC93C556BCA93C33018A31B257` |
| SSDEEP | `6144:x0BZUsxpclG4Vb9ewnEkxmgFLseAQdU+nMxZ+JUqEkVii7hVqX8wWsyXTcXA+57p:CBZUupclG4TREkcgl79nM+4kDe8Y5p5V` |
| ICON-DHASH | `a1b098a49a9a98a0` |

#### Technical Assessment

- The sample is tracked as `DarkShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DarkShell_099_accf5fde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20"
    family = "DarkShell"
    file_name = "accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20.exe"
    file_type = "exe"
    first_seen = "2026-12-07 05:35:39"
  condition:
    hash.sha256(0, filesize) == "accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20"
}
```

### Sample 100: `ee173a81f6f72358`

| Field | Value |
|---|---|
| SHA-256 | `ee173a81f6f723581745de380446d84f20e4684b1b9ad7b76698d1485f53bd45` |
| Family label | `VShell` |
| File name | `ee173a81f6f72358.bin` |
| File type | `exe` |
| First seen | `2026-12-07 05:24:29` |
| Reporter | `Tuxxin` |
| Tags | `exe, rozena, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd5e727ae57c4d912b2fbe2c5a414192` |
| SHA-1 | `71502d01bc195cc4179036ef03497215487ce190` |
| SHA-256 | `ee173a81f6f723581745de380446d84f20e4684b1b9ad7b76698d1485f53bd45` |
| SHA3-384 | `87720e7954789fe1210552ce05019c66d12948138e5b1f41d0e52da1eb9e5c6fd9338dc820ab6512a2b7d04bdbba2adc` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T11B71B54160545AF2E94DE3BF8587B895FD4EB248A2C80B0B0398981A2F710BBB0D9613` |
| SSDEEP | `48:6IZUBQYxZul2EywS6DC1jk7QLzgzIzQz4zAzo157D9N9XM/geu3ahr0/x:2BQMZ7EywS6DCl++D9vXeg` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_100_ee173a81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee173a81f6f723581745de380446d84f20e4684b1b9ad7b76698d1485f53bd45"
    family = "VShell"
    file_name = "ee173a81f6f72358.bin"
    file_type = "exe"
    first_seen = "2026-12-07 05:24:29"
  condition:
    hash.sha256(0, filesize) == "ee173a81f6f723581745de380446d84f20e4684b1b9ad7b76698d1485f53bd45"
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
 * Generated: 2026-12-07T08:32:32.076619+00:00
 */

rule MalwareBazaar_Mirai_001_3986e8ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75"
    family = "Mirai"
    file_name = "3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75"
    file_type = "elf"
    first_seen = "2026-12-07 08:24:17"
  condition:
    hash.sha256(0, filesize) == "3986e8ffa0e95678e9580e7bb52fad2d1fded5d803a0b4cbd8b0500278715f75"
}

rule MalwareBazaar_Mirai_002_0edbe6f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5"
    family = "Mirai"
    file_name = "0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5"
    file_type = "elf"
    first_seen = "2026-12-07 08:24:13"
  condition:
    hash.sha256(0, filesize) == "0edbe6f47b587fa34de6732790533b721b9ffc6b555fa2763d6f6def663f40a5"
}

rule MalwareBazaar_Mirai_003_f1f8e05a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26"
    family = "Mirai"
    file_name = "f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26"
    file_type = "elf"
    first_seen = "2026-12-07 08:24:08"
  condition:
    hash.sha256(0, filesize) == "f1f8e05a0dd0f54422ca019a84fd3bcf78ad74c2c2e43b1fa5d2db0ec405ad26"
}

rule MalwareBazaar_unknown_004_0a17361a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a17361a9e053160813109aae2c868b6c864fa6f70c783f059f85de8d2ca7dd4"
    family = "unknown"
    file_name = "Factura01225da1d8f2a1b0.lnk"
    file_type = "lnk"
    first_seen = "2026-12-07 08:21:30"
  condition:
    hash.sha256(0, filesize) == "0a17361a9e053160813109aae2c868b6c864fa6f70c783f059f85de8d2ca7dd4"
}

rule MalwareBazaar_unknown_005_4baa8fff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56"
    family = "unknown"
    file_name = "4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56.bin"
    file_type = "exe"
    first_seen = "2026-12-07 08:11:45"
  condition:
    hash.sha256(0, filesize) == "4baa8fffbe74a876c4b0f965a6e11ac575bf20c502b47ab9219f8943456aee56"
}

rule MalwareBazaar_unknown_006_3f6d53af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193"
    family = "unknown"
    file_name = "3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193.bin"
    file_type = "exe"
    first_seen = "2026-12-07 08:11:23"
  condition:
    hash.sha256(0, filesize) == "3f6d53af92aec254ce7af156392ccdb79140e6e98f4e11ca9ba800354f553193"
}

rule MalwareBazaar_Mirai_007_170419c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75"
    family = "Mirai"
    file_name = "170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75"
    file_type = "elf"
    first_seen = "2026-12-07 07:54:03"
  condition:
    hash.sha256(0, filesize) == "170419c66bc2fd413bdcbb6431d48e0812b2d65681d1f0d5593f72953d4b5f75"
}

rule MalwareBazaar_unknown_008_dc1c7d58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6"
    family = "unknown"
    file_name = "dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6"
    file_type = "exe"
    first_seen = "2026-12-07 07:39:48"
  condition:
    hash.sha256(0, filesize) == "dc1c7d58c83dd76a2c537056f97c28d29b4efb707a764a42d6361bb7542953b6"
}

rule MalwareBazaar_Mirai_009_ad6ab756
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3"
    family = "Mirai"
    file_name = "ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3"
    file_type = "elf"
    first_seen = "2026-12-07 07:23:55"
  condition:
    hash.sha256(0, filesize) == "ad6ab7569795f19297edb41ca84303396afa127e36a7228bdd5c8d4d442b40d3"
}

rule MalwareBazaar_unknown_010_af39aaee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684"
    family = "unknown"
    file_name = "af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684"
    file_type = "elf"
    first_seen = "2026-12-07 07:23:52"
  condition:
    hash.sha256(0, filesize) == "af39aaeecac23f62b7868351ddb62e8207bbc09c67c630349ce693ee7e496684"
}

rule MalwareBazaar_unknown_011_fe855774
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe8557743ff9623249c8f95ae072e9e53560f173feeea245a91534a20a596f57"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-07 07:22:23"
  condition:
    hash.sha256(0, filesize) == "fe8557743ff9623249c8f95ae072e9e53560f173feeea245a91534a20a596f57"
}

rule MalwareBazaar_Mirai_012_976fb12b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "976fb12b15b903b0cba4e57fc01d8e7403c725b58c45f9857111a1dc41a1f6ed"
    family = "Mirai"
    file_name = "twget.sh"
    file_type = "sh"
    first_seen = "2026-12-07 07:21:26"
  condition:
    hash.sha256(0, filesize) == "976fb12b15b903b0cba4e57fc01d8e7403c725b58c45f9857111a1dc41a1f6ed"
}

rule MalwareBazaar_Mirai_013_7f6f2f42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f6f2f42679aa2a083d7f511091efd230571d4ff626aadeab93ee9829042ef14"
    family = "Mirai"
    file_name = "t.arm7"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:24"
  condition:
    hash.sha256(0, filesize) == "7f6f2f42679aa2a083d7f511091efd230571d4ff626aadeab93ee9829042ef14"
}

rule MalwareBazaar_Mirai_014_99510175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99510175e93810511686c75eac0ed62893bc04a0c8daa7f2ca381823630ceb7a"
    family = "Mirai"
    file_name = "t.arm5"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:20"
  condition:
    hash.sha256(0, filesize) == "99510175e93810511686c75eac0ed62893bc04a0c8daa7f2ca381823630ceb7a"
}

rule MalwareBazaar_unknown_015_33361994
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "333619945f60b4fede005f1fa4fbe3c56ab246d283076c0a0a48c7c3a470bd74"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:17"
  condition:
    hash.sha256(0, filesize) == "333619945f60b4fede005f1fa4fbe3c56ab246d283076c0a0a48c7c3a470bd74"
}

rule MalwareBazaar_Mirai_016_8f1c52a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f1c52a364aae208664b409b1567749c4714bd4bdecc2751690a2b4b88099099"
    family = "Mirai"
    file_name = "t.mips"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:13"
  condition:
    hash.sha256(0, filesize) == "8f1c52a364aae208664b409b1567749c4714bd4bdecc2751690a2b4b88099099"
}

rule MalwareBazaar_Mirai_017_219d8366
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "219d8366a33b0ec14b202d196c2c2eb84afe925f070f14f59710e7deaadf289f"
    family = "Mirai"
    file_name = "t.mpsl"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:09"
  condition:
    hash.sha256(0, filesize) == "219d8366a33b0ec14b202d196c2c2eb84afe925f070f14f59710e7deaadf289f"
}

rule MalwareBazaar_Mirai_018_d8db453a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8db453a53e072c58e98136f0c5e13f9507c448b8ec366957dad53891ba54e6d"
    family = "Mirai"
    file_name = "t.arm6"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:06"
  condition:
    hash.sha256(0, filesize) == "d8db453a53e072c58e98136f0c5e13f9507c448b8ec366957dad53891ba54e6d"
}

rule MalwareBazaar_Mirai_019_bbf5527a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbf5527a5666de34044741b3644633e7a47bacb9e7dcfa8051ae6b677d769950"
    family = "Mirai"
    file_name = "t.arm"
    file_type = "elf"
    first_seen = "2026-12-07 07:21:03"
  condition:
    hash.sha256(0, filesize) == "bbf5527a5666de34044741b3644633e7a47bacb9e7dcfa8051ae6b677d769950"
}

rule MalwareBazaar_Prometei_020_0863e7af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0863e7afd5f370a68e549b88405ef997a579c8d106d0b82a30f1839e58c16bb1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 07:18:05"
  condition:
    hash.sha256(0, filesize) == "0863e7afd5f370a68e549b88405ef997a579c8d106d0b82a30f1839e58c16bb1"
}

rule MalwareBazaar_Prometei_021_81e60b20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81e60b200f11f71e7c79e3dfdb4f0de9158c6cbcaee7351b6749d81f246fd8f4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 07:16:03"
  condition:
    hash.sha256(0, filesize) == "81e60b200f11f71e7c79e3dfdb4f0de9158c6cbcaee7351b6749d81f246fd8f4"
}

rule MalwareBazaar_unknown_022_3ff26377
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ff2637775bf7d18f1f48c08bb0d27436299bf971e474139c5cd82cc6320fd3d"
    family = "unknown"
    file_name = "fuck_niggers_8.hta"
    file_type = "hta"
    first_seen = "2026-12-07 07:12:03"
  condition:
    hash.sha256(0, filesize) == "3ff2637775bf7d18f1f48c08bb0d27436299bf971e474139c5cd82cc6320fd3d"
}

rule MalwareBazaar_unknown_023_91c9f552
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91c9f55201e0815ce66836730625490a9f30fa77b1225dede586a35de0e906e3"
    family = "unknown"
    file_name = "ttt.hta"
    file_type = "hta"
    first_seen = "2026-12-07 07:09:03"
  condition:
    hash.sha256(0, filesize) == "91c9f55201e0815ce66836730625490a9f30fa77b1225dede586a35de0e906e3"
}

rule MalwareBazaar_unknown_024_cbbee9b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbbee9b383bd36ce7591a2529fe1a67f5fa018d3897b3dea820f2155361e3966"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:49"
  condition:
    hash.sha256(0, filesize) == "cbbee9b383bd36ce7591a2529fe1a67f5fa018d3897b3dea820f2155361e3966"
}

rule MalwareBazaar_unknown_025_880fab81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "880fab81f21fd3d15a514ad29b4df15b01eb1a5bbf9bc858b9189be3643b61b2"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:43"
  condition:
    hash.sha256(0, filesize) == "880fab81f21fd3d15a514ad29b4df15b01eb1a5bbf9bc858b9189be3643b61b2"
}

rule MalwareBazaar_unknown_026_ddfd0ff8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:26"
  condition:
    hash.sha256(0, filesize) == "ddfd0ff841a67229e5e6afbc413a7fac6041b15b4aac516f67cea7d7dc50310f"
}

rule MalwareBazaar_DDoSAgent_027_c6a5ece5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6a5ece52e2ceab90a371fa8da426b542e66bb96ef35f5a2c080ae097529d792"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:21"
  condition:
    hash.sha256(0, filesize) == "c6a5ece52e2ceab90a371fa8da426b542e66bb96ef35f5a2c080ae097529d792"
}

rule MalwareBazaar_unknown_028_27f27171
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27f271718975d66f8151db57b7eda60a064ecb5a517a0a744d1976bf0eda2c46"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:16"
  condition:
    hash.sha256(0, filesize) == "27f271718975d66f8151db57b7eda60a064ecb5a517a0a744d1976bf0eda2c46"
}

rule MalwareBazaar_DDoSAgent_029_d63c007c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d63c007cf22bf3421dbbd8e99209721f11dba456ffb5b28023b8ccf01b0f7e00"
    family = "DDoSAgent"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:09"
  condition:
    hash.sha256(0, filesize) == "d63c007cf22bf3421dbbd8e99209721f11dba456ffb5b28023b8ccf01b0f7e00"
}

rule MalwareBazaar_unknown_030_8d024947
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d02494790c314900b395185758ae39eb8d3ab3f4c97da3350630fac75d489ed"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-07 07:08:02"
  condition:
    hash.sha256(0, filesize) == "8d02494790c314900b395185758ae39eb8d3ab3f4c97da3350630fac75d489ed"
}

rule MalwareBazaar_unknown_031_49fe8a67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49fe8a678ba70808cc70df28a21ea042777fcfb334889ad61199346371541db0"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:58"
  condition:
    hash.sha256(0, filesize) == "49fe8a678ba70808cc70df28a21ea042777fcfb334889ad61199346371541db0"
}

rule MalwareBazaar_unknown_032_30587055
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "305870551d4ff514192e6f3d2acd5df766fe6106b745a6fdc01d377274a43f4f"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:53"
  condition:
    hash.sha256(0, filesize) == "305870551d4ff514192e6f3d2acd5df766fe6106b745a6fdc01d377274a43f4f"
}

rule MalwareBazaar_DDoSAgent_033_a0402045
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a040204515ad7c44060292f9538b150c1d49496623eaa4be98de8993b3b3b1b6"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:49"
  condition:
    hash.sha256(0, filesize) == "a040204515ad7c44060292f9538b150c1d49496623eaa4be98de8993b3b3b1b6"
}

rule MalwareBazaar_DDoSAgent_034_94cbe76e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94cbe76e3fa1bf0e32ba1f13cd2a07dff3dde73a58062a8193ecaa67fd77958a"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:45"
  condition:
    hash.sha256(0, filesize) == "94cbe76e3fa1bf0e32ba1f13cd2a07dff3dde73a58062a8193ecaa67fd77958a"
}

rule MalwareBazaar_DDoSAgent_035_aa5e4fd7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa5e4fd7404d33c224292633f752c820c7e3d8f5bb1ebcd47f6871931b39335a"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:41"
  condition:
    hash.sha256(0, filesize) == "aa5e4fd7404d33c224292633f752c820c7e3d8f5bb1ebcd47f6871931b39335a"
}

rule MalwareBazaar_unknown_036_ce56e2af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce56e2af3d6d91b8c73bf8acaf954674cbd20c7f20b2af9d9457ba57d83d110e"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:36"
  condition:
    hash.sha256(0, filesize) == "ce56e2af3d6d91b8c73bf8acaf954674cbd20c7f20b2af9d9457ba57d83d110e"
}

rule MalwareBazaar_DDoSAgent_037_7674af6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7674af6c6e2b3552265190dfd9ad528baa81354dcf609d91b6b4bde283895673"
    family = "DDoSAgent"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:32"
  condition:
    hash.sha256(0, filesize) == "7674af6c6e2b3552265190dfd9ad528baa81354dcf609d91b6b4bde283895673"
}

rule MalwareBazaar_unknown_038_8dc0c198
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8dc0c19819f6feae65b46db9628717ee7858f3f4ecc7ba29f82a325127d01f13"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:28"
  condition:
    hash.sha256(0, filesize) == "8dc0c19819f6feae65b46db9628717ee7858f3f4ecc7ba29f82a325127d01f13"
}

rule MalwareBazaar_DDoSAgent_039_72b9f536
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72b9f536e4c3c7f6cd53bb9f67c292f99209f41ed081b85a401566ab38dd19b1"
    family = "DDoSAgent"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:26"
  condition:
    hash.sha256(0, filesize) == "72b9f536e4c3c7f6cd53bb9f67c292f99209f41ed081b85a401566ab38dd19b1"
}

rule MalwareBazaar_unknown_040_37d08a7f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37d08a7f43bc80184f30cff223b6b3c5eadca7d928395d9300ab18d1eb9be35b"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:26"
  condition:
    hash.sha256(0, filesize) == "37d08a7f43bc80184f30cff223b6b3c5eadca7d928395d9300ab18d1eb9be35b"
}

rule MalwareBazaar_unknown_041_3ae3301b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ae3301b760aa772a5ccfb1d3000e66b986c7a7dcbe7df263b5b27bcfde4615f"
    family = "unknown"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:22"
  condition:
    hash.sha256(0, filesize) == "3ae3301b760aa772a5ccfb1d3000e66b986c7a7dcbe7df263b5b27bcfde4615f"
}

rule MalwareBazaar_unknown_042_87d99a8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87d99a8f0f70a6a166c7f675a81ca2372c0af3981132b735d347a4ee5d33bae4"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:19"
  condition:
    hash.sha256(0, filesize) == "87d99a8f0f70a6a166c7f675a81ca2372c0af3981132b735d347a4ee5d33bae4"
}

rule MalwareBazaar_unknown_043_e0e8842d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0e8842d422874755efe7dafa1ed0f3e85092b5124bfc8a667a85e25ed199e1d"
    family = "unknown"
    file_name = "xlite"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:17"
  condition:
    hash.sha256(0, filesize) == "e0e8842d422874755efe7dafa1ed0f3e85092b5124bfc8a667a85e25ed199e1d"
}

rule MalwareBazaar_unknown_044_b6afc647
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6afc64722fd762053f906abb47c8f7c3630e69799c865bf94b8c122c3d20674"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:13"
  condition:
    hash.sha256(0, filesize) == "b6afc64722fd762053f906abb47c8f7c3630e69799c865bf94b8c122c3d20674"
}

rule MalwareBazaar_unknown_045_f0d352c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0d352c943a61868fe9e8b2cfb6b6b6d3d5e1cb588d24a4ca15e663d6f79b552"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:09"
  condition:
    hash.sha256(0, filesize) == "f0d352c943a61868fe9e8b2cfb6b6b6d3d5e1cb588d24a4ca15e663d6f79b552"
}

rule MalwareBazaar_unknown_046_82c4a652
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82c4a652e2a70158b4bbdb244e52797c0f05dd1a6098790b044cf1b6b48ca8c7"
    family = "unknown"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:05"
  condition:
    hash.sha256(0, filesize) == "82c4a652e2a70158b4bbdb244e52797c0f05dd1a6098790b044cf1b6b48ca8c7"
}

rule MalwareBazaar_DDoSAgent_047_81ced61d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81ced61d2585b87de20e060cd5f41f94c1b77270ead099ef4ba64d964607be77"
    family = "DDoSAgent"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-07 07:07:02"
  condition:
    hash.sha256(0, filesize) == "81ced61d2585b87de20e060cd5f41f94c1b77270ead099ef4ba64d964607be77"
}

rule MalwareBazaar_unknown_048_f2b2a8fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2b2a8fe0a9812b8f30b27e879e979485652edb317065ba934bb714be9cbdcf0"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:59"
  condition:
    hash.sha256(0, filesize) == "f2b2a8fe0a9812b8f30b27e879e979485652edb317065ba934bb714be9cbdcf0"
}

rule MalwareBazaar_DDoSAgent_049_0fc41e74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fc41e74c5014b75512ee6f09d29884011d387694aa4c6fc4fb4696bdbaf0c51"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:56"
  condition:
    hash.sha256(0, filesize) == "0fc41e74c5014b75512ee6f09d29884011d387694aa4c6fc4fb4696bdbaf0c51"
}

rule MalwareBazaar_unknown_050_34192fee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34192feeb2dd1d2875aa121eb7a417495aa5a7979681b85be07c515a298d67a8"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:54"
  condition:
    hash.sha256(0, filesize) == "34192feeb2dd1d2875aa121eb7a417495aa5a7979681b85be07c515a298d67a8"
}

rule MalwareBazaar_unknown_051_a480ced1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a480ced125dbc1d3471b52b3d623184562f85b2a0546b0eb44da95984feedc54"
    family = "unknown"
    file_name = "xfull"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:51"
  condition:
    hash.sha256(0, filesize) == "a480ced125dbc1d3471b52b3d623184562f85b2a0546b0eb44da95984feedc54"
}

rule MalwareBazaar_DDoSAgent_052_68349c27
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68349c27b158c9798f73bab30dfebb1662a9216a8d970ebf5a153c1a262d7fb7"
    family = "DDoSAgent"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:48"
  condition:
    hash.sha256(0, filesize) == "68349c27b158c9798f73bab30dfebb1662a9216a8d970ebf5a153c1a262d7fb7"
}

rule MalwareBazaar_CoinMiner_053_a789fa99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a789fa994bc9a180a03947487d2518f669071eb43e4ecf65d9836130a3ac4488"
    family = "CoinMiner"
    file_name = "linux"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:45"
  condition:
    hash.sha256(0, filesize) == "a789fa994bc9a180a03947487d2518f669071eb43e4ecf65d9836130a3ac4488"
}

rule MalwareBazaar_DDoSAgent_054_3b592ef9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b592ef93574c26d0bfe5feae1c1db343ac5f9916dfd7b31ce67e8d52fb02755"
    family = "DDoSAgent"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:42"
  condition:
    hash.sha256(0, filesize) == "3b592ef93574c26d0bfe5feae1c1db343ac5f9916dfd7b31ce67e8d52fb02755"
}

rule MalwareBazaar_unknown_055_5f17786b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f17786bd042dec5fe3bd5866015a1691d3c0ef203d1782996d022de8507c360"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:39"
  condition:
    hash.sha256(0, filesize) == "5f17786bd042dec5fe3bd5866015a1691d3c0ef203d1782996d022de8507c360"
}

rule MalwareBazaar_unknown_056_cc1ebd86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc1ebd866acf998658146fa7e173b680bbdd036738faafc17de3db87d59e09fb"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:37"
  condition:
    hash.sha256(0, filesize) == "cc1ebd866acf998658146fa7e173b680bbdd036738faafc17de3db87d59e09fb"
}

rule MalwareBazaar_unknown_057_ac4a8920
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac4a89200855eef3b4f137a6681de40d234a5a871228615ff1dc3fa248441a05"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:34"
  condition:
    hash.sha256(0, filesize) == "ac4a89200855eef3b4f137a6681de40d234a5a871228615ff1dc3fa248441a05"
}

rule MalwareBazaar_DDoSAgent_058_dac5910c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dac5910cc3579cda4ebe28e6c574c9779f793ff25afef32795afe1ddc3a37752"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:31"
  condition:
    hash.sha256(0, filesize) == "dac5910cc3579cda4ebe28e6c574c9779f793ff25afef32795afe1ddc3a37752"
}

rule MalwareBazaar_DDoSAgent_059_0086dfed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0086dfeddd65b61f33dda2538d7c0ab7c1061410c9bd3e4033988229ba80e6a5"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:28"
  condition:
    hash.sha256(0, filesize) == "0086dfeddd65b61f33dda2538d7c0ab7c1061410c9bd3e4033988229ba80e6a5"
}

rule MalwareBazaar_DDoSAgent_060_59c4a3e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59c4a3e738363441d8b2724a457cff6503b5212977e1a89e6740c4e6eeed2e55"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:26"
  condition:
    hash.sha256(0, filesize) == "59c4a3e738363441d8b2724a457cff6503b5212977e1a89e6740c4e6eeed2e55"
}

rule MalwareBazaar_unknown_061_89d9cc6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89d9cc6c06dba2ff914af3dfb1d9b10aa3c95226eddab37bcb4c284a7bc623fd"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:23"
  condition:
    hash.sha256(0, filesize) == "89d9cc6c06dba2ff914af3dfb1d9b10aa3c95226eddab37bcb4c284a7bc623fd"
}

rule MalwareBazaar_DDoSAgent_062_5fed7554
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fed75541e3b8ef91e474c5e934a8d8cbca94922f1eced45ef8492eeb714766a"
    family = "DDoSAgent"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:20"
  condition:
    hash.sha256(0, filesize) == "5fed75541e3b8ef91e474c5e934a8d8cbca94922f1eced45ef8492eeb714766a"
}

rule MalwareBazaar_DDoSAgent_063_0dd25560
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0dd25560b34f1d5fc3592db83481a02e9a14e249f9797e46f33baa596cc914e6"
    family = "DDoSAgent"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:19"
  condition:
    hash.sha256(0, filesize) == "0dd25560b34f1d5fc3592db83481a02e9a14e249f9797e46f33baa596cc914e6"
}

rule MalwareBazaar_unknown_064_29738ff3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29738ff3d00505340554d45cfe60e518bd5ec74fdd09e6257a533873a56ef649"
    family = "unknown"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:17"
  condition:
    hash.sha256(0, filesize) == "29738ff3d00505340554d45cfe60e518bd5ec74fdd09e6257a533873a56ef649"
}

rule MalwareBazaar_DDoSAgent_065_cd2221ee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd2221ee280aade9f9258f9e2eb579b8ff52c2a02ddff5cf4ac93ffe99038a30"
    family = "DDoSAgent"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:14"
  condition:
    hash.sha256(0, filesize) == "cd2221ee280aade9f9258f9e2eb579b8ff52c2a02ddff5cf4ac93ffe99038a30"
}

rule MalwareBazaar_unknown_066_8d0cf169
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d0cf169d28711ed1cecfda8f7d5949f7b76622825ba460eb53cad90282158ab"
    family = "unknown"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:11"
  condition:
    hash.sha256(0, filesize) == "8d0cf169d28711ed1cecfda8f7d5949f7b76622825ba460eb53cad90282158ab"
}

rule MalwareBazaar_unknown_067_681b3689
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "681b3689f4b609eac96f9bf4355698fe09f1f123651696c75eb4f43fcf28df7c"
    family = "unknown"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:07"
  condition:
    hash.sha256(0, filesize) == "681b3689f4b609eac96f9bf4355698fe09f1f123651696c75eb4f43fcf28df7c"
}

rule MalwareBazaar_DDoSAgent_068_e465160b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e465160bb25db49723ba777042bfaa5f6735bf879204efdcedb38406d31ab6bd"
    family = "DDoSAgent"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-07 07:06:04"
  condition:
    hash.sha256(0, filesize) == "e465160bb25db49723ba777042bfaa5f6735bf879204efdcedb38406d31ab6bd"
}

rule MalwareBazaar_Prometei_069_2d4b8132
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d4b8132ececfa519cc5532c52a4afd6de787c9517f0880a7292dba0c4a458d5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 07:02:05"
  condition:
    hash.sha256(0, filesize) == "2d4b8132ececfa519cc5532c52a4afd6de787c9517f0880a7292dba0c4a458d5"
}

rule MalwareBazaar_DonutLoader_070_02f254d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02f254d2f427b1043a586f9c938f4b9df5bae9ea30c50be018b83fc858baaffb"
    family = "DonutLoader"
    file_name = "PO-F2098P4M2S 30.11.2026.xlsx Updated 05.12.2026.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:55:02"
  condition:
    hash.sha256(0, filesize) == "02f254d2f427b1043a586f9c938f4b9df5bae9ea30c50be018b83fc858baaffb"
}

rule MalwareBazaar_unknown_071_41f9c17d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41f9c17d72f958f557b6151fe7d682cc78498512ec90c7a92485714922903338"
    family = "unknown"
    file_name = "PRODUCTS LIST.pdf.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:54:42"
  condition:
    hash.sha256(0, filesize) == "41f9c17d72f958f557b6151fe7d682cc78498512ec90c7a92485714922903338"
}

rule MalwareBazaar_DarkCloud_072_18a2a34f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18a2a34f009f3d20931f81f2c7b6bc10a99ee8fc5749a1076a0aeb0e13d60ff1"
    family = "DarkCloud"
    file_name = "Purchase Interest – Product Specifications & Required Quantities.js"
    file_type = "js"
    first_seen = "2026-12-07 06:54:26"
  condition:
    hash.sha256(0, filesize) == "18a2a34f009f3d20931f81f2c7b6bc10a99ee8fc5749a1076a0aeb0e13d60ff1"
}

rule MalwareBazaar_RemcosRAT_073_361a63fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "361a63fb3a9bf5d01f4545306f7e4e60d81441132a79a6e4e59bdd0740a96fb7"
    family = "RemcosRAT"
    file_name = "Afla_GmbH_Purchase_Order_2160_2110921_Amendment_Updated_2026-12-6_pdf.js"
    file_type = "js"
    first_seen = "2026-12-07 06:54:07"
  condition:
    hash.sha256(0, filesize) == "361a63fb3a9bf5d01f4545306f7e4e60d81441132a79a6e4e59bdd0740a96fb7"
}

rule MalwareBazaar_Prometei_074_e6c0bf30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6c0bf30f3b7b5c0f42f915df3176b041c3f3e87a248c43b285fe032285efba0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:54:04"
  condition:
    hash.sha256(0, filesize) == "e6c0bf30f3b7b5c0f42f915df3176b041c3f3e87a248c43b285fe032285efba0"
}

rule MalwareBazaar_unknown_075_b7524d2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d"
    family = "unknown"
    file_name = "b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d"
    file_type = "elf"
    first_seen = "2026-12-07 06:53:49"
  condition:
    hash.sha256(0, filesize) == "b7524d2fdae31ccc57a6afd1b817a0a1ae5cc5f7aedd0f4125bfae897885807d"
}

rule MalwareBazaar_Mirai_076_e62aa97f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014"
    family = "Mirai"
    file_name = "e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014"
    file_type = "elf"
    first_seen = "2026-12-07 06:53:45"
  condition:
    hash.sha256(0, filesize) == "e62aa97f583049e23a1af9ebea1d12951fb6fbf469d66f28b079f505119fa014"
}

rule MalwareBazaar_Mirai_077_4c4b4aa9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c"
    family = "Mirai"
    file_name = "4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c"
    file_type = "elf"
    first_seen = "2026-12-07 06:53:42"
  condition:
    hash.sha256(0, filesize) == "4c4b4aa9705054570edd3435eaa36d1084f90c4ccfdbb3e2d474bc80550a2d8c"
}

rule MalwareBazaar_FormBook_078_b6bbec5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6bbec5b0d869d81aeea0b0a374f22689d678acfb4bd8f2d4a0be9c3448ba7f8"
    family = "FormBook"
    file_name = "SC_TR11670000_pdf.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:53:38"
  condition:
    hash.sha256(0, filesize) == "b6bbec5b0d869d81aeea0b0a374f22689d678acfb4bd8f2d4a0be9c3448ba7f8"
}

rule MalwareBazaar_XWorm_079_c0246c8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0246c8dd12a08c95a22983d00ff681b9f3cb13993be00c5ff8c8e2e59240ed4"
    family = "XWorm"
    file_name = "XScan12062026.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:53:22"
  condition:
    hash.sha256(0, filesize) == "c0246c8dd12a08c95a22983d00ff681b9f3cb13993be00c5ff8c8e2e59240ed4"
}

rule MalwareBazaar_VIPKeylogger_080_094d8ff1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "094d8ff1f62a255534c366a24303471fd326a1694d3b38fe7e2dfa1aaa4c0d22"
    family = "VIPKeylogger"
    file_name = "ING0987654323456789098765.JS"
    file_type = "js"
    first_seen = "2026-12-07 06:53:02"
  condition:
    hash.sha256(0, filesize) == "094d8ff1f62a255534c366a24303471fd326a1694d3b38fe7e2dfa1aaa4c0d22"
}

rule MalwareBazaar_AgentTesla_081_2645d8f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2645d8f31e5b8fae74cbb62ef323928aa36e83afb5d65a09d7bc66003a224523"
    family = "AgentTesla"
    file_name = "COMPROBANTES DE PAGO..js"
    file_type = "js"
    first_seen = "2026-12-07 06:52:32"
  condition:
    hash.sha256(0, filesize) == "2645d8f31e5b8fae74cbb62ef323928aa36e83afb5d65a09d7bc66003a224523"
}

rule MalwareBazaar_unknown_082_cacc52c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cacc52c90ad8618ab04f2da8f9d731e772c4c9dd2b948e56c325335b43c2caf2"
    family = "unknown"
    file_name = "fuck_niggers_45.hta"
    file_type = "hta"
    first_seen = "2026-12-07 06:44:06"
  condition:
    hash.sha256(0, filesize) == "cacc52c90ad8618ab04f2da8f9d731e772c4c9dd2b948e56c325335b43c2caf2"
}

rule MalwareBazaar_Prometei_083_aa6600bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa6600bb6523624e4f07903b2d9e768056dd6611e59863e13bdd76afadb4b07b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:44:04"
  condition:
    hash.sha256(0, filesize) == "aa6600bb6523624e4f07903b2d9e768056dd6611e59863e13bdd76afadb4b07b"
}

rule MalwareBazaar_SalatStealer_084_f9907513
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
    family = "SalatStealer"
    file_name = "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
    file_type = "dll"
    first_seen = "2026-12-07 06:43:11"
  condition:
    hash.sha256(0, filesize) == "f99075139b3fdaf6ff3202d07a62925a90476d2fd7496b3964562bafeae81155"
}

rule MalwareBazaar_unknown_085_162001fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445"
    family = "unknown"
    file_name = "don12089.hta"
    file_type = "hta"
    first_seen = "2026-12-07 06:35:09"
  condition:
    hash.sha256(0, filesize) == "162001fcee2749bf7f759becb94e5315020bea93db16ccafff42186e5e30a445"
}

rule MalwareBazaar_unknown_086_680c3451
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "680c345161679c095226422417044d047f09e1ab2003105856163a3ea81ec4af"
    family = "unknown"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-07 06:35:07"
  condition:
    hash.sha256(0, filesize) == "680c345161679c095226422417044d047f09e1ab2003105856163a3ea81ec4af"
}

rule MalwareBazaar_Prometei_087_a1f2300f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1f2300faccc52045edb514c19d85e2cde52b382dc68734388118e64b76d13b9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:35:03"
  condition:
    hash.sha256(0, filesize) == "a1f2300faccc52045edb514c19d85e2cde52b382dc68734388118e64b76d13b9"
}

rule MalwareBazaar_Mirai_088_e843c1fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406"
    family = "Mirai"
    file_name = "e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406.elf"
    file_type = "elf"
    first_seen = "2026-12-07 06:30:40"
  condition:
    hash.sha256(0, filesize) == "e843c1fba7eb442a2e4d507714547a3bcafda6575577aab0403934d140b78406"
}

rule MalwareBazaar_CoinMiner_089_a3c3cd52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588"
    family = "CoinMiner"
    file_name = "a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588.exe"
    file_type = "exe"
    first_seen = "2026-12-07 06:30:34"
  condition:
    hash.sha256(0, filesize) == "a3c3cd52620712398c4cc6681706ffe872ab7df45e3412cff45a62bc7f852588"
}

rule MalwareBazaar_Prometei_090_7e17720f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e17720f6db6be4102509cf13869ad4f2e1fd3b760f62c1a5fa8fb4ad564ce46"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:30:04"
  condition:
    hash.sha256(0, filesize) == "7e17720f6db6be4102509cf13869ad4f2e1fd3b760f62c1a5fa8fb4ad564ce46"
}

rule MalwareBazaar_Prometei_091_a7e8952b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7e8952b18c4b0cb9f54caca4968ea15a21b7249a1b93bc753b7271b7e06fe71"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-07 06:28:04"
  condition:
    hash.sha256(0, filesize) == "a7e8952b18c4b0cb9f54caca4968ea15a21b7249a1b93bc753b7271b7e06fe71"
}

rule MalwareBazaar_unknown_092_98c75a46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098"
    family = "unknown"
    file_name = "rooming.hta"
    file_type = "hta"
    first_seen = "2026-12-07 06:26:03"
  condition:
    hash.sha256(0, filesize) == "98c75a46361a7a469e5e7525370ec03e3ffb6bf997d86a336d08ba2941715098"
}

rule MalwareBazaar_RemusStealer_093_e1c13d04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511"
    family = "RemusStealer"
    file_name = "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511"
    file_type = "exe"
    first_seen = "2026-12-07 05:59:00"
  condition:
    hash.sha256(0, filesize) == "e1c13d045dca6263a39a448b256aec418b52f75d167c02906bea358a96f6f511"
}

rule MalwareBazaar_unknown_094_c1513d51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1513d5198cd497e2bff7074bb1b5d92b16f82bbb766d6b4deeca8e725056bce"
    family = "unknown"
    file_name = "loading.jar"
    file_type = "jar"
    first_seen = "2026-12-07 05:58:53"
  condition:
    hash.sha256(0, filesize) == "c1513d5198cd497e2bff7074bb1b5d92b16f82bbb766d6b4deeca8e725056bce"
}

rule MalwareBazaar_Prometei_095_b8854c62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d"
    family = "Prometei"
    file_name = "b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d"
    file_type = "elf"
    first_seen = "2026-12-07 05:58:36"
  condition:
    hash.sha256(0, filesize) == "b8854c6255a2f8964819c901518312f534c262b7caadc0f4c7de325db7a8272d"
}

rule MalwareBazaar_RemusStealer_096_d2764fa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2764fa418f8f3216e8348ff9bad076fc771c2c424403a6933658a68f7d8b2a5"
    family = "RemusStealer"
    file_name = "67Client.jar"
    file_type = "jar"
    first_seen = "2026-12-07 05:58:35"
  condition:
    hash.sha256(0, filesize) == "d2764fa418f8f3216e8348ff9bad076fc771c2c424403a6933658a68f7d8b2a5"
}

rule MalwareBazaar_Mirai_097_8c9c8be0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9"
    family = "Mirai"
    file_name = "8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9"
    file_type = "elf"
    first_seen = "2026-12-07 05:53:34"
  condition:
    hash.sha256(0, filesize) == "8c9c8be0e1e3a2c21d6cf14753aa34889a0bb6f75e94dd1856e70abe4bca5eb9"
}

rule MalwareBazaar_unknown_098_beba3a9b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229"
    family = "unknown"
    file_name = "beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229.exe"
    file_type = "exe"
    first_seen = "2026-12-07 05:36:54"
  condition:
    hash.sha256(0, filesize) == "beba3a9b8ac6adc4bbfc6cb14660ac7516210c4388b25611ac2aea3c38d52229"
}

rule MalwareBazaar_DarkShell_099_accf5fde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20"
    family = "DarkShell"
    file_name = "accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20.exe"
    file_type = "exe"
    first_seen = "2026-12-07 05:35:39"
  condition:
    hash.sha256(0, filesize) == "accf5fdeeeed4285a8da9956cb2a783a7d08429bfbf54bf28e2cf2f98480fb20"
}

rule MalwareBazaar_VShell_100_ee173a81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee173a81f6f723581745de380446d84f20e4684b1b9ad7b76698d1485f53bd45"
    family = "VShell"
    file_name = "ee173a81f6f72358.bin"
    file_type = "exe"
    first_seen = "2026-12-07 05:24:29"
  condition:
    hash.sha256(0, filesize) == "ee173a81f6f723581745de380446d84f20e4684b1b9ad7b76698d1485f53bd45"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
