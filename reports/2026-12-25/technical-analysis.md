# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-25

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
| Unique family labels | 11 |
| Unique file types | 6 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 55 |
| Mirai | 22 |
| Prometei | 11 |
| Snowlight | 3 |
| VShell | 2 |
| SNOWLIGHT | 2 |
| WannaCry | 1 |
| ConnectWise | 1 |
| njrat | 1 |
| AgentTesla | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 46 |
| exe | 23 |
| macho | 17 |
| sh | 7 |
| apk | 6 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `9d695fea646799be`

| Field | Value |
|---|---|
| SHA-256 | `9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca` |
| Family label | `unknown` |
| File name | `9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca` |
| File type | `elf` |
| First seen | `2026-12-25 06:11:20` |
| Reporter | `anonymous` |
| Tags | `elf, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3a5f7182e0687336604cbb66d00f959` |
| SHA-1 | `623370920a3f4658e408ba1aacd33ac58664421f` |
| SHA-256 | `9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca` |
| SHA3-384 | `7b0b72162c16011abbdcd75061b916d95a091cff9cae1571dcbd93d6be31b15e837ae6fa98b6746463c5982038d995d5` |
| TLSH | `T182A3920E2E358F7DF779C23587FB4A21975873D626E0C648D26CE9051E6034EA41FBA8` |
| SSDEEP | `3072:04LqQh8UubFQkG5SQ011GO0qUmL5ZbWAOwyg6UjGYqZQDHh8YQwC6E2wIAAAO:dOQh8tCowXTO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_9d695fea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca"
    family = "unknown"
    file_name = "9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca"
    file_type = "elf"
    first_seen = "2026-12-25 06:11:20"
  condition:
    hash.sha256(0, filesize) == "9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca"
}
```

### Sample 2: `8625f989ec41780c`

| Field | Value |
|---|---|
| SHA-256 | `8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538` |
| Family label | `unknown` |
| File name | `8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538` |
| File type | `elf` |
| First seen | `2026-12-25 06:11:17` |
| Reporter | `anonymous` |
| Tags | `arm, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df8c1ebc8f88dcbfee8d74f70bd527cb` |
| SHA-1 | `4a9a06bbf43ab0ba78c0e06916ce3c220d4dc217` |
| SHA-256 | `8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538` |
| SHA3-384 | `443cbb00d2b1f3d8c405e787e838347f6f077410c1763e6270b8610a0befd92fc1aa002e70313a1db9da724e54cb1261` |
| TLSH | `T12373D55AF8C2DA2585DA16BEFE0F919E332317A8E3DF7113DD141B2436CA91B0A7B411` |
| SSDEEP | `1536:q0n+3xW4t7PsvCose6a9ScdgP88hWjz5jKDMXYcVMx9E4pFpXPFHtxMbBZalUUio:8t7EvCrxa9Scy88sz5jieMx9E4pFpXPh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_8625f989
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538"
    family = "unknown"
    file_name = "8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538"
    file_type = "elf"
    first_seen = "2026-12-25 06:11:17"
  condition:
    hash.sha256(0, filesize) == "8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538"
}
```

### Sample 3: `d1422e164165245a`

| Field | Value |
|---|---|
| SHA-256 | `d1422e164165245a8803596c3b594e57983d286f23c5f8ee71ecea07d6ab07a1` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-25 05:56:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22149338ee628e4046c4e2bb04bc75a5` |
| SHA-1 | `df0d10b78c21749d432fdcce2ca03c4d15a0307a` |
| SHA-256 | `d1422e164165245a8803596c3b594e57983d286f23c5f8ee71ecea07d6ab07a1` |
| SHA3-384 | `a6d3efce8c0ae87a31d1ee9f647978215cf56a85e1af8fd9a1a4387860f20be1d2e615e0d2a93490428804ec60102748` |
| TLSH | `T191E31759F9818F11C5D22ABBFA1E0189731357E8D3EE7212DD284FA537CA92B0E77901` |
| TELFHASH | `t13f11c335c76e16ac1bd4c7048185803adba935e91304296b865cf70796c3dc2b72d813` |
| SSDEEP | `3072:F4MZ8kl8DZXEYKWrWbhZc1U4aI+e0RiTP2bfB5L1qGm/fh:HPlJYKWrWgq4aI+e0RIPYBZ1qV3h` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_d1422e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1422e164165245a8803596c3b594e57983d286f23c5f8ee71ecea07d6ab07a1"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-25 05:56:07"
  condition:
    hash.sha256(0, filesize) == "d1422e164165245a8803596c3b594e57983d286f23c5f8ee71ecea07d6ab07a1"
}
```

### Sample 4: `f610733c8c47e51d`

| Field | Value |
|---|---|
| SHA-256 | `f610733c8c47e51de2230ae3e3556a4c54d2de12e7b78797bd19bec659f3670d` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-25 05:56:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f8f2ea85973d586d764ac68a5801de34` |
| SHA-1 | `30671cff4a40821f9b7fe3f0b093cecbded4257a` |
| SHA-256 | `f610733c8c47e51de2230ae3e3556a4c54d2de12e7b78797bd19bec659f3670d` |
| SHA3-384 | `f37da2219780c8f9462609febee8d5aec5811761a3005b2c7410e46d8f922bedcb92a9c5bcee973a828a713f900f61d8` |
| TLSH | `T11AC33A0672180E07E1A35DF0793F1BF1A7A995C021E0F6852A1EAF699273D361986FCD` |
| SSDEEP | `3072:955kkxdX+J060M7JMp/D+EUZugchsJ2GQ12w8S:v34D0b+EUZuhSB95S` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_f610733c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f610733c8c47e51de2230ae3e3556a4c54d2de12e7b78797bd19bec659f3670d"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-25 05:56:05"
  condition:
    hash.sha256(0, filesize) == "f610733c8c47e51de2230ae3e3556a4c54d2de12e7b78797bd19bec659f3670d"
}
```

### Sample 5: `cec506ef200275f4`

| Field | Value |
|---|---|
| SHA-256 | `cec506ef200275f4b6ff45c16ef951d021a841d0b0904d126330bc4eb323b256` |
| Family label | `Mirai` |
| File name | `w.sh` |
| File type | `sh` |
| First seen | `2026-12-25 05:55:36` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94510f635356d6dfc572437752902644` |
| SHA-1 | `76db2257b4bf45f1111c3b9f05847ea66e60375f` |
| SHA-256 | `cec506ef200275f4b6ff45c16ef951d021a841d0b0904d126330bc4eb323b256` |
| SHA3-384 | `0a2dbb06435e1c1b8d1d6b74f7114440e1d01c4dc135062544371f88e706fc95028e313e8b3992d657577d4c0cba9a46` |
| TLSH | `T171E02BF15430452278CE086EFC7540DC30C10C5698481536794F9C2EF03FD6DF225564` |
| SSDEEP | `6:h1+WsV4jAckJ+72q4K+stkcWRhnjcXpRhnjIBbcsn7HRhnj6F+nfaa44ZxlYlJ6:2ZJ+7jgMDWRhj2RhjgcwjRhju+f4+8o` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_cec506ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cec506ef200275f4b6ff45c16ef951d021a841d0b0904d126330bc4eb323b256"
    family = "Mirai"
    file_name = "w.sh"
    file_type = "sh"
    first_seen = "2026-12-25 05:55:36"
  condition:
    hash.sha256(0, filesize) == "cec506ef200275f4b6ff45c16ef951d021a841d0b0904d126330bc4eb323b256"
}
```

### Sample 6: `8f11a3f968151816`

| Field | Value |
|---|---|
| SHA-256 | `8f11a3f96815181698359bc7c004bea467252d73c703c7761a04bcc030f5e891` |
| Family label | `Mirai` |
| File name | `arm` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eee6eda8363a9e37af4a10b8e2c63aec` |
| SHA-1 | `1dc0036023d1e3a768405335b2738ce089904c55` |
| SHA-256 | `8f11a3f96815181698359bc7c004bea467252d73c703c7761a04bcc030f5e891` |
| SHA3-384 | `3031fc5eb8e61d4204cd2eb118b1e76f19b3645de1d0352d3afff4b711039e6d045fd788e3a0e1a68c1a273ab26cee8f` |
| TLSH | `T13AC34A98BD419A22C6D217BBFA1E428DB71623E8D3DB3207D9284BB537C652F0D77640` |
| TELFHASH | `t1e031aa07eb680e8c5bea40b862cd511a5eec31791a125867c99caf4fa185dc3b52d027` |
| SSDEEP | `3072:vOW4inWG5lApi7d4bA+9KxUbrtkM9/VEksbi+:vOWPWGGi7ms+9KiVkM9/4b1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_8f11a3f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f11a3f96815181698359bc7c004bea467252d73c703c7761a04bcc030f5e891"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:34"
  condition:
    hash.sha256(0, filesize) == "8f11a3f96815181698359bc7c004bea467252d73c703c7761a04bcc030f5e891"
}
```

### Sample 7: `99abc4873c069796`

| Field | Value |
|---|---|
| SHA-256 | `99abc4873c069796ed3b233008f0cd2931025cd933221949b03c5129b2bbad1c` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aacaa2784caf47e5a810c1246d09b482` |
| SHA-1 | `0d025c905b6bc3e825e8b6405a6c339584d04054` |
| SHA-256 | `99abc4873c069796ed3b233008f0cd2931025cd933221949b03c5129b2bbad1c` |
| SHA3-384 | `d00a01f4fa8cd5a8fd302edbdef684fd42c68bade26105d31042e58260bf13f98d247af9b52bd722f0a052554313dac9` |
| TLSH | `T1A8C33A07B58580FCC485C6340E6FA576DE21F8DD2234FA9B3B90BF232D5AE605E29974` |
| TELFHASH | `t1973199712d52389c60e7865eb2cefe95dcb101161ce1b1d69f17be888c82b8c4d25457` |
| SSDEEP | `3072:svay9yLVMH4o5RrRwdeCk6wACvI/zqwTNxCJaE:2ay9y5I4o3rRwfkrxcfBpE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_99abc487
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99abc4873c069796ed3b233008f0cd2931025cd933221949b03c5129b2bbad1c"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:31"
  condition:
    hash.sha256(0, filesize) == "99abc4873c069796ed3b233008f0cd2931025cd933221949b03c5129b2bbad1c"
}
```

### Sample 8: `793a3b07fbea4a9e`

| Field | Value |
|---|---|
| SHA-256 | `793a3b07fbea4a9e56fef8c4864f826db96f8d155c5a28defa536d4441d4741e` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `437c5b7d9e2764f5fdf59dcc4d6d2116` |
| SHA-1 | `515ad151f0d131e97a117b1956d9929d036ba5f6` |
| SHA-256 | `793a3b07fbea4a9e56fef8c4864f826db96f8d155c5a28defa536d4441d4741e` |
| SHA3-384 | `acb50b0ac34a4eb3e19e330089004d091859ed4f7ee3b40234eeb47099d3cee9e7b7746c3b25a09ceb11af52fcd28a6c` |
| TLSH | `T103D34C52B401DDFDFC0AD276412B4F09B430F6A52F634B66B253BD3BAC252A25C2DE46` |
| SSDEEP | `1536:O2ekzqj2M3jIuI6SSCE3C+FMT8MLrDZ6lkdxDjXpBWltEOQy4m5aTl:zNzWnI6SSC+2ZeWJKtEOQy4HTl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_793a3b07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "793a3b07fbea4a9e56fef8c4864f826db96f8d155c5a28defa536d4441d4741e"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:28"
  condition:
    hash.sha256(0, filesize) == "793a3b07fbea4a9e56fef8c4864f826db96f8d155c5a28defa536d4441d4741e"
}
```

### Sample 9: `23df8e16c132a730`

| Field | Value |
|---|---|
| SHA-256 | `23df8e16c132a730084840f27911fc2ab48bcd471b96c68cd191c59bda42d7c6` |
| Family label | `Mirai` |
| File name | `aarch64` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8f708aeb228916c3c9542345c900adc5` |
| SHA-1 | `c5c909e0419a615a6cfb32677cced17f40614f1e` |
| SHA-256 | `23df8e16c132a730084840f27911fc2ab48bcd471b96c68cd191c59bda42d7c6` |
| SHA3-384 | `8f8c3a9256881a7f0dbc45a9554b6451b15c0dd8b8e53e4a538de7d275776cf60ee231932ce068e3d8684062c339b41b` |
| TLSH | `T137E37E54AA0F7E41CACAE2BEE85A0FA3311738B49354D1772F00529DD8DFEA58CF1526` |
| SSDEEP | `3072:g+SvfSflhzSdBpTNNpUhiOlDLtQtCfsoynhUVkrsBkdI5h+ifdJKhRFqfR:g+WCntQtCfsoehUVYO5h/fTKZO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_23df8e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23df8e16c132a730084840f27911fc2ab48bcd471b96c68cd191c59bda42d7c6"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:26"
  condition:
    hash.sha256(0, filesize) == "23df8e16c132a730084840f27911fc2ab48bcd471b96c68cd191c59bda42d7c6"
}
```

### Sample 10: `0b82a09a6b37abba`

| Field | Value |
|---|---|
| SHA-256 | `0b82a09a6b37abba3e680fd66fc34d7e510c1271375b9855f62a039bfeb6ac63` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87070a50ed4c37f8b34517edcdbb1ec8` |
| SHA-1 | `6e24bf0828903460b868f1788bfb2fd3b2ad6e0f` |
| SHA-256 | `0b82a09a6b37abba3e680fd66fc34d7e510c1271375b9855f62a039bfeb6ac63` |
| SHA3-384 | `ab87035a2008318c747dd9004c211b2adbcfbfc81fc2ba4216bbadfe86d9a3e83d210cc67edae07f329027d4346a29d7` |
| TLSH | `T14EA33AD5A583D4B1E913A5752027A732CE31E6B52124FACAF77C9B32BC12342ED0A75C` |
| TELFHASH | `t1da31b6bab6730ce4abc06807e60d57716d4cf73b287066e30af355643663980517bd39` |
| SSDEEP | `3072:AQfrLq9yTAvlDtLJ37JYtFZ1fYCcuH5QnfR15MCO:AerLq9yTQxn37mFyhMCO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_0b82a09a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b82a09a6b37abba3e680fd66fc34d7e510c1271375b9855f62a039bfeb6ac63"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:24"
  condition:
    hash.sha256(0, filesize) == "0b82a09a6b37abba3e680fd66fc34d7e510c1271375b9855f62a039bfeb6ac63"
}
```

### Sample 11: `16d007cfc5702533`

| Field | Value |
|---|---|
| SHA-256 | `16d007cfc5702533da1add2cf7eb8747c4b975e0c8e9ba359e4150a825eb1a2e` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `52ad3246b211e1d58ad323c6f7569070` |
| SHA-1 | `13d9f4e8e8bf80022173525cc718004b4cd1bf13` |
| SHA-256 | `16d007cfc5702533da1add2cf7eb8747c4b975e0c8e9ba359e4150a825eb1a2e` |
| SHA3-384 | `b1d9222eedda7f50b0def3b885a4a6c2ea5e02ce6f43e2f24c737225a7249dd08d02f7c2aba2eff90af7a1848439dbc4` |
| TLSH | `T14DC33998B951DA12C5D21BBBFA1E4289B71623E8D3DF3207D9284FA437C642F0D7B641` |
| TELFHASH | `t19b318b2beb611e8c57e542a851de40371bec395d0b0224979a8daf9fc586cc1743982b` |
| SSDEEP | `3072:QqMrfENRnpGtF4+IibPM+9DPDdHB6YpwtQ6N2:Qq8epGtIcU+9Dbf6Y6tLA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_16d007cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16d007cfc5702533da1add2cf7eb8747c4b975e0c8e9ba359e4150a825eb1a2e"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:21"
  condition:
    hash.sha256(0, filesize) == "16d007cfc5702533da1add2cf7eb8747c4b975e0c8e9ba359e4150a825eb1a2e"
}
```

### Sample 12: `59a786ff8463de50`

| Field | Value |
|---|---|
| SHA-256 | `59a786ff8463de5076651dd154b15301c12bd3596193920d466ce5fa5ce6cd8d` |
| Family label | `Mirai` |
| File name | `mpsl` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09a7993d3096bd04af0436bbce8548ed` |
| SHA-1 | `172d54a64965fc1aeb1ff451c53ae4727568d3fc` |
| SHA-256 | `59a786ff8463de5076651dd154b15301c12bd3596193920d466ce5fa5ce6cd8d` |
| SHA3-384 | `70c26e7177e9e140e8ef5b64dd1213b786187830aac33de9b59c5cdf924339acb71e86409b8082aa1364ac175aa37c66` |
| TLSH | `T1F8F3F807FB202EF7E8AECC7781A91B0524DC594B22E47B763574C428BA5B14B59E3DB0` |
| SSDEEP | `1536:RE7OLl74Z8IFTaPS6x1wALpnLc1vfGBgEYo29HE36JjCtFOX9oDNd5MeZLr/fLQr:6iL88i+p8YpQmgEYxHSBd5MepQom3i6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_59a786ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59a786ff8463de5076651dd154b15301c12bd3596193920d466ce5fa5ce6cd8d"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:19"
  condition:
    hash.sha256(0, filesize) == "59a786ff8463de5076651dd154b15301c12bd3596193920d466ce5fa5ce6cd8d"
}
```

### Sample 13: `81773a4cf25ec10e`

| Field | Value |
|---|---|
| SHA-256 | `81773a4cf25ec10e13fd4628e098f7b5d0b05d8c2e416c56c9320289d661d87a` |
| Family label | `Mirai` |
| File name | `arm6` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7fbe88215cdf47aa70e46606cc239bb5` |
| SHA-1 | `578f04c0a4c36b5ba48da60fc46f836ba5faa448` |
| SHA-256 | `81773a4cf25ec10e13fd4628e098f7b5d0b05d8c2e416c56c9320289d661d87a` |
| SHA3-384 | `45bac71b9fdf5b5a8d348fb580fbd315ccc71d5604d6918609ceddd0bf90aba164a3910388e11a5d0b34c3bc6563a130` |
| TLSH | `T177D31759B8918E22C5D21BBAFA1E018AB31717E8D3DF7217DD280FB4738692B0D77605` |
| TELFHASH | `t17a111235ffb6240d03f8c3d0428d906a9fe835ad1b613cbe414c631e4592ec2ba2ec22` |
| SSDEEP | `3072:/Uvpf91wUzCEYzWge0eD8CuJarDpuUS1N+jMbU+YIw6:+tEUtYzW30e6JarDpuL+46In` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_81773a4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81773a4cf25ec10e13fd4628e098f7b5d0b05d8c2e416c56c9320289d661d87a"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:16"
  condition:
    hash.sha256(0, filesize) == "81773a4cf25ec10e13fd4628e098f7b5d0b05d8c2e416c56c9320289d661d87a"
}
```

### Sample 14: `24aec2450701fa88`

| Field | Value |
|---|---|
| SHA-256 | `24aec2450701fa88cae811449765b2ec64200212f8339358bd027c56de26d7ab` |
| Family label | `Mirai` |
| File name | `i686` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1adbb1a30d3901bdec3ba7c27789c09c` |
| SHA-1 | `cde64a9752a8cd7ae7f6cef4285f3ebf29a4c82e` |
| SHA-256 | `24aec2450701fa88cae811449765b2ec64200212f8339358bd027c56de26d7ab` |
| SHA3-384 | `02cc16e44467c4db76a1884cf60b7693a315b5f0ece1946753e927b47c603776ae0cb6bfc19011e1f7f6950b42169424` |
| TLSH | `T184B31851B94B41F9D94389305067F33FCE3099694031C9AEFFADAF3AD927B02690625E` |
| TELFHASH | `t1f831bcb5f67a0dd89bd49803f24f6b606d0db5bb742036b819fa951232b250093bdd39` |
| SSDEEP | `3072:5oALBdHkkPMzfac6nJnWad4q4Lz2+MY4A:akB5kkPMzfac6JnfKaFA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_014_24aec245
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24aec2450701fa88cae811449765b2ec64200212f8339358bd027c56de26d7ab"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:14"
  condition:
    hash.sha256(0, filesize) == "24aec2450701fa88cae811449765b2ec64200212f8339358bd027c56de26d7ab"
}
```

### Sample 15: `a1c9a946f642530b`

| Field | Value |
|---|---|
| SHA-256 | `a1c9a946f642530be93341fcb18f98ae8654eb9f898bd862198bf3d3e8868e2e` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fdc9b8a609469a2ba753bfa1d0a7337d` |
| SHA-1 | `6bad3af13a3729fe679eca257b525451020bb157` |
| SHA-256 | `a1c9a946f642530be93341fcb18f98ae8654eb9f898bd862198bf3d3e8868e2e` |
| SHA3-384 | `53968a35a421193e9a3ee2e4c9206d7f8dc349a27c3e050623cba00aac5aef9119cb839dce46b23a1cc1a8ff812a6ad4` |
| TLSH | `T1CFF3D75E7E758F2CF399823583F78A25622527C616E0C54AE2BCFE215F2428D240FF65` |
| TELFHASH | `t1ab21c05c4a7413f49b715d9d16deebb7e5a030df1a312d378d01a9aebbada421d00c0c` |
| SSDEEP | `3072:TlJt+5SLrB/ZwN81ijXHK22ifbDpwNYLzpa1:5Jt+0fB/ZwN81izfhnLFa1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_a1c9a946
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1c9a946f642530be93341fcb18f98ae8654eb9f898bd862198bf3d3e8868e2e"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:11"
  condition:
    hash.sha256(0, filesize) == "a1c9a946f642530be93341fcb18f98ae8654eb9f898bd862198bf3d3e8868e2e"
}
```

### Sample 16: `83209d32b30e3d23`

| Field | Value |
|---|---|
| SHA-256 | `83209d32b30e3d230e64ad68b1e02a49b14db88b9019070751e368e1b27c83ed` |
| Family label | `Mirai` |
| File name | `spc` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e67b683975c895b6c8919404ffd5ca5` |
| SHA-1 | `9df079c98e37911b39d1db76241301ca771b3cda` |
| SHA-256 | `83209d32b30e3d230e64ad68b1e02a49b14db88b9019070751e368e1b27c83ed` |
| SHA3-384 | `3ad7cfb7b714a2139d8fd62d5964e3c1b1c91cc19dce2abff7375e6faf0f88ef88f13eda9bed01f95771f8a3ccac62f1` |
| TLSH | `T1C7D34C3674B52D2BC0D1687E21F74B21F5F667A825A4C60E7DB10DCEBF306402526BE6` |
| SSDEEP | `1536:Zt/HNMlzs/sASpucIt4mUl6DAVg1uwB230p5ozmjlM5AJlxAGSYt09sK0CAQ:ZuvVpIUph30Uzmjl8axMPhAQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_83209d32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83209d32b30e3d230e64ad68b1e02a49b14db88b9019070751e368e1b27c83ed"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:09"
  condition:
    hash.sha256(0, filesize) == "83209d32b30e3d230e64ad68b1e02a49b14db88b9019070751e368e1b27c83ed"
}
```

### Sample 17: `e9c34a684fdf6279`

| Field | Value |
|---|---|
| SHA-256 | `e9c34a684fdf627987a3b56c83deb307a7c3757014a7ecfb4edd4fbf4c78670f` |
| Family label | `Mirai` |
| File name | `sh4` |
| File type | `elf` |
| First seen | `2026-12-25 05:55:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `84fc6bdf5b96e617e2554dde78ba0134` |
| SHA-1 | `ea2698c2927a0bccf245fc539a6f15dae2acc152` |
| SHA-256 | `e9c34a684fdf627987a3b56c83deb307a7c3757014a7ecfb4edd4fbf4c78670f` |
| SHA3-384 | `8ddd4d08d990ca27515212e9ea5bc0d3c7dad9a1d72e83f15a3b4fbe53b40b5679a1677c56255bcd002d26833e6078c5` |
| TLSH | `T192B38D32D9B92ED4C185C470B0B59E389B2395C452462FBA69B5C7A8204FFDCF50ABF4` |
| SSDEEP | `3072:lZLDApOiPfjv7rOShFoMVe/3ynSFHHnhw4:lxqOiPbfOKFoMV23NnhZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_e9c34a68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9c34a684fdf627987a3b56c83deb307a7c3757014a7ecfb4edd4fbf4c78670f"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:06"
  condition:
    hash.sha256(0, filesize) == "e9c34a684fdf627987a3b56c83deb307a7c3757014a7ecfb4edd4fbf4c78670f"
}
```

### Sample 18: `4d2ea442829712ff`

| Field | Value |
|---|---|
| SHA-256 | `4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760` |
| Family label | `unknown` |
| File name | `honeypot-sample-4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760` |
| File type | `sh` |
| First seen | `2026-12-25 05:44:21` |
| Reporter | `loryy` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4ee52856c724399be85af4b2f54b995c` |
| SHA-1 | `2a99c80b01b120396daa0e3285e8bfceac51e0dc` |
| SHA-256 | `4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760` |
| SHA3-384 | `a3871d50a54c1018b7e85762cf619d14d9b7c41337ee1516fb78fb42abbe03546626696213c215dbb70d9f846e0ed56a` |
| TLSH | `T1589236F9914401B687D78CC8BD9D1898D3600C1ADF9BA0821627F2DA77BE2BD460D77B` |
| SSDEEP | `384:aQQOnYWO5/oaRqOtZsQWuicja9rH9FAaFsF3:jQ9P7Wup` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_4d2ea442
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760"
    family = "unknown"
    file_name = "honeypot-sample-4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760"
    file_type = "sh"
    first_seen = "2026-12-25 05:44:21"
  condition:
    hash.sha256(0, filesize) == "4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760"
}
```

### Sample 19: `12a6fb2e849fbaf3`

| Field | Value |
|---|---|
| SHA-256 | `12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86` |
| Family label | `unknown` |
| File name | `Setup.exe` |
| File type | `exe` |
| First seen | `2026-12-25 05:37:15` |
| Reporter | `5kidRoot` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `23e92a9618aa4db534b5f07d16bd19e2` |
| SHA-1 | `5244fe87c423006c9f94f9a1aa12e6f9903a31f9` |
| SHA-256 | `12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86` |
| SHA3-384 | `0faf2dc00bf1a0690fb685a1b95f9e15e13c48daf3f6c3fd791d5c90fa3e5a7c7b4920452e86303b6aa1235e83230d43` |
| IMPHASH | `e78a427cf2fc02f2978ee199a6c7248a` |
| TLSH | `T1EA050252FE9409F4D055D6B8C6457A26F6B23C0207209EFF169913AE3E337E09E39B19` |
| SSDEEP | `12288:yjmz0chN0q0wh2h7lJYqAgzPjJthzdk3ZWmomJdC4K/UlSED/0EN62W:bzDjhAJqgjVndmZJK/UlS` |
| ICON-DHASH | `204cb26161b24c20` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_12a6fb2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86"
    family = "unknown"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-25 05:37:15"
  condition:
    hash.sha256(0, filesize) == "12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86"
}
```

### Sample 20: `24dea5eb5666224b`

| Field | Value |
|---|---|
| SHA-256 | `24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7` |
| Family label | `unknown` |
| File name | `24dea5eb5666224b.bin` |
| File type | `exe` |
| First seen | `2026-12-25 05:24:25` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13c19f9fd959d3d03332acff9ac96749` |
| SHA-1 | `37121e4acc8c14e57f4cf5ce1e835cecbce60119` |
| SHA-256 | `24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7` |
| SHA3-384 | `65acfc81589b39fee3ccc4a2ca77aac22042f96026b572eab30d1a70863b4c60c75956ab4d73690eec78015f941a079c` |
| IMPHASH | `36f1c8a3a884bd36ce44b40900f531bf` |
| TLSH | `T1174733ECA449372CC013C4358523F915B2BA261F2BEDD5E9BACB6A903F8F814DA05F45` |
| SSDEEP | `786432:BBdIlANVVJnXyAY2UbGVpY+4Lcy7XcMz8bu:BBdEWVnCl2ikpY+4LcusVb` |
| ICON-DHASH | `928e9edcd89e8e86` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_24dea5eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7"
    family = "unknown"
    file_name = "24dea5eb5666224b.bin"
    file_type = "exe"
    first_seen = "2026-12-25 05:24:25"
  condition:
    hash.sha256(0, filesize) == "24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7"
}
```

### Sample 21: `4b32d43e0db4325a`

| Field | Value |
|---|---|
| SHA-256 | `4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2` |
| Family label | `unknown` |
| File name | `honeypot-sample-4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2` |
| File type | `sh` |
| First seen | `2026-12-25 05:24:16` |
| Reporter | `loryy` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4892cb891425755881ed5665fc67108` |
| SHA-1 | `145074277cc9cc38baa78d999d28fdc91300039a` |
| SHA-256 | `4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2` |
| SHA3-384 | `fe3edf8e3d0ce3420c56bb6b5213efa98248d24b1e06a06389a04b5fb35f1e6e25d5381bc063000d2c08b51e26c4cb45` |
| TLSH | `T1B19236F9914401B687D78CC8BD9D2898D3600C4ADF9BA0821627F1DA77BE2BD460D77B` |
| SSDEEP | `384:aQ7nnYWO5/oaRqOtZsQWuicja9rH9FAaFsF3:j7gP7Wup` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_4b32d43e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2"
    family = "unknown"
    file_name = "honeypot-sample-4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2"
    file_type = "sh"
    first_seen = "2026-12-25 05:24:16"
  condition:
    hash.sha256(0, filesize) == "4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2"
}
```

### Sample 22: `6bfa823aff6912dd`

| Field | Value |
|---|---|
| SHA-256 | `6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53` |
| Family label | `WannaCry` |
| File name | `6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53` |
| File type | `exe` |
| First seen | `2026-12-25 05:15:17` |
| Reporter | `pawscobbler` |
| Tags | `dionaea, exe, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11488c2f80b8a3dffb55710607173db0` |
| SHA-1 | `6c7b038622396584e5b1947a05e5d33ca92b5ba1` |
| SHA-256 | `6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53` |
| SHA3-384 | `89e5434c62022341b5b6814fbee3dc2cf473c4ec87b1b3544c5df280960d3fc0b367efb72c279296b6daebb44fef52e8` |
| IMPHASH | `0cdadfa1098d845dd3b4cf92625b5f04` |
| TLSH | `T1D0735B09329CC4B8C44A6274DCA35E15E3B2BC4E537DC60F1FA49A6A6F937817925F23` |
| SSDEEP | `1536:ngYfl6LEVTCATBbD6pSgr+sRPcTcA/kJOty1IYyvlVaThD0:jILEVTCW5DgSglPcTcKV+LydVaND0` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_022_6bfa823a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"
    family = "WannaCry"
    file_name = "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"
    file_type = "exe"
    first_seen = "2026-12-25 05:15:17"
  condition:
    hash.sha256(0, filesize) == "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"
}
```

### Sample 23: `0d936d6aec923982`

| Field | Value |
|---|---|
| SHA-256 | `0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0` |
| Family label | `unknown` |
| File name | `inner_0d936d6aec92.exe` |
| File type | `exe` |
| First seen | `2026-12-25 05:11:54` |
| Reporter | `amirulcyber` |
| Tags | `etherhiding, exe, REF2859, RevStealer, stealer, unpacked` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2db10fa4ef0e2684894a965fe1db8b59` |
| SHA-1 | `a1b755545421fe0ed6b8b6b07ed3a897e32b1f13` |
| SHA-256 | `0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0` |
| SHA3-384 | `7dd73b674e953fb997539045226d1648f4540fd9046fe6f348a9a27067988ca3fc021f7556743eb1a2af6a56c4e3978d` |
| IMPHASH | `89d5b396abefde7ca61cd74ba5d28193` |
| TLSH | `T122948CADEB4401F8E97BE178C547961BF2F274985530AB0F07B54AB21F73262A93E305` |
| SSDEEP | `12288:A3OTBLVHVqANmSRgrQmC67D4p/xtgD3bKZ:msx1HRU4pptqL+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_0d936d6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0"
    family = "unknown"
    file_name = "inner_0d936d6aec92.exe"
    file_type = "exe"
    first_seen = "2026-12-25 05:11:54"
  condition:
    hash.sha256(0, filesize) == "0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0"
}
```

### Sample 24: `0841a6a623aa9dc9`

| Field | Value |
|---|---|
| SHA-256 | `0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f` |
| Family label | `unknown` |
| File name | `Github_Setup.exe` |
| File type | `exe` |
| First seen | `2026-12-25 05:11:45` |
| Reporter | `amirulcyber` |
| Tags | `crypter, exe, github, REF2859, RevStealer, signed, stealer, sync-localhost` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `523457c10bb5a07934ca49fc340c7a9f` |
| SHA-1 | `5e828f2aaf906ddc863582cbbe51c5a137b2b0be` |
| SHA-256 | `0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f` |
| SHA3-384 | `dfbb76e5e17e426c8babe48e24edc938f191b938c596d44a9f666a3c0e1fb6583c0eca81e1f8ab9dd6ffa0fcd7e223fc` |
| IMPHASH | `3c4b9f1183ccc7763fdc4fc837a01850` |
| TLSH | `T194C5D74FA3E5021A65D626B6720B7252FB27C53542DAF21278EEC43D32A78BF05365F0` |
| SSDEEP | `24576:N0Qu+uCC3v3r367uEJqzGlb9Q8IisXyUXAjTVB3WHqTIVtV8gB:N0Qu+uv7dEPLIisssjSk` |
| ICON-DHASH | `71d8f0e0e0f2c071` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_0841a6a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f"
    family = "unknown"
    file_name = "Github_Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-25 05:11:45"
  condition:
    hash.sha256(0, filesize) == "0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f"
}
```

### Sample 25: `6095541c6519f239`

| Field | Value |
|---|---|
| SHA-256 | `6095541c6519f239a26c1f28b5c033d9ee9100425a083eef859c1f017bbe9824` |
| Family label | `unknown` |
| File name | `be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6.bin` |
| File type | `elf` |
| First seen | `2026-12-25 05:11:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a0825282b63511bd7e62657e2282130` |
| SHA-1 | `73920bf678609d2403cfe3a9e912d78db0cf47d5` |
| SHA-256 | `6095541c6519f239a26c1f28b5c033d9ee9100425a083eef859c1f017bbe9824` |
| SHA3-384 | `dbcb384ac486d1afd48073844e53048d1b46fa7242a43206614093fe2ee0b8e5e6a43239a7d121ae45b49d2cfec6a379` |
| TLSH | `T18FC56C16BCD245E6C1BEF230899252A17B717CA5473177E32F90AABD1A35BD46E3D300` |
| TELFHASH | `t1e81354495cf10e1629ca23f76c7409c5237be00f15a97521ae5cc3f929ee49d193bf2a` |
| GIMPHASH | `821eee419b3ba0dda4af3694d0c83f83a9365fbcbe22549e0f0e8a918aadaa7b` |
| SSDEEP | `49152:wqdqlQ4OnyXMcTl4zU1SwYXzfzuxpnLsutmwTt7:joOnGMcmjfKfLoG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_6095541c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6095541c6519f239a26c1f28b5c033d9ee9100425a083eef859c1f017bbe9824"
    family = "unknown"
    file_name = "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6.bin"
    file_type = "elf"
    first_seen = "2026-12-25 05:11:14"
  condition:
    hash.sha256(0, filesize) == "6095541c6519f239a26c1f28b5c033d9ee9100425a083eef859c1f017bbe9824"
}
```

### Sample 26: `be81a7fb61f9ea26`

| Field | Value |
|---|---|
| SHA-256 | `be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6` |
| Family label | `unknown` |
| File name | `be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6.bin` |
| File type | `elf` |
| First seen | `2026-12-25 05:10:50` |
| Reporter | `IDON` |
| Tags | `Docker, elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `094085675570a18a9225399438471cc9` |
| SHA-1 | `9b93a8a1d6a300cad7acff15cb604ded4fbbc80b` |
| SHA-256 | `be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6` |
| SHA3-384 | `8f0991e0744812c224cbc6a415c76ee4a0b3147b5c2ea1b2c4ffe41ebda8e56874bf7f290786a5076ffb2ec700c319d6` |
| TLSH | `T15D6533CA8E2666725BA7187451D9F8F55BAAB0B30A0AB7331C17CDF843337D7E418486` |
| SSDEEP | `24576:0TqEhrhC6GpX1sDD+v96aXgKPEREJzlG0aNQkly4UeyQZD+tt5RB1qoy1MEHQb:+qIh6Z1Jv96/EBlaSkly4Ue5ZD+to1Mr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_be81a7fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6"
    family = "unknown"
    file_name = "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6.bin"
    file_type = "elf"
    first_seen = "2026-12-25 05:10:50"
  condition:
    hash.sha256(0, filesize) == "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6"
}
```

### Sample 27: `f07216b8607c3477`

| Field | Value |
|---|---|
| SHA-256 | `f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423` |
| Family label | `Mirai` |
| File name | `f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423` |
| File type | `elf` |
| First seen | `2026-12-25 05:00:12` |
| Reporter | `EnthecSolutions` |
| Tags | `arm, elf, enthec, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `03eacc8d9893e5981b9721ee9cba25af` |
| SHA-1 | `1b13d3e6ddb6518292fd3907dc1a1da70713259c` |
| SHA-256 | `f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423` |
| SHA3-384 | `52771b092072990df23a26fa865178e5085c9d453314acc057bf4fbfdf0dfa8911d43a1146e39af6b7861da4af5e4fc9` |
| TLSH | `T1D3E33B46E6818B13C4D2177AFADF42553323AB54E3DB33069928BFB43F8679A0E67501` |
| TELFHASH | `t11421cd325761052a6a91c960dcfe97b1252c97172748ef33df3584cc641a09ae63bc4f` |
| SSDEEP | `3072:sOk3DbGOzaWkV5wFecVpiVE+HayTpPiatM/9sKGfMfmF3ZExW:EDnzaWkV5wFDVgEOampPioM/9tDmF3Z1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_f07216b8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423"
    family = "Mirai"
    file_name = "f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423"
    file_type = "elf"
    first_seen = "2026-12-25 05:00:12"
  condition:
    hash.sha256(0, filesize) == "f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423"
}
```

### Sample 28: `b6298565378faabb`

| Field | Value |
|---|---|
| SHA-256 | `b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824` |
| Family label | `unknown` |
| File name | `b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824.apk` |
| File type | `apk` |
| First seen | `2026-12-25 04:45:28` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `67df5dc87685dc5c1a7c3f4aaaa613a2` |
| SHA-1 | `85f3ef77042e54d30dc0ff852024fb7d7a0b4892` |
| SHA-256 | `b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824` |
| SHA3-384 | `e7496b597badcc34acc7456ec060fa1f3cec6ede6440ed507f69c1c3218c6888237b60d13aa21b54784c7f9793a999b6` |
| TLSH | `T14017338C7E33BFA9DE23047327598D799789F027384A87B4B4AC352A4F91293407757A` |
| SSDEEP | `393216:1ilmO5vqkShbgdZfyU9yxHwOrXjTU9bK5fEH90VFnYg3ttEI:glm6vqbhbcyUUxHVXXUFHy9d5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_b6298565
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824"
    family = "unknown"
    file_name = "b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824.apk"
    file_type = "apk"
    first_seen = "2026-12-25 04:45:28"
  condition:
    hash.sha256(0, filesize) == "b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824"
}
```

### Sample 29: `03c293cf6cdc7983`

| Field | Value |
|---|---|
| SHA-256 | `03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb` |
| Family label | `Mirai` |
| File name | `03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb` |
| File type | `elf` |
| First seen | `2026-12-25 04:40:08` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e646e05a601e1ab4281b9a0b7f6504d` |
| SHA-1 | `a712acd8c2e0232ff4efc425fcd6499f5737e6f4` |
| SHA-256 | `03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb` |
| SHA3-384 | `17d3e65a2733c5db3d06c97bd78264828b24c601e1d8096547cda0e171cb3f2828d9fe909c401de17967f71ce79a16c5` |
| TLSH | `T12704198AFD81AF1585C527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E7A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPb:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_03c293cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb"
    family = "Mirai"
    file_name = "03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb"
    file_type = "elf"
    first_seen = "2026-12-25 04:40:08"
  condition:
    hash.sha256(0, filesize) == "03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb"
}
```

### Sample 30: `3040ead631bfe9aa`

| Field | Value |
|---|---|
| SHA-256 | `3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8` |
| Family label | `unknown` |
| File name | `3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8.apk` |
| File type | `apk` |
| First seen | `2026-12-25 04:34:59` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c7bfc5940b4eae67809d6eab890399c` |
| SHA-1 | `53ea5637a4d32bb4635119d31960e438dade2bc4` |
| SHA-256 | `3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8` |
| SHA3-384 | `40403033e70bdf5cfe78e6a777a14d14b72c4a5390d5597ac803db79c88247f0df5717bbe7d239a67fd786ca55d59344` |
| TLSH | `T18E1733ACC51A8FD4D813143E9296FCB322C7742FF19B1439736E5138D7E140AE5A2AB6` |
| SSDEEP | `393216:tzNeYgfMRcWrxu+5GPKYGJb2xKguCkq+c2tfm6F3IEY:jYflZ+5sGg5uCSc2tu6W` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_3040ead6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8"
    family = "unknown"
    file_name = "3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8.apk"
    file_type = "apk"
    first_seen = "2026-12-25 04:34:59"
  condition:
    hash.sha256(0, filesize) == "3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8"
}
```

### Sample 31: `0ccccfd4145b9d41`

| Field | Value |
|---|---|
| SHA-256 | `0ccccfd4145b9d41127412d833f71de316219ad5cf41746f849bc34cf918c4a6` |
| Family label | `unknown` |
| File name | `macho_0ccccfd4145b.bin` |
| File type | `macho` |
| First seen | `2026-12-25 04:29:33` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab2e5cc55ced7c4ccb77af662d43be0d` |
| SHA-1 | `14dda1b44926b9ebb7223e8495d65f36d230abe0` |
| SHA-256 | `0ccccfd4145b9d41127412d833f71de316219ad5cf41746f849bc34cf918c4a6` |
| SHA3-384 | `499ed7d1f2e2f1f4db76d397aa7d1bab0ea66b6a3b8c4d7b7af2f408882c23bd2a1beb8cd57a62f5dea55a1a145f9148` |
| TLSH | `T1FB361260CF5BA59AE51600336CCA4F554A3025A0CD08EEE51B12F37A9F372E376964FB` |
| SSDEEP | `49152:VBqZEaHnJ214kVoDcctqduKZwGYJ9jJTHKsrZK0/3D214W1Ab0cl8dOK0:VBqqwGMJTHKsrZKE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_0ccccfd4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ccccfd4145b9d41127412d833f71de316219ad5cf41746f849bc34cf918c4a6"
    family = "unknown"
    file_name = "macho_0ccccfd4145b.bin"
    file_type = "macho"
    first_seen = "2026-12-25 04:29:33"
  condition:
    hash.sha256(0, filesize) == "0ccccfd4145b9d41127412d833f71de316219ad5cf41746f849bc34cf918c4a6"
}
```

### Sample 32: `cea823fd3f71f839`

| Field | Value |
|---|---|
| SHA-256 | `cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674` |
| Family label | `unknown` |
| File name | `cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674.exe` |
| File type | `exe` |
| First seen | `2026-12-25 04:26:10` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1baa019d5241f7cc2b087634db8b276f` |
| SHA-1 | `596bc2694ed6ad9e3916be5ed6e66d7ec2ae708e` |
| SHA-256 | `cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674` |
| SHA3-384 | `615c07234f6f7580f1acd89db5a68425eb1a5cd8188cc7160beebbedda7723b6d1aee44449695b460ba95a18493a5635` |
| IMPHASH | `98bdafd53d615445fc1e3f637b2b93ed` |
| TLSH | `T1F4746C06F7A914F5D4B7C1388952551AFAF2BC264724ABCF27A04B572F236E0AD3E710` |
| SSDEEP | `6144:yPDobaIH5mtbGuEKdS6WINWuJuGLRyi8ovllcrKxI0nj9:eDAMGuEKw6WINIGLRQsWKxPn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_cea823fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674"
    family = "unknown"
    file_name = "cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674.exe"
    file_type = "exe"
    first_seen = "2026-12-25 04:26:10"
  condition:
    hash.sha256(0, filesize) == "cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674"
}
```

### Sample 33: `93679f9a1444a713`

| Field | Value |
|---|---|
| SHA-256 | `93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531` |
| Family label | `unknown` |
| File name | `93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531` |
| File type | `sh` |
| First seen | `2026-12-25 04:06:29` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `000a3458db89a6b65a2b6c269fa20a8a` |
| SHA-1 | `e7ec92020f472e95da3e7324d93b886583869969` |
| SHA-256 | `93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531` |
| SHA3-384 | `fbd6d3aba00ba4e191b8d6dd3a2b3cf06a368513462aa848fc8596703f29e2a1644dc32b51d676ce9a56bd2ca55855a0` |
| TLSH | `T15F31DEE3B9F284B2F45C08BCA35AB145FA9B096F4534AD0164C3A8206E289C7B11DA31` |
| SSDEEP | `24:oPpcRq7fup56BSQYFF/QSLNaXFFDakJrZC8DVFDtgyM9WgPkW+wFFgWVsxls8vFe:oPCFiinIvDakJr08DvDeN0g3TTVsxlst` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_93679f9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531"
    family = "unknown"
    file_name = "93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531"
    file_type = "sh"
    first_seen = "2026-12-25 04:06:29"
  condition:
    hash.sha256(0, filesize) == "93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531"
}
```

### Sample 34: `c8bbe8027bf13b3f`

| Field | Value |
|---|---|
| SHA-256 | `c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08` |
| Family label | `unknown` |
| File name | `c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08` |
| File type | `sh` |
| First seen | `2026-12-25 04:06:25` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `756ff1f02bfc29716f28abf60e765d76` |
| SHA-1 | `2436886cc45cdfb0a13c6d019b44dfe592cf2d4b` |
| SHA-256 | `c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08` |
| SHA3-384 | `6f35dfe33a8281f908a20aaf128a7e0112d5ae5cd52f67b5bc263bd52dcffc022b14db41838e515493488f3dbcda4c22` |
| TLSH | `T116F123F6FC64A570BBEE847D688AE5111983163F44A43D18704EAC1D2BBC5AB703572F` |
| SSDEEP | `192:Q4iftgfwkCWeTAXYs7MVixyAjw2TuWUdAdDX:QhTCLz5t1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_c8bbe802
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08"
    family = "unknown"
    file_name = "c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08"
    file_type = "sh"
    first_seen = "2026-12-25 04:06:25"
  condition:
    hash.sha256(0, filesize) == "c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08"
}
```

### Sample 35: `d442dcc6f241a76c`

| Field | Value |
|---|---|
| SHA-256 | `d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034` |
| Family label | `Mirai` |
| File name | `a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7.elf` |
| File type | `elf` |
| First seen | `2026-12-25 04:06:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2343cbfa8a2ec5aee68528dc27f83e53` |
| SHA-1 | `8f6192c5dabb57235bcfa51aff7b17a12b576101` |
| SHA-256 | `d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034` |
| SHA3-384 | `ba5f5e600632a64d03289e1ee91e346b0b240fdd8988eb67c67df1f11c62fa0f4d6dc264a5ec7488baa490714609b818` |
| TLSH | `T1E7D44A56F8809F62C5D0267AF65F82A8331747B9C3DB720699189B343BD786F0F3A641` |
| TELFHASH | `t17c0126354b2066225a51de8898eea763612c865a9b0cfc77d431440c21050fee63bc8f` |
| SSDEEP | `12288:m/AAs0SLmFa3rQp45yf79nY0GmjxegpnFQrlTYuiH1XEWO4FAHp:m/A9LmFa38MABY0dQr5YuiH1XEWTFAH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_d442dcc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034"
    family = "Mirai"
    file_name = "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7.elf"
    file_type = "elf"
    first_seen = "2026-12-25 04:06:21"
  condition:
    hash.sha256(0, filesize) == "d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034"
}
```

### Sample 36: `a18b6812025ab520`

| Field | Value |
|---|---|
| SHA-256 | `a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7` |
| Family label | `Mirai` |
| File name | `a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7.elf` |
| File type | `elf` |
| First seen | `2026-12-25 04:06:10` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30c5ed4fb178f847e5ec4f78df303f22` |
| SHA-1 | `fe5da554ca7ca790f44346ba486a8e25637305d3` |
| SHA-256 | `a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7` |
| SHA3-384 | `a8d96b8710bc9a2f82073f20d8536390259788b5adb50aab9ee3dc43cf7f03a336be66e0b22b507c6b2e28d4425c3425` |
| TLSH | `T15424235690A7AE6227E362BCE64EA60FB7C01D9007C933F774B5FBF16903185527A2C1` |
| SSDEEP | `3072:hQd/Lwnvnp8Mq+gDAn0wggnBqW4tMGYrh0cTE084XUZ5kR7FoORF7cvorVl79A/x:cjm8z+0JwgeUW4CZEAc5udrgvklxAvB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_a18b6812
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7"
    family = "Mirai"
    file_name = "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7.elf"
    file_type = "elf"
    first_seen = "2026-12-25 04:06:10"
  condition:
    hash.sha256(0, filesize) == "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7"
}
```

### Sample 37: `9c53c277fd6e9ecd`

| Field | Value |
|---|---|
| SHA-256 | `9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b` |
| Family label | `unknown` |
| File name | `9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b.apk` |
| File type | `apk` |
| First seen | `2026-12-25 03:54:29` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fffde9e0949ca454e934b06af3adaf50` |
| SHA-1 | `f0dcf21b10861373980c70ae93e23e5d6bb89920` |
| SHA-256 | `9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b` |
| SHA3-384 | `83294be005b71d296ccacb9a069511438552831e1a55bd612b29a783cb5da8b424a737e29b2abd493f7351aa02e40a2f` |
| TLSH | `T1D3B61257FF84A97AF4F2933108756725E80B9D218B53928B9914323D68F72E41F89ECC` |
| SSDEEP | `196608:wM4Uaa55JkwwlcYZXXEUbFDcWUMV88ZQJ/9RzSTZf:wM95Yc4nZFD9UMV88Zouf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_9c53c277
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b"
    family = "unknown"
    file_name = "9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b.apk"
    file_type = "apk"
    first_seen = "2026-12-25 03:54:29"
  condition:
    hash.sha256(0, filesize) == "9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b"
}
```

### Sample 38: `4571d5d350404c3b`

| Field | Value |
|---|---|
| SHA-256 | `4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce` |
| Family label | `unknown` |
| File name | `4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce.apk` |
| File type | `apk` |
| First seen | `2026-12-25 03:44:02` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e107ebcbed752a6f6977faecd10c0b12` |
| SHA-1 | `ecd068e4dbf6e4c69519a2ad88e4509988ef6083` |
| SHA-256 | `4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce` |
| SHA3-384 | `cbcfec7f3db6e5e2d5dba5c2b2c544583475e6afaf79f42c96e47452ff6c063a175de1d2836eed50e986e720f5f7ec9f` |
| TLSH | `T15C17330C1E45A710EDFB057B5BDBBD279C604389604D79B9389C7962EF40D2BAED08B2` |
| SSDEEP | `393216:4Gvj/wajyR0QZ/e4oWoiZ/ujGPbI5DIus+hURcE8:zj/hj/QFe4oWEGPUuuFhURe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_4571d5d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce"
    family = "unknown"
    file_name = "4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce.apk"
    file_type = "apk"
    first_seen = "2026-12-25 03:44:02"
  condition:
    hash.sha256(0, filesize) == "4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce"
}
```

### Sample 39: `076fdc23829b9171`

| Field | Value |
|---|---|
| SHA-256 | `076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b` |
| Family label | `unknown` |
| File name | `076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b.apk` |
| File type | `apk` |
| First seen | `2026-12-25 03:43:45` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b72121930e4ebcc7590e8c163423729f` |
| SHA-1 | `62467150821cbbe95c1b0b8b4a8a1cf5115cb50c` |
| SHA-256 | `076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b` |
| SHA3-384 | `6d8d03b79383cba45843977af3a0dd4ee8164b737816f0821f596cf87390edd514a551481e27b6982e01ffe094bfc67c` |
| TLSH | `T1BEB6125BFBC4697AF8F7833108756621E50B9C218B53A2879924723D78F76D01F89ACC` |
| SSDEEP | `196608:9elYYpF/zM9K4M0NGL4l7Lox+NqvHcgVKpZtxUl8:9e3pFLM9K4M0NGL8vPSHbWW8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_076fdc23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b"
    family = "unknown"
    file_name = "076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b.apk"
    file_type = "apk"
    first_seen = "2026-12-25 03:43:45"
  condition:
    hash.sha256(0, filesize) == "076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b"
}
```

### Sample 40: `4dffc5ebdca3719d`

| Field | Value |
|---|---|
| SHA-256 | `4dffc5ebdca3719d03bb5ccc272806b192522a801e91e82fc065fc9354a6ae76` |
| Family label | `unknown` |
| File name | `macho_4dffc5ebdca3.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:41:08` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `734e648f256acca6920d9be3a1199e90` |
| SHA-1 | `23f6fb14f87af31438f9a5bf00f6fde77a0d9dec` |
| SHA-256 | `4dffc5ebdca3719d03bb5ccc272806b192522a801e91e82fc065fc9354a6ae76` |
| SHA3-384 | `69575c21072b3a339203f39e34c70ea24adde5461dd4a26165968f86031ec0434a11056bd64795ebe097e4bbb4f1bdf1` |
| TLSH | `T144F42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwy5PUcyvmByHaRR1L+:tU7RyAOTtRvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_4dffc5eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4dffc5ebdca3719d03bb5ccc272806b192522a801e91e82fc065fc9354a6ae76"
    family = "unknown"
    file_name = "macho_4dffc5ebdca3.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:41:08"
  condition:
    hash.sha256(0, filesize) == "4dffc5ebdca3719d03bb5ccc272806b192522a801e91e82fc065fc9354a6ae76"
}
```

### Sample 41: `e1f5b17ce3c9fedc`

| Field | Value |
|---|---|
| SHA-256 | `e1f5b17ce3c9fedcca2371805e5ae12500548d305b9a8dce251e6c96d2cdf287` |
| Family label | `unknown` |
| File name | `macho_e1f5b17ce3c9.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:41:02` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9dc33314c85b70fb4ae3796bf3e9b985` |
| SHA-1 | `9fcb31aba686d7727aff1851897f0a0f863107c8` |
| SHA-256 | `e1f5b17ce3c9fedcca2371805e5ae12500548d305b9a8dce251e6c96d2cdf287` |
| SHA3-384 | `0c5e7c2fbd11a6a4f8966f51d91c0beb8f67c230c93467191bb1c2880c9ce64f62faf89c633aef2939bb3201022224d0` |
| TLSH | `T1DCF42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwy/PUcyvmByHaRR1L+:tU7RyAOTtPvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_e1f5b17c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1f5b17ce3c9fedcca2371805e5ae12500548d305b9a8dce251e6c96d2cdf287"
    family = "unknown"
    file_name = "macho_e1f5b17ce3c9.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:41:02"
  condition:
    hash.sha256(0, filesize) == "e1f5b17ce3c9fedcca2371805e5ae12500548d305b9a8dce251e6c96d2cdf287"
}
```

### Sample 42: `a6c8a1fe5f27a525`

| Field | Value |
|---|---|
| SHA-256 | `a6c8a1fe5f27a525c9adc41dc969c44d7b55fc0015a490ff27453610c2d8a241` |
| Family label | `unknown` |
| File name | `macho_a6c8a1fe5f27.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:40:54` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `05d5beb21eb92c1566f7fa39e49771a5` |
| SHA-1 | `402db177616d863a365fafe40c9085f82f9bad4a` |
| SHA-256 | `a6c8a1fe5f27a525c9adc41dc969c44d7b55fc0015a490ff27453610c2d8a241` |
| SHA3-384 | `dd0addd6d054557dfb9f9c078455e55df24607a0adf08b403480a3fec334cff293673b14ff66ae5f6717a9a7c6f3131a` |
| TLSH | `T1BCF42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwyvPUcyvmByHaRR1L+:tU7RyAOTt/vPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_a6c8a1fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6c8a1fe5f27a525c9adc41dc969c44d7b55fc0015a490ff27453610c2d8a241"
    family = "unknown"
    file_name = "macho_a6c8a1fe5f27.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:54"
  condition:
    hash.sha256(0, filesize) == "a6c8a1fe5f27a525c9adc41dc969c44d7b55fc0015a490ff27453610c2d8a241"
}
```

### Sample 43: `d244f23bb9109c82`

| Field | Value |
|---|---|
| SHA-256 | `d244f23bb9109c82731e9fcdec7b20390a79f040b3484b284be220487385c55e` |
| Family label | `unknown` |
| File name | `macho_d244f23bb910.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:40:48` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8c25b14ccb00ba63ce809259c782de8` |
| SHA-1 | `a1f703d559aced04020e459a857ae0d03131e5bd` |
| SHA-256 | `d244f23bb9109c82731e9fcdec7b20390a79f040b3484b284be220487385c55e` |
| SHA3-384 | `e197e4d5342ef60f5f393ac38a3a0463ef5c4b9ab58dee70c08d6e002711cc5de0b7876d74fb041934dc23fd36280d2f` |
| TLSH | `T1B1F42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwynPUcyvmByHaRR1L+:tU7RyAOTt7vPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_d244f23b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d244f23bb9109c82731e9fcdec7b20390a79f040b3484b284be220487385c55e"
    family = "unknown"
    file_name = "macho_d244f23bb910.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:48"
  condition:
    hash.sha256(0, filesize) == "d244f23bb9109c82731e9fcdec7b20390a79f040b3484b284be220487385c55e"
}
```

### Sample 44: `bff0e0a7a1611c0a`

| Field | Value |
|---|---|
| SHA-256 | `bff0e0a7a1611c0a344b1a6a0b4353011642d8dc23a91680970c69db51a7e5e2` |
| Family label | `unknown` |
| File name | `macho_bff0e0a7a161.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:40:41` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a507fae2f6b50bcdaf17295e55a4e173` |
| SHA-1 | `d13622b476901fad950f01205b4bbd59774d061c` |
| SHA-256 | `bff0e0a7a1611c0a344b1a6a0b4353011642d8dc23a91680970c69db51a7e5e2` |
| SHA3-384 | `4a76080fb16114c6b377ff48d5fa2e2c41a2ccb15447f90ea392f1c7788e6c1d58b725fd21ceae5e594227bb66556847` |
| TLSH | `T10CF42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwytPUcyvmByHaRR1L+:tU7RyAOTtVvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_bff0e0a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bff0e0a7a1611c0a344b1a6a0b4353011642d8dc23a91680970c69db51a7e5e2"
    family = "unknown"
    file_name = "macho_bff0e0a7a161.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:41"
  condition:
    hash.sha256(0, filesize) == "bff0e0a7a1611c0a344b1a6a0b4353011642d8dc23a91680970c69db51a7e5e2"
}
```

### Sample 45: `789dcfd1d3af1e9f`

| Field | Value |
|---|---|
| SHA-256 | `789dcfd1d3af1e9f8d064feba5632a12c2c3b9fbc03857e04f950b274b8261f9` |
| Family label | `unknown` |
| File name | `macho_789dcfd1d3af.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:40:34` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `75b886ece2b367f113549e7e98c61a10` |
| SHA-1 | `5b8ec9710e2e94b0b6a27fdeae364b150a1787f0` |
| SHA-256 | `789dcfd1d3af1e9f8d064feba5632a12c2c3b9fbc03857e04f950b274b8261f9` |
| SHA3-384 | `0ce68fa1a79953964deef555f1a9dfd338603ae6955d90fa2d223392d1acf7c78ca0d76481864db8ff539fe3f412a073` |
| TLSH | `T1DFF42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwyxPUcyvmByHaRR1L+:tU7RyAOTtdvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_789dcfd1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "789dcfd1d3af1e9f8d064feba5632a12c2c3b9fbc03857e04f950b274b8261f9"
    family = "unknown"
    file_name = "macho_789dcfd1d3af.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:34"
  condition:
    hash.sha256(0, filesize) == "789dcfd1d3af1e9f8d064feba5632a12c2c3b9fbc03857e04f950b274b8261f9"
}
```

### Sample 46: `713978587241979c`

| Field | Value |
|---|---|
| SHA-256 | `713978587241979c561468ba1ae352ee91f85d28c26cc540edd45887552fe538` |
| Family label | `unknown` |
| File name | `macho_713978587241.bin` |
| File type | `macho` |
| First seen | `2026-12-25 03:40:33` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `67081230dac7d76b7392da8a49e5bcbd` |
| SHA-1 | `d7324ee850d5b29ff52bb7020f26250ddca75d88` |
| SHA-256 | `713978587241979c561468ba1ae352ee91f85d28c26cc540edd45887552fe538` |
| SHA3-384 | `78a2e58cf88f199727e2315418ac76500ba9a092b3b2934bbc008127378d520f134742600fe7965acaa279006f5770b2` |
| TLSH | `T1BC16220077282DA7D4C93573AC150F4A157C66AD290EF2E9B630C75F2D3ABA3BB27152` |
| SSDEEP | `49152:EvvBsthGnzkQ/vOkSmY97GwyFtv5SMYJcwcoF1LmvZ+ZrmxhQ+PvyC:sgDS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_71397858
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "713978587241979c561468ba1ae352ee91f85d28c26cc540edd45887552fe538"
    family = "unknown"
    file_name = "macho_713978587241.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:33"
  condition:
    hash.sha256(0, filesize) == "713978587241979c561468ba1ae352ee91f85d28c26cc540edd45887552fe538"
}
```

### Sample 47: `487f58de41e2c033`

| Field | Value |
|---|---|
| SHA-256 | `487f58de41e2c03399121730ba8f3dee9aa7fe977cb26c16ad2fcdb459c7895c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:41:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83cd324613280e905aa9a251ce307c50` |
| SHA-1 | `371f50acf056e338b72d68a7defee582f0d0c93a` |
| SHA-256 | `487f58de41e2c03399121730ba8f3dee9aa7fe977cb26c16ad2fcdb459c7895c` |
| SHA3-384 | `640c45b83b1ba805818ce3d758f1f78beae9f7fd070730de6341500a9aa9502c4c701862a81700f7d4c7b1eb3512d597` |
| TLSH | `T18E556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSM:SDjxB4m5n8XlaPWi+d+a4TjxQP4i` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_047_487f58de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "487f58de41e2c03399121730ba8f3dee9aa7fe977cb26c16ad2fcdb459c7895c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:41:05"
  condition:
    hash.sha256(0, filesize) == "487f58de41e2c03399121730ba8f3dee9aa7fe977cb26c16ad2fcdb459c7895c"
}
```

### Sample 48: `7260a287e61da3f0`

| Field | Value |
|---|---|
| SHA-256 | `7260a287e61da3f06520766b9c421996589724f5870a97c8de7b556cfe4af601` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:39:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36dac04746de3f6f8707b4c81ed6a43b` |
| SHA-1 | `3ca1e9bbbc490513f561e8f9feeb43ac029d94fc` |
| SHA-256 | `7260a287e61da3f06520766b9c421996589724f5870a97c8de7b556cfe4af601` |
| SHA3-384 | `4d0e6520662991fbb25bb6f8753942650c2c6007fa9507255fe64a43905172d43eef1e21afc2e09d2fe91b5066cc5deb` |
| TLSH | `T114556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSf:SDjxB4m5n8XlaPWi+d+a4TjxQP4Z` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_048_7260a287
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7260a287e61da3f06520766b9c421996589724f5870a97c8de7b556cfe4af601"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:39:05"
  condition:
    hash.sha256(0, filesize) == "7260a287e61da3f06520766b9c421996589724f5870a97c8de7b556cfe4af601"
}
```

### Sample 49: `73d56e969535dd3b`

| Field | Value |
|---|---|
| SHA-256 | `73d56e969535dd3b91de6ee5d2b187fc7a9b7d9b7f587083cd59dde8a23898f3` |
| Family label | `unknown` |
| File name | `macho_73d56e969535.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:35:21` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68a5e8f015870be36d36d1d5f64dca02` |
| SHA-1 | `7de5e17cd0ec669a6cae133c5fc2bd2db1c37acf` |
| SHA-256 | `73d56e969535dd3b91de6ee5d2b187fc7a9b7d9b7f587083cd59dde8a23898f3` |
| SHA3-384 | `303d3bee568d5673ae1901771ea78480ef67c257e39ac01019c3b37e06f4356e3e42c2a95e0ea2059fa3744f7a179267` |
| TLSH | `T1C1061211AFAA4272D5C41372BC2A0F06520093F15E0CF8E95F64876A6DF66E2B6F3357` |
| SSDEEP | `49152:ccB6mcvc8p1vP0S4o51yM599RDRsKUylrTZKsKUdLGMD9NFBv:smcvFh3H` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_73d56e96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73d56e969535dd3b91de6ee5d2b187fc7a9b7d9b7f587083cd59dde8a23898f3"
    family = "unknown"
    file_name = "macho_73d56e969535.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:35:21"
  condition:
    hash.sha256(0, filesize) == "73d56e969535dd3b91de6ee5d2b187fc7a9b7d9b7f587083cd59dde8a23898f3"
}
```

### Sample 50: `035c0c49f98672a7`

| Field | Value |
|---|---|
| SHA-256 | `035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a` |
| Family label | `ConnectWise` |
| File name | `035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:33:28` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62f4406cf00d3670ababab89b9bc3b5f` |
| SHA-1 | `d33ccf1d8c8e1f9aa0bc1315f2e88e7d37c73977` |
| SHA-256 | `035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a` |
| SHA3-384 | `d4adb51578324e024a6122ae76daff072f1fbf51f67bf3be9538df309a444913462053178ae44a726015d4b45681f7fb` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1E3D61211B3EA44B5D2BB0A38D8BA92659631BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:HGYfefPFT8f9ha7TmKqssjWT8f9haET8f9hahT8f9hag:HuK9havm9ssSK9haEK9hahK9hag` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_050_035c0c49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a"
    family = "ConnectWise"
    file_name = "035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:33:28"
  condition:
    hash.sha256(0, filesize) == "035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a"
}
```

### Sample 51: `a915fde09bb14fbb`

| Field | Value |
|---|---|
| SHA-256 | `a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512` |
| Family label | `VShell` |
| File name | `a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:31:38` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad2039881d8a2094730c1dbb4a452980` |
| SHA-1 | `b6aa9bbc8b0053ac7347021303aabdec9c3c11e2` |
| SHA-256 | `a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512` |
| SHA3-384 | `a7b82945bd3fa468baf912e2d790363135596c9a455b99cfeef9ad03ab11c1c302d9397816fdca08ab0090869885dd6f` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1F7716188F3176AF5E43C46F900D3A614C019ABB8C250BF4D5F60381D3C210BA265AF96` |
| SSDEEP | `48:6Icwm07t2WSJ8zrD7TLjpSpc1ZsSYr8XxhxhwcRaK:4jqtQSNSYp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_051_a915fde0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512"
    family = "VShell"
    file_name = "a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:31:38"
  condition:
    hash.sha256(0, filesize) == "a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512"
}
```

### Sample 52: `3e5a0abd431ebe48`

| Field | Value |
|---|---|
| SHA-256 | `3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df` |
| Family label | `unknown` |
| File name | `3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:31:27` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6aff3a3b79df69d4e44d95d6de3506b4` |
| SHA-1 | `77009558d6877a3c43cae3504e2f390094b97df9` |
| SHA-256 | `3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df` |
| SHA3-384 | `08d07644d27b468bb8b0d732abacf98cc7a131848267aeeb545debe1210fb4250760da649744abd77db2e2a2a4a81548` |
| IMPHASH | `19d078a7dc3f24aa2c0bd4096e0e08a1` |
| TLSH | `T138F633C4B6DA8729E83E55BCD3797B4F470B8C1186C6D78B62ED3E3397821C90C46A64` |
| SSDEEP | `393216:ap96g9zORGIq8KaNddDe0fpzma+0gSKgnEnj:AotsIqsNLe6pVgSKgEj` |
| ICON-DHASH | `b2ae9a9ea2bae8f0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_3e5a0abd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df"
    family = "unknown"
    file_name = "3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:31:27"
  condition:
    hash.sha256(0, filesize) == "3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df"
}
```

### Sample 53: `2f20b03727bc37a4`

| Field | Value |
|---|---|
| SHA-256 | `2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258` |
| Family label | `VShell` |
| File name | `2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:29:27` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a8e97d2aaf3a3b30d4331b2ad84d224` |
| SHA-1 | `bfa89f684a834966d5c8113c9d9bcd23c51434f5` |
| SHA-256 | `2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258` |
| SHA3-384 | `11bae6a9db4eb2c4327ff8d7de07e23ee5172a505370b2a281008a7d45de99ff133e1bd930d51ac565aafcedc755afd5` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1BA91A5C5F757E6B2EC1C17F600A379A4C4682E1482BC9B564FA16F1C3C111AA3D6EA12` |
| SSDEEP | `48:6I7lwe71F08SLJdSR1Ig9TPe1YpV1ZsSZIXxhxhwcRaK:Pl1L091q1Ig9T2Enwp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_053_2f20b037
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258"
    family = "VShell"
    file_name = "2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:29:27"
  condition:
    hash.sha256(0, filesize) == "2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258"
}
```

### Sample 54: `e0a9a3aebd0d6641`

| Field | Value |
|---|---|
| SHA-256 | `e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2` |
| Family label | `unknown` |
| File name | `e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:29:22` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `106f07003d00ea19951806e5c6062ea5` |
| SHA-1 | `7ffa4b3b7870081fbd59331217a78c67f2d54779` |
| SHA-256 | `e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2` |
| SHA3-384 | `727a0473b0d7dea3ad67c0aee7b3f7ef3ef47b484e9d1a55e70ad954ee3e95c41871b13a39d2fbd4e4704b6fe8c4734b` |
| TLSH | `T1D0F42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:WU7wAcpxXAIIETE1UWLwJrr1nuwyYPUcyvmByHaRR1L+:WU7RyAOTtavPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_e0a9a3ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2"
    family = "unknown"
    file_name = "e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:29:22"
  condition:
    hash.sha256(0, filesize) == "e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2"
}
```

### Sample 55: `b83c4a773e5e8834`

| Field | Value |
|---|---|
| SHA-256 | `b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff` |
| Family label | `unknown` |
| File name | `b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:28:19` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ee4cd719135adffdc52aec08e94f70c` |
| SHA-1 | `160c591fd847a200bb94f968f5065f28ed35dfa8` |
| SHA-256 | `b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff` |
| SHA3-384 | `4599b5bf05d2fc720907354e12566396fe32d193c11730ec4463fa35062625e6d71f4ed90cff34bd3d8f2f528d7b9e73` |
| TLSH | `T19422EC17F3E5DDFFC8AA577409A313703223C836DB428783680C46547FAB29E6EA5644` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMO6tsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dx6tsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_b83c4a77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff"
    family = "unknown"
    file_name = "b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:28:19"
  condition:
    hash.sha256(0, filesize) == "b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff"
}
```

### Sample 56: `1d18555e4ca9e85f`

| Field | Value |
|---|---|
| SHA-256 | `1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd` |
| Family label | `SNOWLIGHT` |
| File name | `1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:26:31` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `418718fb59d3e44f1966dd102123f7d6` |
| SHA-1 | `1a7a52d02c037f5babdd207f953faa8bec24c105` |
| SHA-256 | `1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd` |
| SHA3-384 | `1f50752f294f4a8b0296f7734d0404a3fbde838270488c3ad0d7151b177b851255ae94eb5c5053394cef98c8bb7564cd` |
| TLSH | `T1E0F263239B1C5922C48C723C42BB6742A23AF1A145D677B74B00872DAFCA3C5BDE5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7kH04z1dgngS6BndngN/4B0:RUdp8j3jvpWK7M0MdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_056_1d18555e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd"
    family = "SNOWLIGHT"
    file_name = "1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:26:31"
  condition:
    hash.sha256(0, filesize) == "1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd"
}
```

### Sample 57: `57ae7e21d7b0d9e9`

| Field | Value |
|---|---|
| SHA-256 | `57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0` |
| Family label | `njrat` |
| File name | `FE20664A450F01468A01730DD9C0C123.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:25:06` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fe20664a450f01468a01730dd9c0c123` |
| SHA-1 | `52385f30f418117815d98af1e5d46ec49e56b46c` |
| SHA-256 | `57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0` |
| SHA3-384 | `b5330457a983eb19ea474dd52fa505ead3fe3e31f1cdc2649d694054dd54e2ed8be024b91c265698f4f4aa956c9d3566` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C3E2384DB7688219C2AE1A780CF2632087F1F28BD951DF4B5DD9108E6F236D46642BFD` |
| SSDEEP | `768:p6YaUq2X05swzmqwyiL4HWQuHq9anWwuHqA:p6YaU9mUZH5W5H` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_057_57ae7e21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0"
    family = "njrat"
    file_name = "FE20664A450F01468A01730DD9C0C123.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:25:06"
  condition:
    hash.sha256(0, filesize) == "57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0"
}
```

### Sample 58: `3b21792810113347`

| Field | Value |
|---|---|
| SHA-256 | `3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4` |
| Family label | `unknown` |
| File name | `3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:24:28` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d71cdc9bea31742d3725116f83e8fcbb` |
| SHA-1 | `41475a684410a4a08a2cffe98e2a4593da7a8f89` |
| SHA-256 | `3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4` |
| SHA3-384 | `c0e7f28bf919579b2f0328a7497a0876f7dd9f6a008c2bd40f1399f2eaab631fdbe5ef7081097c537c648e18cd1fd79a` |
| TLSH | `T147F42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwylPUcyvmByHaRR1L+:tU7RyAOTtJvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_3b217928
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4"
    family = "unknown"
    file_name = "3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:24:28"
  condition:
    hash.sha256(0, filesize) == "3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4"
}
```

### Sample 59: `de408a4507bd0f16`

| Field | Value |
|---|---|
| SHA-256 | `de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22` |
| Family label | `unknown` |
| File name | `de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:24:23` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7312200494f2797fd1ee4183990d5c0` |
| SHA-1 | `a59225f22ebc8937478b3b543602d76234fc9410` |
| SHA-256 | `de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22` |
| SHA3-384 | `a87c2cee03a3d67c68d87010bd768b6607101e9e76c751bb21b9ef2d3a20552a8a34f75f9caf112c498f86dc398b5cfe` |
| IMPHASH | `4e2bd2c481372f7ab13b83b63b424e97` |
| TLSH | `T1C2865A87FCA514E5C0AED33589639553BB713C484B2127D71B90FA282F36BE0AEB9714` |
| SSDEEP | `49152:V7HIlxIs5leTEEp9cWrwIfYFDgpceJSDAFkM047WepJZ/zYecjmkmTLNUzXnHhv9:V7H2W8wYrEoef9YGUzaeobJE/Qq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_de408a45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22"
    family = "unknown"
    file_name = "de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:24:23"
  condition:
    hash.sha256(0, filesize) == "de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22"
}
```

### Sample 60: `0accdbe8a4bd4ac1`

| Field | Value |
|---|---|
| SHA-256 | `0accdbe8a4bd4ac18cc1c7e92555ff185013a8d6f9bb2ba89cf891da967ce262` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:24:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71c4830101dc39526a803a347c5f59e5` |
| SHA-1 | `d315b131997e059198aa06cc512d5c2e2142e21a` |
| SHA-256 | `0accdbe8a4bd4ac18cc1c7e92555ff185013a8d6f9bb2ba89cf891da967ce262` |
| SHA3-384 | `f543b9130457f9e7b3da26060d8461a009679fbc04317784d66d2928e8ef5b7d485245fd305eab8580e91018d377a1ed` |
| TLSH | `T142556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS0:SDjxB4m5n8XlaPWi+d+a4TjxQP42` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_060_0accdbe8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0accdbe8a4bd4ac18cc1c7e92555ff185013a8d6f9bb2ba89cf891da967ce262"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:24:05"
  condition:
    hash.sha256(0, filesize) == "0accdbe8a4bd4ac18cc1c7e92555ff185013a8d6f9bb2ba89cf891da967ce262"
}
```

### Sample 61: `a28fc1e929d2f5ea`

| Field | Value |
|---|---|
| SHA-256 | `a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74` |
| Family label | `AgentTesla` |
| File name | `a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:23:30` |
| Reporter | `Tuxxin` |
| Tags | `AgentTesla, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce6791adaf2ede66cc8f15ce67cb4351` |
| SHA-1 | `be08315ddc53f6d23d1878a59e829e16ffbb5524` |
| SHA-256 | `a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74` |
| SHA3-384 | `438c4c34c0fb861768e309142fc08eca346968d765c9cd8e8d7bc52057273e84e35a0074c55f688d64fe2f7dbac09421` |
| TLSH | `T1B4962348B47D9916FBDFD6BFC381B8618B79091FBB09C5C94C0AA1FD3653389B029066` |
| SSDEEP | `196608:HeaTvKPMYX1NQSVk6HkdvALDJzJtN4iOZjjXCAfM3/pXKQ:x+RJM01x4NZjPfTQ` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_061_a28fc1e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74"
    family = "AgentTesla"
    file_name = "a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:23:30"
  condition:
    hash.sha256(0, filesize) == "a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74"
}
```

### Sample 62: `393e7bca75335b20`

| Field | Value |
|---|---|
| SHA-256 | `393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48` |
| Family label | `Snowlight` |
| File name | `393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:23:23` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7e62e4f812ad58962ea4da449b0c7975` |
| SHA-1 | `b862182aa58d3ccd139da50378f5c9340eee5b6e` |
| SHA-256 | `393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48` |
| SHA3-384 | `23c3ad0169aa6d7c49cd2cb3222f49e090f87dfb39e7c24efaa4b91d3a01a8ce29dfabd176c460d5a0cb5f1673130335` |
| TLSH | `T15A123147A2D0CE3FC8D953384467122472B794BEDF629713064815753F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6dH5ML09V1J9G8Ymt+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHaZMWT1YmAhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_062_393e7bca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48"
    family = "Snowlight"
    file_name = "393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:23:23"
  condition:
    hash.sha256(0, filesize) == "393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48"
}
```

### Sample 63: `ceb67e25ff412d60`

| Field | Value |
|---|---|
| SHA-256 | `ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53` |
| Family label | `unknown` |
| File name | `ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:23:18` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `497ddc48b10dbb64ff3a84d37c491558` |
| SHA-1 | `960498a43fb661e58636c815beb3b715c6662bdc` |
| SHA-256 | `ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53` |
| SHA3-384 | `421fe2eda38a3b780a7c06d6819a9022c162f80f5182913cc25b4078b5ca85c9144216e2a0ebc692404382c06f4a777f` |
| TLSH | `T106E12482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsALmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvtg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_ceb67e25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53"
    family = "unknown"
    file_name = "ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:23:18"
  condition:
    hash.sha256(0, filesize) == "ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53"
}
```

### Sample 64: `7c528b1f1ddaaef0`

| Field | Value |
|---|---|
| SHA-256 | `7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8` |
| Family label | `Snowlight` |
| File name | `7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:22:23` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dee9437b132b872f17e399c1ab7736c7` |
| SHA-1 | `1f018a6e96175d3b38428bd213ddfb2c85691d5e` |
| SHA-256 | `7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8` |
| SHA3-384 | `1deee274f1adb6eba842ef9450594e08ffb24312e70b6564934261d9aae8e85ab77b0c6429987b9dba7f4434240113b0` |
| TLSH | `T1A3E16217E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw38Jheuhiz5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbMJhAlZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_064_7c528b1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8"
    family = "Snowlight"
    file_name = "7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:22:23"
  condition:
    hash.sha256(0, filesize) == "7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8"
}
```

### Sample 65: `24841f757a150421`

| Field | Value |
|---|---|
| SHA-256 | `24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb` |
| Family label | `unknown` |
| File name | `24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:22:19` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16dbfc0c922fd1467be2e8d70405a465` |
| SHA-1 | `e6a688c6736dcb7397fe5931fe574b0096a3e744` |
| SHA-256 | `24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb` |
| SHA3-384 | `bb505c797abf18861f4b1a0226bf483d030437d1fed4737e21b6f5b7283e0bfe08c661f65fc63019b8d0817aaf4f95d9` |
| TLSH | `T164F42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwysPUcyvmByHaRR1L+:tU7RyAOTtuvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_24841f75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb"
    family = "unknown"
    file_name = "24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:22:19"
  condition:
    hash.sha256(0, filesize) == "24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb"
}
```

### Sample 66: `d4280ef02e5b4976`

| Field | Value |
|---|---|
| SHA-256 | `d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9` |
| Family label | `unknown` |
| File name | `d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:21:29` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07f9c6ff328f2dc9ee2a20423168399f` |
| SHA-1 | `17fa12ee01a66457ed31895d591dbb6461f1ddca` |
| SHA-256 | `d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9` |
| SHA3-384 | `9860ff13051115dc525d6ad0cd69698150d751ed09e6b4f265ca9a359d5917ee71d4144dc2a4f46af54716a527e8c6f3` |
| IMPHASH | `924f94c2811c011b368e4f76f75cd4da` |
| TLSH | `T194D523C6BDC26CE7DA15863C45F64624227EF2921BC7A3138A79E0360EA35F43D8354B` |
| SSDEEP | `49152:3pS+1NChQSh/AaDz7Ni+8gCnCYQYEtaGFcc+hs+qF3DSPWo+/JV+m:3pFNs/nJ8/nGalhVq9/JVj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_d4280ef0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9"
    family = "unknown"
    file_name = "d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:21:29"
  condition:
    hash.sha256(0, filesize) == "d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9"
}
```

### Sample 67: `f95f995454a78526`

| Field | Value |
|---|---|
| SHA-256 | `f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5` |
| Family label | `unknown` |
| File name | `f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:21:23` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d04123f1d7f1ff5b778336e1fc72c8dd` |
| SHA-1 | `3bc29267c034a044d0976eced790ca9f10c81ee8` |
| SHA-256 | `f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5` |
| SHA3-384 | `a12214ae534f7a7e4bbffb0df874c901b0e25b407116b07c5392ececc0a1bce2da8fe1406840c3f882f8ab8d9a10ab96` |
| IMPHASH | `95b00af37e10f052cbe43d905d09046a` |
| TLSH | `T183E46C41F6D6CCD9CA05C13C464B43762738B5D81622E76B1BB872712FA36E0AF4B366` |
| SSDEEP | `12288:dmgbLyi68AuP7Biy70Z8eAlll/H3C1hmA0TJcCPGzZpSsEjnWruanq:dm0nhii0Z8eAlba1SGzZpSscnWruanq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_f95f9954
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5"
    family = "unknown"
    file_name = "f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:21:23"
  condition:
    hash.sha256(0, filesize) == "f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5"
}
```

### Sample 68: `e105076479916b3c`

| Field | Value |
|---|---|
| SHA-256 | `e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:21:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd9d13d8af13b00e262be340e12de915` |
| SHA-1 | `109396f71dd53a3a0830d03b21ffc94c3d70d135` |
| SHA-256 | `e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558` |
| SHA3-384 | `a1d794477cccdb2f14486328292bbdd39485fff348f78e3758bf3c76a7d407766fa9351f5bf92afa346db2c795149921` |
| TLSH | `T174556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSU:SDjxB4m5n8XlaPWi+d+a4TjxQP4u` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_068_e1050764
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:21:05"
  condition:
    hash.sha256(0, filesize) == "e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558"
}
```

### Sample 69: `661248c01ae29fef`

| Field | Value |
|---|---|
| SHA-256 | `661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00` |
| Family label | `SNOWLIGHT` |
| File name | `661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:19:20` |
| Reporter | `Tuxxin` |
| Tags | `macho, SNOWLIGHT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `852dc5b286cdf35fd9cd2151063fcaf1` |
| SHA-1 | `a436b64c6d1b656557d524e1df9bd66bbca43b0e` |
| SHA-256 | `661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00` |
| SHA3-384 | `f49d7807e36be47e6947888bbeb667da4e4990aa599a2c933b52aefef1ef67755d0ae2b7138a30255975c18635113769` |
| TLSH | `T184E22C43AB4C8965C26D42301AF71BC6A615F5B09EE16B875750C7217EE17883C72E8F` |
| SSDEEP | `96:x94ZZh5vvUqVZqDDt0TOTLZ0BbFw2mHKk6XrMclSibFqAMcl:z4ZZXvv3VZMt0TO2bVK/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_069_661248c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00"
    family = "SNOWLIGHT"
    file_name = "661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:19:20"
  condition:
    hash.sha256(0, filesize) == "661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00"
}
```

### Sample 70: `97cb2142df5a5b07`

| Field | Value |
|---|---|
| SHA-256 | `97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2` |
| Family label | `Mirai` |
| File name | `97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:18:20` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72d4bc08c15b037d89b053fe60a0d56e` |
| SHA-1 | `2862ec35b892c8ee580d9f3e8e47854114e7ae43` |
| SHA-256 | `97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2` |
| SHA3-384 | `6e20374f9ad6658d202fa9b9c122301b0441e0b0077b05338552f7d084ed29e3f3d0a58276d80b5f55415cb0a03fb383` |
| TLSH | `T1D1124147A2D1CE7FC8E813384457122472BBD47ADFA29713060C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5LlTTej6TNJ9VoNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTnTTfTpVIdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_97cb2142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2"
    family = "Mirai"
    file_name = "97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:18:20"
  condition:
    hash.sha256(0, filesize) == "97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2"
}
```

### Sample 71: `68764f41176941a1`

| Field | Value |
|---|---|
| SHA-256 | `68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:17:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c2c9c46aa1bc54e040e9b643b8142184` |
| SHA-1 | `9374eab04c2b0dd10ccbd7ff56170b5079fc3844` |
| SHA-256 | `68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e` |
| SHA3-384 | `c047ec5823ee5ee2492447edc82c8e29399432bcd70445ba2179b41eb0492c4d6a6ed298d362be2704cd2d28dc63a0de` |
| TLSH | `T17E155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8MplM:qmShf4OTjMgXSJhBXEsVrmz9MOup1Khb` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_071_68764f41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:17:05"
  condition:
    hash.sha256(0, filesize) == "68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e"
}
```

### Sample 72: `31397c6aaac3938a`

| Field | Value |
|---|---|
| SHA-256 | `31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad` |
| Family label | `unknown` |
| File name | `31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:16:50` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d904e76558af72ea1f4f7c4f01d6eb5` |
| SHA-1 | `e31f12c1caf418fd5245a28191306ef910f8b6b9` |
| SHA-256 | `31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad` |
| SHA3-384 | `32f311a20c2cbb987ba381b8e51236860b020fe7594682043edc38097a0a21f16e11a4e1ebaeac42f721112583bc166a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T18BA23901B7F809A8E5BF2F7829B303215739F8128D35CB4E1E88455D5DB2B84CDA5BA3` |
| SSDEEP | `384:fMAUYOfDvbp5i9sJ2FCHzivHKemqtw+PTn0N8NwvK:fMTpLuX9RTiK` |
| ICON-DHASH | `f0e4b67261b6d0f8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_31397c6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad"
    family = "unknown"
    file_name = "31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:16:50"
  condition:
    hash.sha256(0, filesize) == "31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad"
}
```

### Sample 73: `5331bd4b91e15c03`

| Field | Value |
|---|---|
| SHA-256 | `5331bd4b91e15c03e59a8395723d520fe8449b83f3cd0c7babf0d5fffa313c56` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:15:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `20fadf3b58077e6339a6355f7bc5cf7e` |
| SHA-1 | `82b2fc8e4a6f8d0e172ca6c2e452975e0b9ef7f7` |
| SHA-256 | `5331bd4b91e15c03e59a8395723d520fe8449b83f3cd0c7babf0d5fffa313c56` |
| SHA3-384 | `a39a32e5dad0acedd362ca65163de6af39b1a82dab64da0942adfef401568f7baedd6a3b03548c60b128a14a79ee11ab` |
| TLSH | `T17FC5AF4BF57144ACD56AC838C38FE073EA1478954156362B3FC09B102F7AE6A9F4DB92` |
| SSDEEP | `49152:kKifeei4WJuXXrNzeces0SXWF7AOe1wIU6ivlP:kCzjoz/ezFw1P+F` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_5331bd4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5331bd4b91e15c03e59a8395723d520fe8449b83f3cd0c7babf0d5fffa313c56"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:15:09"
  condition:
    hash.sha256(0, filesize) == "5331bd4b91e15c03e59a8395723d520fe8449b83f3cd0c7babf0d5fffa313c56"
}
```

### Sample 74: `4ed7e8a9dbb37fb7`

| Field | Value |
|---|---|
| SHA-256 | `4ed7e8a9dbb37fb705067b0712141008097962bbb9874b1e4c3c9123675e4196` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 02:15:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4b56bc0dfaf3a49aa228c504977d6a7d` |
| SHA-1 | `128d59c3f49c69266f8a99b688b596bf26e063c7` |
| SHA-256 | `4ed7e8a9dbb37fb705067b0712141008097962bbb9874b1e4c3c9123675e4196` |
| SHA3-384 | `86656846635e542480b67ef74b5bd7b51f7c1617cfe937c3821402e9453fcafa262df603760ff40aee2be4623e908a88` |
| TLSH | `T127556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSP:SDjxB4m5n8XlaPWi+d+a4TjxQP4h` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_4ed7e8a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ed7e8a9dbb37fb705067b0712141008097962bbb9874b1e4c3c9123675e4196"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:15:06"
  condition:
    hash.sha256(0, filesize) == "4ed7e8a9dbb37fb705067b0712141008097962bbb9874b1e4c3c9123675e4196"
}
```

### Sample 75: `618aaf1d580973e1`

| Field | Value |
|---|---|
| SHA-256 | `618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6` |
| Family label | `unknown` |
| File name | `618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:13:20` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `424c9b6e91f2ee94693dbe4d5a093f7f` |
| SHA-1 | `03ea562b21861e547444e7b015fac8678050913d` |
| SHA-256 | `618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6` |
| SHA3-384 | `00d396256e8e9c702fbc65d306aef84b8e006805830634f00eb91d7b53e96fb2d10304add96fa522c6c452aa5619f6f8` |
| IMPHASH | `95b00af37e10f052cbe43d905d09046a` |
| TLSH | `T14DE46C41F6D6CCE9CA05C13C464B43762738B5981622E76B1FB872712F636E0AF4B366` |
| SSDEEP | `12288:emWHy5XZQ4hrcZ+43m8YAllJlJHC1hmA0TJcCP+zQpSsEYyWruan6:embCZx3m8YAlHi1S+zQpSsHyWruan6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_618aaf1d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6"
    family = "unknown"
    file_name = "618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:13:20"
  condition:
    hash.sha256(0, filesize) == "618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6"
}
```

### Sample 76: `09146386e500d767`

| Field | Value |
|---|---|
| SHA-256 | `09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7` |
| Family label | `XenoRAT` |
| File name | `09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:12:21` |
| Reporter | `Tuxxin` |
| Tags | `exe, XenoRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cdeba74a4d02fa03cc581887bdc58309` |
| SHA-1 | `1bef85c674ee7184854d34c27faa4913119a227e` |
| SHA-256 | `09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7` |
| SHA3-384 | `6c89854ce5505fc8a8057d63687b95d82571bd36f9d68e7189f69f36cd168ffba80cf4b7eb092f5652eaae239fee2c7b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1CF23E88C9BAD8923EA9F19FD6931425387B3E2769532F28F08CC94E9379739544043E7` |
| SSDEEP | `768:eGzh6dpoiiUcjlJIrLn+e3CpeNjR+woPZ5SbvDOF9INMSW5h:eeIYjjgrJ1R+jB5Sbvw9IQ` |

#### Technical Assessment

- The sample is tracked as `XenoRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_XenoRAT_076_09146386
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7"
    family = "XenoRAT"
    file_name = "09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:12:21"
  condition:
    hash.sha256(0, filesize) == "09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7"
}
```

### Sample 77: `830b211bd4ea45db`

| Field | Value |
|---|---|
| SHA-256 | `830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff` |
| Family label | `unknown` |
| File name | `830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:08:24` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ee19b690e97253da97dac93f53201610` |
| SHA-1 | `42978ae4abdcc237c0af2f51a7bcc3612625d4b9` |
| SHA-256 | `830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff` |
| SHA3-384 | `7995831fc5713d565f15fd79ed76e615780a2f5e0ea6eade6c0faf66587567af27a2be95ef8ec66ed2c90c15fd378ad2` |
| IMPHASH | `b7efab6850e405144808246dd7ae0683` |
| TLSH | `T1F2C4194AEAA651F4D0BAC03CC642652AFD7178968374A7CB57914A571F33BE0AF3E310` |
| SSDEEP | `6144:FW4Km7KAPnnUmhRCAsDvF972fEtb9URkQge22vHpBe6YwQgwUj9Yg8lBV:FhKAPnnxffg/2K9envXQZnlBV` |
| ICON-DHASH | `b298acbab2ca7a72` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_830b211b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff"
    family = "unknown"
    file_name = "830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:08:24"
  condition:
    hash.sha256(0, filesize) == "830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff"
}
```

### Sample 78: `aea1cb367c2e3196`

| Field | Value |
|---|---|
| SHA-256 | `aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7` |
| Family label | `Snowlight` |
| File name | `aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:08:15` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88417971ce8d3f65668616e61c2bbbd4` |
| SHA-1 | `4010c47c21c0f2bd44647f77c20e314074feb46d` |
| SHA-256 | `aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7` |
| SHA3-384 | `62796989529de9d58ec4f16091364bdbf85d43e7cbfbfdf7e8888e42289cd791f8ca08c5da1438d8ba03516161653b1a` |
| TLSH | `T1EDE16017E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3IJheuhiR5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb4JhAvZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_078_aea1cb36
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7"
    family = "Snowlight"
    file_name = "aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:08:15"
  condition:
    hash.sha256(0, filesize) == "aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7"
}
```

### Sample 79: `c883bb8defb63bd6`

| Field | Value |
|---|---|
| SHA-256 | `c883bb8defb63bd64f3c6ad053db3018accfa825aeaa69923c6cb5b311422c1f` |
| Family label | `unknown` |
| File name | `su9wyp.sh` |
| File type | `sh` |
| First seen | `2026-12-25 02:08:06` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b9a37f79a7961c9202b39fb3c602b5f` |
| SHA-1 | `2961474e5296c64903760212d101f49300433761` |
| SHA-256 | `c883bb8defb63bd64f3c6ad053db3018accfa825aeaa69923c6cb5b311422c1f` |
| SHA3-384 | `8a1bd3d241e90e023c67b3a477cfe62a65374203783bd89c47d98c0112d0c038562825952211a76ac676dcb5b480f3f4` |
| TLSH | `T17DD1BBBBB22AD83A399FD83637A099CD8503B4D33C11DD4EB45CAC50AF9B941B925734` |
| SSDEEP | `96:5Fin+uKBiqTamLrDCkxwqyWuIRJxQ+LPpHnUgGIGBKuedMD1oA+3lYSUelAp4MnW:rin+uOXB3BWoMDCzDsfe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_c883bb8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c883bb8defb63bd64f3c6ad053db3018accfa825aeaa69923c6cb5b311422c1f"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-25 02:08:06"
  condition:
    hash.sha256(0, filesize) == "c883bb8defb63bd64f3c6ad053db3018accfa825aeaa69923c6cb5b311422c1f"
}
```

### Sample 80: `07b29dd83e32eff5`

| Field | Value |
|---|---|
| SHA-256 | `07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33` |
| Family label | `unknown` |
| File name | `07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33.elf` |
| File type | `elf` |
| First seen | `2026-12-25 02:07:19` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4fa5f5ec85de9c66da4716143747a147` |
| SHA-1 | `1c410b58e1a53b80b32774b51fd8538e55be7213` |
| SHA-256 | `07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33` |
| SHA3-384 | `712f0c98b12b0024cb83a01ae1cd79ce6e8b02954a90a1bf9f5f34e6fb7b06d0ef444a87c9f058fd01bff483226c5827` |
| TLSH | `T12222ED17F3E5DDFFC8AA577409A713703223C836DB428783680C46547FAB29E6EA5644` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMO8tsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dx8tsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_07b29dd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33"
    family = "unknown"
    file_name = "07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:07:19"
  condition:
    hash.sha256(0, filesize) == "07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33"
}
```

### Sample 81: `4e25309de086b690`

| Field | Value |
|---|---|
| SHA-256 | `4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567` |
| Family label | `unknown` |
| File name | `4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:07:12` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `064df2bb660258ccf4d8c3c2d01806eb` |
| SHA-1 | `cd1170a51e4ef6b9209ca590a942856b9c20b5e3` |
| SHA-256 | `4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567` |
| SHA3-384 | `4d6b5a990d4be70ee4f29860338610d5d76f857bb1fead17f64cbb92cc28cb02542c71186d083a21d7ab82d0379340b0` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D7B47C1677888F53C29C3279C4D3C6489FB160E29A66DB86574419B03F822D6FF4E1FA` |
| SSDEEP | `12288:61YtiL9EWVATprYXMCP9J2fJF29N1aLmzBjx:6mtiuWVAT2XHGBF2ToLA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_4e25309d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567"
    family = "unknown"
    file_name = "4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:07:12"
  condition:
    hash.sha256(0, filesize) == "4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567"
}
```

### Sample 82: `030b192a869267a7`

| Field | Value |
|---|---|
| SHA-256 | `030b192a869267a76e3139c258e87d433a1ca2b25ab7faaf17ab56e7f91cbb94` |
| Family label | `unknown` |
| File name | `agent-armv6` |
| File type | `elf` |
| First seen | `2026-12-25 02:07:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3eba2a1d938fe07077f702d298ce1f82` |
| SHA-1 | `83b294506459ed560b1b0846d1116d7ec4c5a428` |
| SHA-256 | `030b192a869267a76e3139c258e87d433a1ca2b25ab7faaf17ab56e7f91cbb94` |
| SHA3-384 | `39eddf1dd6f573d8fc60575f665024ce0bb41e7adafb06cefcaf62b2127dc9c641dcfb8b88c3e15076c8d5910eac4955` |
| TLSH | `T14A448D27BA0A5677C0C953B9F5AC8588735372B8C2D83A17F81CEA6427DF58D4D39B80` |
| SSDEEP | `3072:/+i5NtY0G15cbazNKd1RCQnoQQB8Ro2zOSndkOA13Kg2WNcmjDn+CcdG9/XSx:/x5i15cIQHQB8m/4dkOAKgXX7+u9ax` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_030b192a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "030b192a869267a76e3139c258e87d433a1ca2b25ab7faaf17ab56e7f91cbb94"
    family = "unknown"
    file_name = "agent-armv6"
    file_type = "elf"
    first_seen = "2026-12-25 02:07:05"
  condition:
    hash.sha256(0, filesize) == "030b192a869267a76e3139c258e87d433a1ca2b25ab7faaf17ab56e7f91cbb94"
}
```

### Sample 83: `327b361b980f3b03`

| Field | Value |
|---|---|
| SHA-256 | `327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee` |
| Family label | `unknown` |
| File name | `327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:04:19` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0ede05cf4483871eff901c9336462e5` |
| SHA-1 | `76d098af293a36d57aa649fe5b7f7ce6dc40a28a` |
| SHA-256 | `327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee` |
| SHA3-384 | `1775531315b5fbde324da8b4a0fbc1dfad44944368b91d8cbfd1efcdcd04a150c2bc3d15b6817714dbbbfa7e3826d53b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1EF944A97B6520E14D1941737C5CB150083E6968267A7EB0FB284239A2D073FFEE4B6E7` |
| SSDEEP | `6144:xqxjv/jzrXgsxmFriBb/5MgAec8oLchcvv2QSTp776mjF0:yjjvmixMgE8rN776mjF0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_327b361b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee"
    family = "unknown"
    file_name = "327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:04:19"
  condition:
    hash.sha256(0, filesize) == "327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee"
}
```

### Sample 84: `cdc3e4ff30a33c31`

| Field | Value |
|---|---|
| SHA-256 | `cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8` |
| Family label | `unknown` |
| File name | `cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8.bin` |
| File type | `macho` |
| First seen | `2026-12-25 02:04:11` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `55c1d1f256978312b4a51f0288547876` |
| SHA-1 | `265410be24c0a8424910d56c10f8071806990fa0` |
| SHA-256 | `cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8` |
| SHA3-384 | `0216ac8bb92b3e9e748f2f12267937adba2a49115447ae4cf6128ae4b64791f5e4e05db14f74114a8a1787071c42d603` |
| TLSH | `T1BBF42AAB527AA4D4EC4732747B8A3BF7EE40B47663F5E4A9AA42513448F3374913021F` |
| SSDEEP | `12288:tU7wAcpxXAIIETE1UWLwJrr1nuwy/PUcyvmByHaRR1L+:tU7RyAOTtHvPaRW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_cdc3e4ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8"
    family = "unknown"
    file_name = "cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:04:11"
  condition:
    hash.sha256(0, filesize) == "cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8"
}
```

### Sample 85: `d31b01e53e276364`

| Field | Value |
|---|---|
| SHA-256 | `d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d` |
| Family label | `unknown` |
| File name | `agent` |
| File type | `elf` |
| First seen | `2026-12-25 02:04:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d62309c0612713de4b7d07b052230b60` |
| SHA-1 | `2d84b4dee21f34424f13c0362792e2fb7ef2aa20` |
| SHA-256 | `d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d` |
| SHA3-384 | `570c451dcfe39bcce8d4f22299927300d4746d84429ca453f3b1f0e55632c181934ca7c20d27244ac9587574fa5e60da` |
| TLSH | `T187266C43F67150ACD9E9C834435EA133F665BC4D47203AAB6BD49B203E65FA0AF2E741` |
| SSDEEP | `49152:nNcp67StCOaQE5yftR6XU+v5t25OKEoRIVgnETk1JAiAf1IIA3IRpl5X641tjzH2:uGjO5E66XTP25xRIYC39b64DH1zsrq5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_d31b01e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d"
    family = "unknown"
    file_name = "agent"
    file_type = "elf"
    first_seen = "2026-12-25 02:04:07"
  condition:
    hash.sha256(0, filesize) == "d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d"
}
```

### Sample 86: `8748958d554454f2`

| Field | Value |
|---|---|
| SHA-256 | `8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510` |
| Family label | `unknown` |
| File name | `8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510.exe` |
| File type | `exe` |
| First seen | `2026-12-25 02:03:12` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5807c0f0613d7e3e2dcf5b8549d12f27` |
| SHA-1 | `0ce7494a28bff069fc0e128008703c8f2d2731e3` |
| SHA-256 | `8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510` |
| SHA3-384 | `88afccf89ab40a8183491618f25ce045163ea1a034b74326f706fbbe17eb18bd5db16711657cd2dd7c4697e0c3d53a8c` |
| IMPHASH | `f4d1e4cd7416ef83f79f7c6a038875b3` |
| TLSH | `T18A65235CFA188AF2E03184B055D3FEAB06363E768959855BE3807B7BCD37DA1611E702` |
| SSDEEP | `24576:XpVlYy7DmSrOd2CvmJBdisTG71KjTsn7Apa4ZIr20Irq0ZAlhFN2LrBDu8:5bYqmSraZviPYQ3TUrZKTSeFT` |
| ICON-DHASH | `9271f8d4f0e0f028` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_8748958d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510"
    family = "unknown"
    file_name = "8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:03:12"
  condition:
    hash.sha256(0, filesize) == "8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510"
}
```

### Sample 87: `2eeead458784350d`

| Field | Value |
|---|---|
| SHA-256 | `2eeead458784350d2c50b3d09199ba3f341c4057ca77f825fdceead03444fabd` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 01:59:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `476e0d6b841e547297ee74b65c142d35` |
| SHA-1 | `63e7098c7533522a56197b418ce9c7c61498eef3` |
| SHA-256 | `2eeead458784350d2c50b3d09199ba3f341c4057ca77f825fdceead03444fabd` |
| SHA3-384 | `75c9fa352e151a3831790c41740442cc74bfbbf649b45faf2be5555844c49bde3eb996838e813ec23fe1a3a06e9b03da` |
| TLSH | `T1B2556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS5:SDjxB4m5n8XlaPWi+d+a4TjxQP4n` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_087_2eeead45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2eeead458784350d2c50b3d09199ba3f341c4057ca77f825fdceead03444fabd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:59:06"
  condition:
    hash.sha256(0, filesize) == "2eeead458784350d2c50b3d09199ba3f341c4057ca77f825fdceead03444fabd"
}
```

### Sample 88: `06d42ae2cb821071`

| Field | Value |
|---|---|
| SHA-256 | `06d42ae2cb82107178ecde2202228a0351b0ef914d61630d9c2cddf29969ea41` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 01:53:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bbb8d964d3087b67f68dddc8d049cc05` |
| SHA-1 | `be46804c980aa2aded43dc6803897f33a2159efa` |
| SHA-256 | `06d42ae2cb82107178ecde2202228a0351b0ef914d61630d9c2cddf29969ea41` |
| SHA3-384 | `764ee73d4db9b487490b67fc602cf16f26b3fd650e39b598c0de4442e345520311eb992988614cd03eaae09b847aee6a` |
| TLSH | `T117556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSh:SDjxB4m5n8XlaPWi+d+a4TjxQP47` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_088_06d42ae2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06d42ae2cb82107178ecde2202228a0351b0ef914d61630d9c2cddf29969ea41"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:53:04"
  condition:
    hash.sha256(0, filesize) == "06d42ae2cb82107178ecde2202228a0351b0ef914d61630d9c2cddf29969ea41"
}
```

### Sample 89: `6705d815cea6999c`

| Field | Value |
|---|---|
| SHA-256 | `6705d815cea6999c71ee257401571b9d0ebc19a756bd18187b7b8ef6788e9e94` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 01:46:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bca22b1e1d13bbaa4fa5733adf23ee43` |
| SHA-1 | `1afb3667fec83e4c2731bfd4b755cb988e7e0571` |
| SHA-256 | `6705d815cea6999c71ee257401571b9d0ebc19a756bd18187b7b8ef6788e9e94` |
| SHA3-384 | `d9742f668f69c3d728699685d213c3e869f0cf0964c09ef40164c5bfca4363c36bcdbe736e10b34a24bedd0d1f55907f` |
| TLSH | `T124556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSb:SDjxB4m5n8XlaPWi+d+a4TjxQP4p` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_089_6705d815
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6705d815cea6999c71ee257401571b9d0ebc19a756bd18187b7b8ef6788e9e94"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:46:05"
  condition:
    hash.sha256(0, filesize) == "6705d815cea6999c71ee257401571b9d0ebc19a756bd18187b7b8ef6788e9e94"
}
```

### Sample 90: `b0ff631826769ab1`

| Field | Value |
|---|---|
| SHA-256 | `b0ff631826769ab1f1e311e129db587b247f25d01ca8a29892b68e3d81b4031b` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 01:43:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d825048aff4546ef73c955cf994651b7` |
| SHA-1 | `0d126de977fda9ae6ebe375f503f031865598229` |
| SHA-256 | `b0ff631826769ab1f1e311e129db587b247f25d01ca8a29892b68e3d81b4031b` |
| SHA3-384 | `3cc4c6e2d06f8dc2ee58120a3d18e497a41b20d1148e63f772b372452373f1fe9b34f12b29f62c557de6ca67dbccf134` |
| TLSH | `T1F8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSw:SDjxB4m5n8XlaPWi+d+a4TjxQP4G` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_090_b0ff6318
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0ff631826769ab1f1e311e129db587b247f25d01ca8a29892b68e3d81b4031b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:43:06"
  condition:
    hash.sha256(0, filesize) == "b0ff631826769ab1f1e311e129db587b247f25d01ca8a29892b68e3d81b4031b"
}
```

### Sample 91: `c039426ceb2e5045`

| Field | Value |
|---|---|
| SHA-256 | `c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56` |
| Family label | `unknown` |
| File name | `c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56` |
| File type | `sh` |
| First seen | `2026-12-25 01:40:25` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `21487719f87d3b9b04f6971a2de07e33` |
| SHA-1 | `265170f454347167edf026a4b52863294e848608` |
| SHA-256 | `c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56` |
| SHA3-384 | `cb5b29e0928d18696f7646af7781a154a2195be51332386f0ca0f0416135cd40bc142184b1f6794029e6dc61b3baa800` |
| TLSH | `T1EDE09BF96C3C4825714EA97CF14D04D59D43493E9D71225596F11D16603D139623C23D` |
| SSDEEP | `6:h/vNAuufrt4VcAZK3yJVVcAUKgRonoU/OQNjiGviEnIp4oPVegyCnCjKn8cDb:5vCu2r2ZKCtUKoUi4i7XtetClJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_c039426c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56"
    family = "unknown"
    file_name = "c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56"
    file_type = "sh"
    first_seen = "2026-12-25 01:40:25"
  condition:
    hash.sha256(0, filesize) == "c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56"
}
```

### Sample 92: `0ff0e5a5e4f43bb3`

| Field | Value |
|---|---|
| SHA-256 | `0ff0e5a5e4f43bb390445736a10b242d4913af3427dc7d58dd0c51ba093e2edf` |
| Family label | `unknown` |
| File name | `macho_0ff0e5a5e4f4.bin` |
| File type | `macho` |
| First seen | `2026-12-25 01:37:43` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8d61e16577370cf40b770750323efde` |
| SHA-1 | `7a4dc6b7220e8547f31d37ea168926b8f178eb18` |
| SHA-256 | `0ff0e5a5e4f43bb390445736a10b242d4913af3427dc7d58dd0c51ba093e2edf` |
| SHA3-384 | `1b624215729b3eaa7d296d34891bfb701cb8a3f54a4d539427ed96c209abdf7e41c0b2df3a12f4f4b2d1bcff0163bdd2` |
| TLSH | `T130F52210E6B71AEBC58483334C311F298C51AEC58BC4EAFD5725979B7D36B43B2A7224` |
| SSDEEP | `24576:OFR8Y/8D+PlpLiwAx4lXHS5uoREwUottRgC2mQvcx2JcV7sVn/8v3VX6gA3NyQEA:KnELeyCCpQM2/8v3VX6gAK1My+0zQZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_0ff0e5a5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ff0e5a5e4f43bb390445736a10b242d4913af3427dc7d58dd0c51ba093e2edf"
    family = "unknown"
    file_name = "macho_0ff0e5a5e4f4.bin"
    file_type = "macho"
    first_seen = "2026-12-25 01:37:43"
  condition:
    hash.sha256(0, filesize) == "0ff0e5a5e4f43bb390445736a10b242d4913af3427dc7d58dd0c51ba093e2edf"
}
```

### Sample 93: `28c71d663c488665`

| Field | Value |
|---|---|
| SHA-256 | `28c71d663c4886656cced3284d5f8b5db09b6822710d0d1b9907e3a8e3c15a73` |
| Family label | `Mirai` |
| File name | `1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85` |
| File type | `elf` |
| First seen | `2026-12-25 01:28:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa2fc9965cb99e037bae7a314521b472` |
| SHA-1 | `dbf66d1236c8796e74ce85925384601bc4d0a623` |
| SHA-256 | `28c71d663c4886656cced3284d5f8b5db09b6822710d0d1b9907e3a8e3c15a73` |
| SHA3-384 | `aa6ef6a6a32b2785aafe8bcea7cadc252ec578c37d24f9a59fd059a1fecf78f9e1e544433ef3e4a4ff4699b74f38f90f` |
| TLSH | `T1C1944B0B7B219FA5F325CA3006F34BA7E6A952931AD2C685D16DEE113E5034C781FFA4` |
| TELFHASH | `t165e0b614043c23f293855d9e2bedff35e4a551d75aa63e37cd14a96af631a828c00d2c` |
| SSDEEP | `12288:TowfG/AIvyLsOY+a+8RMfsYvs7eAUXS8vh6g2:HGB+Hvo9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_28c71d66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28c71d663c4886656cced3284d5f8b5db09b6822710d0d1b9907e3a8e3c15a73"
    family = "Mirai"
    file_name = "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
    file_type = "elf"
    first_seen = "2026-12-25 01:28:19"
  condition:
    hash.sha256(0, filesize) == "28c71d663c4886656cced3284d5f8b5db09b6822710d0d1b9907e3a8e3c15a73"
}
```

### Sample 94: `1f64aa85a9ab60d7`

| Field | Value |
|---|---|
| SHA-256 | `1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85` |
| Family label | `Mirai` |
| File name | `1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85` |
| File type | `elf` |
| First seen | `2026-12-25 01:27:48` |
| Reporter | `singulariti` |
| Tags | `elf, mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a47ec61bf12e5e02d22a8bc4f8275935` |
| SHA-1 | `830ba92a0b58960a334a9883a371ab0674cadf97` |
| SHA-256 | `1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85` |
| SHA3-384 | `1ec6bf6c89f4ee5dc1375aafa466a594b2cce5d3733e51eeca845681aa918670f2808a492459302f305a154182200bfe` |
| TLSH | `T161F3132336DB017FD59EB4B400049F6488E09FD7A552D79008889EE2EDA6DF77212ADD` |
| SSDEEP | `3072:JEOFR04jVh31VCOTKOAeTPjpOZef6PXnclASjsuMbprSj/DuR1hyHF8xN/9WgBpu:GOX04blVbTKpgbpcrPs3qrSj/DYxDQga` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_1f64aa85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
    family = "Mirai"
    file_name = "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
    file_type = "elf"
    first_seen = "2026-12-25 01:27:48"
  condition:
    hash.sha256(0, filesize) == "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
}
```

### Sample 95: `560619bdfeb408b6`

| Field | Value |
|---|---|
| SHA-256 | `560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca` |
| Family label | `unknown` |
| File name | `560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca` |
| File type | `elf` |
| First seen | `2026-12-25 01:27:44` |
| Reporter | `singulariti` |
| Tags | `DDoS, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2614a5a48abea9336f6b48912995c97` |
| SHA-1 | `36047b2ff1810eab22ad354fb4584922c81faddd` |
| SHA-256 | `560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca` |
| SHA3-384 | `7d846287f0f50e61ea5d0cd851e5b3d8b75ac9c01723c22a476bd96c51cb13406769852c8761143938b65d821401e80b` |
| TLSH | `T1475423B9AAF3949EFF920834591E6DFD22E43E123C2708B7D37C89258F65494D10DA72` |
| SSDEEP | `6144:JJSoAH8ZUlPsLFVcJ0mNCP45e/5d1VdUgZvydHBNiyCkiy9V438BF:nG8ZUiLFygye/tXPqBNiPyL438v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_560619bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca"
    family = "unknown"
    file_name = "560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca"
    file_type = "elf"
    first_seen = "2026-12-25 01:27:44"
  condition:
    hash.sha256(0, filesize) == "560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca"
}
```

### Sample 96: `69a7ede806e504c8`

| Field | Value |
|---|---|
| SHA-256 | `69a7ede806e504c8eb1a4ef32b70a1344b972d210548ed484588b15d4e2d4410` |
| Family label | `unknown` |
| File name | `69a7ede806e504c8.bin` |
| File type | `exe` |
| First seen | `2026-12-25 01:23:54` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed89ba4aaba5fe7c6175bb62ca1e9ac2` |
| SHA-1 | `61be8a61cf9502bb546d82fbf7d00ca2b139681b` |
| SHA-256 | `69a7ede806e504c8eb1a4ef32b70a1344b972d210548ed484588b15d4e2d4410` |
| SHA3-384 | `7e1b9d9b5ed8b12cab64e092afdfb455933b073295af48fab38650ef4bc507590babeedfd818ca6d3e512819f2822dd9` |
| IMPHASH | `07640a5aab542912d3987fba8a4e719f` |
| TLSH | `T1C504AE0766E355BCC13BDB74C5E656B29631B8610930AC7E0B94CB342E26D20EF2DF69` |
| SSDEEP | `3072:5c448ql3nh1t/nPM2Mr/tj1pThovNa7h6psatA4lt0/psWSfzf5c5wxB3oih+j38:5T4r3nt/76lj1piNh2uFWSfzfi5y3oPo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_69a7ede8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69a7ede806e504c8eb1a4ef32b70a1344b972d210548ed484588b15d4e2d4410"
    family = "unknown"
    file_name = "69a7ede806e504c8.bin"
    file_type = "exe"
    first_seen = "2026-12-25 01:23:54"
  condition:
    hash.sha256(0, filesize) == "69a7ede806e504c8eb1a4ef32b70a1344b972d210548ed484588b15d4e2d4410"
}
```

### Sample 97: `84b2df3d89e4efe4`

| Field | Value |
|---|---|
| SHA-256 | `84b2df3d89e4efe473eb1464f17676a44f19bb088b7f5f928db4ee6ba1ac2e86` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-25 01:22:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3fddf5484a2b93a568fe992ce29d36c` |
| SHA-1 | `ea73937bc288f5f8da446d2ab7652020085cbf2f` |
| SHA-256 | `84b2df3d89e4efe473eb1464f17676a44f19bb088b7f5f928db4ee6ba1ac2e86` |
| SHA3-384 | `067ab12c6817a28d362c477deb90ee8a4d0b063fcee4ee875e494ef7fd52528f144bd1bc0e34b87eb986340876d40084` |
| TLSH | `T126556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSq:SDjxB4m5n8XlaPWi+d+a4TjxQP4w` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_097_84b2df3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84b2df3d89e4efe473eb1464f17676a44f19bb088b7f5f928db4ee6ba1ac2e86"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:22:05"
  condition:
    hash.sha256(0, filesize) == "84b2df3d89e4efe473eb1464f17676a44f19bb088b7f5f928db4ee6ba1ac2e86"
}
```

### Sample 98: `56782aab759d2b26`

| Field | Value |
|---|---|
| SHA-256 | `56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a` |
| Family label | `unknown` |
| File name | `56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a.exe` |
| File type | `dll` |
| First seen | `2026-12-25 01:17:59` |
| Reporter | `Tuxxin` |
| Tags | `dll, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f74ccaf787234036b323334441c59f3` |
| SHA-1 | `a17fb4b21e04a6689ae502b7a6882102e9dc74c8` |
| SHA-256 | `56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a` |
| SHA3-384 | `ef68639a91139c26c10665cccdff9387dc73fdbe4a45be8e6c769d4c3997e7940e05d876e56ad5f33e7699e316fd18b7` |
| IMPHASH | `ba8f0ba0fa06c5044d224f02dfff5f58` |
| TLSH | `T1823633931CA39A0AE397C1329EBCAA6B25C305DFE8408634CC9F1FA65B75D1F1752907` |
| SSDEEP | `98304:CYeoePtxxvugCK2swqthYVgDRme15KAuaPwNvaInEV71ECm:GoePtxxvx5VthYQdJPovanEJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_56782aab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a"
    family = "unknown"
    file_name = "56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a.exe"
    file_type = "dll"
    first_seen = "2026-12-25 01:17:59"
  condition:
    hash.sha256(0, filesize) == "56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a"
}
```

### Sample 99: `a2aff4c30ccb7a88`

| Field | Value |
|---|---|
| SHA-256 | `a2aff4c30ccb7a88e74a31eccd0d78659a24f8d7c0a55feb79c6545caf1be58c` |
| Family label | `unknown` |
| File name | `FOhPeIUnrvs4.apk` |
| File type | `apk` |
| First seen | `2026-12-25 01:03:24` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f0552b8d7d0497fef3b983b739d22579` |
| SHA-1 | `e64c6bc12b90a1622ef76c97d12855d058f84b50` |
| SHA-256 | `a2aff4c30ccb7a88e74a31eccd0d78659a24f8d7c0a55feb79c6545caf1be58c` |
| SHA3-384 | `f7e7cdb141f5b8ead539b8243ba7564de70120ef9bcd68334d934f0b67f22cdb18844ecb930adfc792e285caaaeddb3a` |
| TLSH | `T17A4733CBB826BE7BC87746FC18BB32165A3DC64543E0825E88A59B1D28671D0B33D5C7` |
| SSDEEP | `786432:rGlBBW05TTRNLJyTZHMDlWIqbZVOeQ2PfhHsAYWnO:6b9Nqy5SbzPR5O` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_a2aff4c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2aff4c30ccb7a88e74a31eccd0d78659a24f8d7c0a55feb79c6545caf1be58c"
    family = "unknown"
    file_name = "FOhPeIUnrvs4.apk"
    file_type = "apk"
    first_seen = "2026-12-25 01:03:24"
  condition:
    hash.sha256(0, filesize) == "a2aff4c30ccb7a88e74a31eccd0d78659a24f8d7c0a55feb79c6545caf1be58c"
}
```

### Sample 100: `c6d16fde38c6df96`

| Field | Value |
|---|---|
| SHA-256 | `c6d16fde38c6df966e88f43c607db5d6efca51f3cfe9d1d7b3147d6bf2c9bb6b` |
| Family label | `unknown` |
| File name | `macho_c6d16fde38c6.bin` |
| File type | `macho` |
| First seen | `2026-12-25 01:01:24` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `542306616bef27777c09e45324eb0ad8` |
| SHA-1 | `b212897f4349deebe55461ededd176eb531f9d6c` |
| SHA-256 | `c6d16fde38c6df966e88f43c607db5d6efca51f3cfe9d1d7b3147d6bf2c9bb6b` |
| SHA3-384 | `0198e2274ce13514dec0abe99463efb6a433f9d8e890c682dca87d482da8ba1660c9e823f1ae4a99c89096b9bcd8f5b4` |
| TLSH | `T1A61612408F6E50A7DE994173AC8D8B1946B53080CE88DDD95319A689CF373D3B3A74FA` |
| SSDEEP | `49152:huCaMPQtdkeaTgzr0xFEf+pQifsKmr/613WJui9QfNIGkXkjnqfTGn:Yj+pQ8m0d` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_c6d16fde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6d16fde38c6df966e88f43c607db5d6efca51f3cfe9d1d7b3147d6bf2c9bb6b"
    family = "unknown"
    file_name = "macho_c6d16fde38c6.bin"
    file_type = "macho"
    first_seen = "2026-12-25 01:01:24"
  condition:
    hash.sha256(0, filesize) == "c6d16fde38c6df966e88f43c607db5d6efca51f3cfe9d1d7b3147d6bf2c9bb6b"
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
 * Generated: 2026-12-25T06:24:57.343278+00:00
 */

rule MalwareBazaar_unknown_001_9d695fea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca"
    family = "unknown"
    file_name = "9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca"
    file_type = "elf"
    first_seen = "2026-12-25 06:11:20"
  condition:
    hash.sha256(0, filesize) == "9d695fea646799be127877add1df025d77324e90d41c9b0c5c0a413df7183cca"
}

rule MalwareBazaar_unknown_002_8625f989
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538"
    family = "unknown"
    file_name = "8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538"
    file_type = "elf"
    first_seen = "2026-12-25 06:11:17"
  condition:
    hash.sha256(0, filesize) == "8625f989ec41780ce79acd791023f6f7f85bdf5a36ca4520a25e6fafa70ff538"
}

rule MalwareBazaar_Mirai_003_d1422e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1422e164165245a8803596c3b594e57983d286f23c5f8ee71ecea07d6ab07a1"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-25 05:56:07"
  condition:
    hash.sha256(0, filesize) == "d1422e164165245a8803596c3b594e57983d286f23c5f8ee71ecea07d6ab07a1"
}

rule MalwareBazaar_Mirai_004_f610733c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f610733c8c47e51de2230ae3e3556a4c54d2de12e7b78797bd19bec659f3670d"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-25 05:56:05"
  condition:
    hash.sha256(0, filesize) == "f610733c8c47e51de2230ae3e3556a4c54d2de12e7b78797bd19bec659f3670d"
}

rule MalwareBazaar_Mirai_005_cec506ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cec506ef200275f4b6ff45c16ef951d021a841d0b0904d126330bc4eb323b256"
    family = "Mirai"
    file_name = "w.sh"
    file_type = "sh"
    first_seen = "2026-12-25 05:55:36"
  condition:
    hash.sha256(0, filesize) == "cec506ef200275f4b6ff45c16ef951d021a841d0b0904d126330bc4eb323b256"
}

rule MalwareBazaar_Mirai_006_8f11a3f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f11a3f96815181698359bc7c004bea467252d73c703c7761a04bcc030f5e891"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:34"
  condition:
    hash.sha256(0, filesize) == "8f11a3f96815181698359bc7c004bea467252d73c703c7761a04bcc030f5e891"
}

rule MalwareBazaar_Mirai_007_99abc487
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99abc4873c069796ed3b233008f0cd2931025cd933221949b03c5129b2bbad1c"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:31"
  condition:
    hash.sha256(0, filesize) == "99abc4873c069796ed3b233008f0cd2931025cd933221949b03c5129b2bbad1c"
}

rule MalwareBazaar_Mirai_008_793a3b07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "793a3b07fbea4a9e56fef8c4864f826db96f8d155c5a28defa536d4441d4741e"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:28"
  condition:
    hash.sha256(0, filesize) == "793a3b07fbea4a9e56fef8c4864f826db96f8d155c5a28defa536d4441d4741e"
}

rule MalwareBazaar_Mirai_009_23df8e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23df8e16c132a730084840f27911fc2ab48bcd471b96c68cd191c59bda42d7c6"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:26"
  condition:
    hash.sha256(0, filesize) == "23df8e16c132a730084840f27911fc2ab48bcd471b96c68cd191c59bda42d7c6"
}

rule MalwareBazaar_Mirai_010_0b82a09a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b82a09a6b37abba3e680fd66fc34d7e510c1271375b9855f62a039bfeb6ac63"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:24"
  condition:
    hash.sha256(0, filesize) == "0b82a09a6b37abba3e680fd66fc34d7e510c1271375b9855f62a039bfeb6ac63"
}

rule MalwareBazaar_Mirai_011_16d007cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16d007cfc5702533da1add2cf7eb8747c4b975e0c8e9ba359e4150a825eb1a2e"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:21"
  condition:
    hash.sha256(0, filesize) == "16d007cfc5702533da1add2cf7eb8747c4b975e0c8e9ba359e4150a825eb1a2e"
}

rule MalwareBazaar_Mirai_012_59a786ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59a786ff8463de5076651dd154b15301c12bd3596193920d466ce5fa5ce6cd8d"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:19"
  condition:
    hash.sha256(0, filesize) == "59a786ff8463de5076651dd154b15301c12bd3596193920d466ce5fa5ce6cd8d"
}

rule MalwareBazaar_Mirai_013_81773a4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81773a4cf25ec10e13fd4628e098f7b5d0b05d8c2e416c56c9320289d661d87a"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:16"
  condition:
    hash.sha256(0, filesize) == "81773a4cf25ec10e13fd4628e098f7b5d0b05d8c2e416c56c9320289d661d87a"
}

rule MalwareBazaar_Mirai_014_24aec245
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24aec2450701fa88cae811449765b2ec64200212f8339358bd027c56de26d7ab"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:14"
  condition:
    hash.sha256(0, filesize) == "24aec2450701fa88cae811449765b2ec64200212f8339358bd027c56de26d7ab"
}

rule MalwareBazaar_Mirai_015_a1c9a946
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1c9a946f642530be93341fcb18f98ae8654eb9f898bd862198bf3d3e8868e2e"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:11"
  condition:
    hash.sha256(0, filesize) == "a1c9a946f642530be93341fcb18f98ae8654eb9f898bd862198bf3d3e8868e2e"
}

rule MalwareBazaar_Mirai_016_83209d32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83209d32b30e3d230e64ad68b1e02a49b14db88b9019070751e368e1b27c83ed"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:09"
  condition:
    hash.sha256(0, filesize) == "83209d32b30e3d230e64ad68b1e02a49b14db88b9019070751e368e1b27c83ed"
}

rule MalwareBazaar_Mirai_017_e9c34a68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9c34a684fdf627987a3b56c83deb307a7c3757014a7ecfb4edd4fbf4c78670f"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-25 05:55:06"
  condition:
    hash.sha256(0, filesize) == "e9c34a684fdf627987a3b56c83deb307a7c3757014a7ecfb4edd4fbf4c78670f"
}

rule MalwareBazaar_unknown_018_4d2ea442
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760"
    family = "unknown"
    file_name = "honeypot-sample-4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760"
    file_type = "sh"
    first_seen = "2026-12-25 05:44:21"
  condition:
    hash.sha256(0, filesize) == "4d2ea442829712ff7356569f23737f8290a59eb2e1b712a924a0447e63d64760"
}

rule MalwareBazaar_unknown_019_12a6fb2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86"
    family = "unknown"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-25 05:37:15"
  condition:
    hash.sha256(0, filesize) == "12a6fb2e849fbaf3a61ab59b6a7b62c0a1a4bd3df27bcf78d22aa626a86ecc86"
}

rule MalwareBazaar_unknown_020_24dea5eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7"
    family = "unknown"
    file_name = "24dea5eb5666224b.bin"
    file_type = "exe"
    first_seen = "2026-12-25 05:24:25"
  condition:
    hash.sha256(0, filesize) == "24dea5eb5666224bb7d7cd241a5f192b75ebcb1a14fec01c741c9574eef2b8a7"
}

rule MalwareBazaar_unknown_021_4b32d43e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2"
    family = "unknown"
    file_name = "honeypot-sample-4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2"
    file_type = "sh"
    first_seen = "2026-12-25 05:24:16"
  condition:
    hash.sha256(0, filesize) == "4b32d43e0db4325ad2b6097e2bb20f15c2349734c2ddd97684359d406427bcd2"
}

rule MalwareBazaar_WannaCry_022_6bfa823a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"
    family = "WannaCry"
    file_name = "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"
    file_type = "exe"
    first_seen = "2026-12-25 05:15:17"
  condition:
    hash.sha256(0, filesize) == "6bfa823aff6912dd150df6cd779f567576c483f72a2fe07e7da1a5c161d6ae53"
}

rule MalwareBazaar_unknown_023_0d936d6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0"
    family = "unknown"
    file_name = "inner_0d936d6aec92.exe"
    file_type = "exe"
    first_seen = "2026-12-25 05:11:54"
  condition:
    hash.sha256(0, filesize) == "0d936d6aec923982adee39558daa1ba7f3da3d0ae052c8eccf0768808c6613a0"
}

rule MalwareBazaar_unknown_024_0841a6a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f"
    family = "unknown"
    file_name = "Github_Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-25 05:11:45"
  condition:
    hash.sha256(0, filesize) == "0841a6a623aa9dc9a0e49334902c22e17e3dbd9d7a6848221cbd67a9d7fac10f"
}

rule MalwareBazaar_unknown_025_6095541c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6095541c6519f239a26c1f28b5c033d9ee9100425a083eef859c1f017bbe9824"
    family = "unknown"
    file_name = "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6.bin"
    file_type = "elf"
    first_seen = "2026-12-25 05:11:14"
  condition:
    hash.sha256(0, filesize) == "6095541c6519f239a26c1f28b5c033d9ee9100425a083eef859c1f017bbe9824"
}

rule MalwareBazaar_unknown_026_be81a7fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6"
    family = "unknown"
    file_name = "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6.bin"
    file_type = "elf"
    first_seen = "2026-12-25 05:10:50"
  condition:
    hash.sha256(0, filesize) == "be81a7fb61f9ea26eaf2369988476dd4c952177ce3d3d935ab492b47595ae7e6"
}

rule MalwareBazaar_Mirai_027_f07216b8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423"
    family = "Mirai"
    file_name = "f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423"
    file_type = "elf"
    first_seen = "2026-12-25 05:00:12"
  condition:
    hash.sha256(0, filesize) == "f07216b8607c347781b642cec2510df522524c9d375b9fb44e0e12bd417c7423"
}

rule MalwareBazaar_unknown_028_b6298565
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824"
    family = "unknown"
    file_name = "b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824.apk"
    file_type = "apk"
    first_seen = "2026-12-25 04:45:28"
  condition:
    hash.sha256(0, filesize) == "b6298565378faabbeb5d10e02e163e044d0fa69383bd9d6fccc73a29a1692824"
}

rule MalwareBazaar_Mirai_029_03c293cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb"
    family = "Mirai"
    file_name = "03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb"
    file_type = "elf"
    first_seen = "2026-12-25 04:40:08"
  condition:
    hash.sha256(0, filesize) == "03c293cf6cdc7983166238da9e7c058d67ce34150740d9aba771824d3d565fcb"
}

rule MalwareBazaar_unknown_030_3040ead6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8"
    family = "unknown"
    file_name = "3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8.apk"
    file_type = "apk"
    first_seen = "2026-12-25 04:34:59"
  condition:
    hash.sha256(0, filesize) == "3040ead631bfe9aa2f8b1d257d232c4c8ec4bfeacb7c55d5807067555b7594e8"
}

rule MalwareBazaar_unknown_031_0ccccfd4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ccccfd4145b9d41127412d833f71de316219ad5cf41746f849bc34cf918c4a6"
    family = "unknown"
    file_name = "macho_0ccccfd4145b.bin"
    file_type = "macho"
    first_seen = "2026-12-25 04:29:33"
  condition:
    hash.sha256(0, filesize) == "0ccccfd4145b9d41127412d833f71de316219ad5cf41746f849bc34cf918c4a6"
}

rule MalwareBazaar_unknown_032_cea823fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674"
    family = "unknown"
    file_name = "cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674.exe"
    file_type = "exe"
    first_seen = "2026-12-25 04:26:10"
  condition:
    hash.sha256(0, filesize) == "cea823fd3f71f839a7079787e248051aa5664492de63e9aaebdd9e7acbf0b674"
}

rule MalwareBazaar_unknown_033_93679f9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531"
    family = "unknown"
    file_name = "93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531"
    file_type = "sh"
    first_seen = "2026-12-25 04:06:29"
  condition:
    hash.sha256(0, filesize) == "93679f9a1444a7139d57cf549ae027c3a68a5a7a626cd4c05d63090378784531"
}

rule MalwareBazaar_unknown_034_c8bbe802
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08"
    family = "unknown"
    file_name = "c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08"
    file_type = "sh"
    first_seen = "2026-12-25 04:06:25"
  condition:
    hash.sha256(0, filesize) == "c8bbe8027bf13b3f521b7e5e372745c0be2204e61b192d37567a86f5b8f2fa08"
}

rule MalwareBazaar_Mirai_035_d442dcc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034"
    family = "Mirai"
    file_name = "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7.elf"
    file_type = "elf"
    first_seen = "2026-12-25 04:06:21"
  condition:
    hash.sha256(0, filesize) == "d442dcc6f241a76c4caf67a50fe4d9fb907506bf95fe1eee97fb7e419a4b8034"
}

rule MalwareBazaar_Mirai_036_a18b6812
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7"
    family = "Mirai"
    file_name = "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7.elf"
    file_type = "elf"
    first_seen = "2026-12-25 04:06:10"
  condition:
    hash.sha256(0, filesize) == "a18b6812025ab5202bad067e8a21af692be4fb267e91fe48b17e177c934a6fe7"
}

rule MalwareBazaar_unknown_037_9c53c277
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b"
    family = "unknown"
    file_name = "9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b.apk"
    file_type = "apk"
    first_seen = "2026-12-25 03:54:29"
  condition:
    hash.sha256(0, filesize) == "9c53c277fd6e9ecdf815dea6ae1080d804fa5b93bdce53971ee3703c5462f62b"
}

rule MalwareBazaar_unknown_038_4571d5d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce"
    family = "unknown"
    file_name = "4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce.apk"
    file_type = "apk"
    first_seen = "2026-12-25 03:44:02"
  condition:
    hash.sha256(0, filesize) == "4571d5d350404c3b727dd205c6d04cd5c59a8ecc4cb7ed7a64e81360e036b0ce"
}

rule MalwareBazaar_unknown_039_076fdc23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b"
    family = "unknown"
    file_name = "076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b.apk"
    file_type = "apk"
    first_seen = "2026-12-25 03:43:45"
  condition:
    hash.sha256(0, filesize) == "076fdc23829b91711473b04c9e08197437971b425c54e750c6267ac8e1609f5b"
}

rule MalwareBazaar_unknown_040_4dffc5eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4dffc5ebdca3719d03bb5ccc272806b192522a801e91e82fc065fc9354a6ae76"
    family = "unknown"
    file_name = "macho_4dffc5ebdca3.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:41:08"
  condition:
    hash.sha256(0, filesize) == "4dffc5ebdca3719d03bb5ccc272806b192522a801e91e82fc065fc9354a6ae76"
}

rule MalwareBazaar_unknown_041_e1f5b17c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1f5b17ce3c9fedcca2371805e5ae12500548d305b9a8dce251e6c96d2cdf287"
    family = "unknown"
    file_name = "macho_e1f5b17ce3c9.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:41:02"
  condition:
    hash.sha256(0, filesize) == "e1f5b17ce3c9fedcca2371805e5ae12500548d305b9a8dce251e6c96d2cdf287"
}

rule MalwareBazaar_unknown_042_a6c8a1fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6c8a1fe5f27a525c9adc41dc969c44d7b55fc0015a490ff27453610c2d8a241"
    family = "unknown"
    file_name = "macho_a6c8a1fe5f27.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:54"
  condition:
    hash.sha256(0, filesize) == "a6c8a1fe5f27a525c9adc41dc969c44d7b55fc0015a490ff27453610c2d8a241"
}

rule MalwareBazaar_unknown_043_d244f23b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d244f23bb9109c82731e9fcdec7b20390a79f040b3484b284be220487385c55e"
    family = "unknown"
    file_name = "macho_d244f23bb910.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:48"
  condition:
    hash.sha256(0, filesize) == "d244f23bb9109c82731e9fcdec7b20390a79f040b3484b284be220487385c55e"
}

rule MalwareBazaar_unknown_044_bff0e0a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bff0e0a7a1611c0a344b1a6a0b4353011642d8dc23a91680970c69db51a7e5e2"
    family = "unknown"
    file_name = "macho_bff0e0a7a161.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:41"
  condition:
    hash.sha256(0, filesize) == "bff0e0a7a1611c0a344b1a6a0b4353011642d8dc23a91680970c69db51a7e5e2"
}

rule MalwareBazaar_unknown_045_789dcfd1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "789dcfd1d3af1e9f8d064feba5632a12c2c3b9fbc03857e04f950b274b8261f9"
    family = "unknown"
    file_name = "macho_789dcfd1d3af.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:34"
  condition:
    hash.sha256(0, filesize) == "789dcfd1d3af1e9f8d064feba5632a12c2c3b9fbc03857e04f950b274b8261f9"
}

rule MalwareBazaar_unknown_046_71397858
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "713978587241979c561468ba1ae352ee91f85d28c26cc540edd45887552fe538"
    family = "unknown"
    file_name = "macho_713978587241.bin"
    file_type = "macho"
    first_seen = "2026-12-25 03:40:33"
  condition:
    hash.sha256(0, filesize) == "713978587241979c561468ba1ae352ee91f85d28c26cc540edd45887552fe538"
}

rule MalwareBazaar_Prometei_047_487f58de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "487f58de41e2c03399121730ba8f3dee9aa7fe977cb26c16ad2fcdb459c7895c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:41:05"
  condition:
    hash.sha256(0, filesize) == "487f58de41e2c03399121730ba8f3dee9aa7fe977cb26c16ad2fcdb459c7895c"
}

rule MalwareBazaar_Prometei_048_7260a287
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7260a287e61da3f06520766b9c421996589724f5870a97c8de7b556cfe4af601"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:39:05"
  condition:
    hash.sha256(0, filesize) == "7260a287e61da3f06520766b9c421996589724f5870a97c8de7b556cfe4af601"
}

rule MalwareBazaar_unknown_049_73d56e96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73d56e969535dd3b91de6ee5d2b187fc7a9b7d9b7f587083cd59dde8a23898f3"
    family = "unknown"
    file_name = "macho_73d56e969535.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:35:21"
  condition:
    hash.sha256(0, filesize) == "73d56e969535dd3b91de6ee5d2b187fc7a9b7d9b7f587083cd59dde8a23898f3"
}

rule MalwareBazaar_ConnectWise_050_035c0c49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a"
    family = "ConnectWise"
    file_name = "035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:33:28"
  condition:
    hash.sha256(0, filesize) == "035c0c49f98672a7f9c1aa9ac36cc41130e52627cf914f019db5d46180f1705a"
}

rule MalwareBazaar_VShell_051_a915fde0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512"
    family = "VShell"
    file_name = "a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:31:38"
  condition:
    hash.sha256(0, filesize) == "a915fde09bb14fbb80ed8fb2c524f52a225498e80b0204bcbd0abecd953c7512"
}

rule MalwareBazaar_unknown_052_3e5a0abd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df"
    family = "unknown"
    file_name = "3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:31:27"
  condition:
    hash.sha256(0, filesize) == "3e5a0abd431ebe4870214f25691893b108e5732d26dd794004aa12dd4708f8df"
}

rule MalwareBazaar_VShell_053_2f20b037
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258"
    family = "VShell"
    file_name = "2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:29:27"
  condition:
    hash.sha256(0, filesize) == "2f20b03727bc37a4a5874b455747bef46752804a158072e4231238514231e258"
}

rule MalwareBazaar_unknown_054_e0a9a3ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2"
    family = "unknown"
    file_name = "e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:29:22"
  condition:
    hash.sha256(0, filesize) == "e0a9a3aebd0d6641c8cec7c3f14c504e58aaaa7403a83740e47179bbb9b9bca2"
}

rule MalwareBazaar_unknown_055_b83c4a77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff"
    family = "unknown"
    file_name = "b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:28:19"
  condition:
    hash.sha256(0, filesize) == "b83c4a773e5e8834ed57bfb9e93a2569ed1f9cfb4062accda74bdf78f9dff2ff"
}

rule MalwareBazaar_SNOWLIGHT_056_1d18555e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd"
    family = "SNOWLIGHT"
    file_name = "1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:26:31"
  condition:
    hash.sha256(0, filesize) == "1d18555e4ca9e85fc61259441351b899b92bfc1db7fd67d73d9f6d34049088dd"
}

rule MalwareBazaar_njrat_057_57ae7e21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0"
    family = "njrat"
    file_name = "FE20664A450F01468A01730DD9C0C123.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:25:06"
  condition:
    hash.sha256(0, filesize) == "57ae7e21d7b0d9e992c0b5da6e80c50b94c1efdd3a1e0c9ba0e257832e3709d0"
}

rule MalwareBazaar_unknown_058_3b217928
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4"
    family = "unknown"
    file_name = "3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:24:28"
  condition:
    hash.sha256(0, filesize) == "3b217928101133472c213e88138703d2adb47f5d02f4df02013d914d800c65a4"
}

rule MalwareBazaar_unknown_059_de408a45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22"
    family = "unknown"
    file_name = "de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:24:23"
  condition:
    hash.sha256(0, filesize) == "de408a4507bd0f168d4c5652599d1df17b017fa02a820c60ee2ec74952121f22"
}

rule MalwareBazaar_Prometei_060_0accdbe8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0accdbe8a4bd4ac18cc1c7e92555ff185013a8d6f9bb2ba89cf891da967ce262"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:24:05"
  condition:
    hash.sha256(0, filesize) == "0accdbe8a4bd4ac18cc1c7e92555ff185013a8d6f9bb2ba89cf891da967ce262"
}

rule MalwareBazaar_AgentTesla_061_a28fc1e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74"
    family = "AgentTesla"
    file_name = "a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:23:30"
  condition:
    hash.sha256(0, filesize) == "a28fc1e929d2f5ea88232af837ab5306264c0131eccc36b883d9e9a380f07f74"
}

rule MalwareBazaar_Snowlight_062_393e7bca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48"
    family = "Snowlight"
    file_name = "393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:23:23"
  condition:
    hash.sha256(0, filesize) == "393e7bca75335b2050b633416237e4465adb0d2961fc44ed6f3feec1a39fdc48"
}

rule MalwareBazaar_unknown_063_ceb67e25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53"
    family = "unknown"
    file_name = "ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:23:18"
  condition:
    hash.sha256(0, filesize) == "ceb67e25ff412d6084c440db7d3fd702c2e9fab9971873c95bc2aaf8efbbbc53"
}

rule MalwareBazaar_Snowlight_064_7c528b1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8"
    family = "Snowlight"
    file_name = "7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:22:23"
  condition:
    hash.sha256(0, filesize) == "7c528b1f1ddaaef0bcc396e850a8d4ea8a7d839bb7c7e6345ad9fd34e9851ee8"
}

rule MalwareBazaar_unknown_065_24841f75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb"
    family = "unknown"
    file_name = "24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:22:19"
  condition:
    hash.sha256(0, filesize) == "24841f757a150421f62722b8980dff6a7faf046ae5e1ee24413c72aa7695c0cb"
}

rule MalwareBazaar_unknown_066_d4280ef0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9"
    family = "unknown"
    file_name = "d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:21:29"
  condition:
    hash.sha256(0, filesize) == "d4280ef02e5b4976a272596bd3a1e524bc2feafb592b926f9ef52ab7f45a08d9"
}

rule MalwareBazaar_unknown_067_f95f9954
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5"
    family = "unknown"
    file_name = "f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:21:23"
  condition:
    hash.sha256(0, filesize) == "f95f995454a785266e154a838e6d75486aaae0c6153c81bb6a48502e95e70bd5"
}

rule MalwareBazaar_Prometei_068_e1050764
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:21:05"
  condition:
    hash.sha256(0, filesize) == "e105076479916b3c4991d63d7b93ac0c104557142088d22b440abbb7e080c558"
}

rule MalwareBazaar_SNOWLIGHT_069_661248c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00"
    family = "SNOWLIGHT"
    file_name = "661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:19:20"
  condition:
    hash.sha256(0, filesize) == "661248c01ae29fefab44395a3bc1062336ff9987c2d018c3bc062cd9412a4a00"
}

rule MalwareBazaar_Mirai_070_97cb2142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2"
    family = "Mirai"
    file_name = "97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:18:20"
  condition:
    hash.sha256(0, filesize) == "97cb2142df5a5b0779b15bb55b34e2f4bf9589515b3b5e85a0a100729dc25cf2"
}

rule MalwareBazaar_Prometei_071_68764f41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:17:05"
  condition:
    hash.sha256(0, filesize) == "68764f41176941a1233ca86c00510bf71a2cfa66c65e8953ad3eebdba42b979e"
}

rule MalwareBazaar_unknown_072_31397c6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad"
    family = "unknown"
    file_name = "31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:16:50"
  condition:
    hash.sha256(0, filesize) == "31397c6aaac3938abffd4fa96973c9f8562e7fe0d93b7ff4a12eb97cb6fce8ad"
}

rule MalwareBazaar_unknown_073_5331bd4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5331bd4b91e15c03e59a8395723d520fe8449b83f3cd0c7babf0d5fffa313c56"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:15:09"
  condition:
    hash.sha256(0, filesize) == "5331bd4b91e15c03e59a8395723d520fe8449b83f3cd0c7babf0d5fffa313c56"
}

rule MalwareBazaar_Prometei_074_4ed7e8a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ed7e8a9dbb37fb705067b0712141008097962bbb9874b1e4c3c9123675e4196"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 02:15:06"
  condition:
    hash.sha256(0, filesize) == "4ed7e8a9dbb37fb705067b0712141008097962bbb9874b1e4c3c9123675e4196"
}

rule MalwareBazaar_unknown_075_618aaf1d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6"
    family = "unknown"
    file_name = "618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:13:20"
  condition:
    hash.sha256(0, filesize) == "618aaf1d580973e1296139dcc903e3ca620da7b6db499e008a3afa399f9f4cd6"
}

rule MalwareBazaar_XenoRAT_076_09146386
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7"
    family = "XenoRAT"
    file_name = "09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:12:21"
  condition:
    hash.sha256(0, filesize) == "09146386e500d767b93fcef3fb2a1c636aa30333696f962989e67383794b97d7"
}

rule MalwareBazaar_unknown_077_830b211b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff"
    family = "unknown"
    file_name = "830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:08:24"
  condition:
    hash.sha256(0, filesize) == "830b211bd4ea45db8a98f2d27a0f4358ccb1ff0a69daa0d2ca908c95f1b500ff"
}

rule MalwareBazaar_Snowlight_078_aea1cb36
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7"
    family = "Snowlight"
    file_name = "aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:08:15"
  condition:
    hash.sha256(0, filesize) == "aea1cb367c2e3196c3eb5f7b29ea6fc152f1ed83bc5ba70f8f82cf278c08d6c7"
}

rule MalwareBazaar_unknown_079_c883bb8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c883bb8defb63bd64f3c6ad053db3018accfa825aeaa69923c6cb5b311422c1f"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-25 02:08:06"
  condition:
    hash.sha256(0, filesize) == "c883bb8defb63bd64f3c6ad053db3018accfa825aeaa69923c6cb5b311422c1f"
}

rule MalwareBazaar_unknown_080_07b29dd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33"
    family = "unknown"
    file_name = "07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33.elf"
    file_type = "elf"
    first_seen = "2026-12-25 02:07:19"
  condition:
    hash.sha256(0, filesize) == "07b29dd83e32eff5a13e5b5bf9a8d2c5dc65bb44c1c89df70ea27441bbd97a33"
}

rule MalwareBazaar_unknown_081_4e25309d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567"
    family = "unknown"
    file_name = "4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:07:12"
  condition:
    hash.sha256(0, filesize) == "4e25309de086b69019091a6540cde3cd81fb7880e9feb6380acb2197827cd567"
}

rule MalwareBazaar_unknown_082_030b192a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "030b192a869267a76e3139c258e87d433a1ca2b25ab7faaf17ab56e7f91cbb94"
    family = "unknown"
    file_name = "agent-armv6"
    file_type = "elf"
    first_seen = "2026-12-25 02:07:05"
  condition:
    hash.sha256(0, filesize) == "030b192a869267a76e3139c258e87d433a1ca2b25ab7faaf17ab56e7f91cbb94"
}

rule MalwareBazaar_unknown_083_327b361b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee"
    family = "unknown"
    file_name = "327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:04:19"
  condition:
    hash.sha256(0, filesize) == "327b361b980f3b03471081fb6c693ea106906bc876c8d10925a849c9da1c92ee"
}

rule MalwareBazaar_unknown_084_cdc3e4ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8"
    family = "unknown"
    file_name = "cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8.bin"
    file_type = "macho"
    first_seen = "2026-12-25 02:04:11"
  condition:
    hash.sha256(0, filesize) == "cdc3e4ff30a33c31f9f011e74506d6ce101fe799cd643f1cb082e08f404b37e8"
}

rule MalwareBazaar_unknown_085_d31b01e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d"
    family = "unknown"
    file_name = "agent"
    file_type = "elf"
    first_seen = "2026-12-25 02:04:07"
  condition:
    hash.sha256(0, filesize) == "d31b01e53e276364e142257bb35b71da816d21d301b279d198f5a54a1ee0292d"
}

rule MalwareBazaar_unknown_086_8748958d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510"
    family = "unknown"
    file_name = "8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510.exe"
    file_type = "exe"
    first_seen = "2026-12-25 02:03:12"
  condition:
    hash.sha256(0, filesize) == "8748958d554454f2491ab6fbef373dba5330d5c6008518718177d31e2ab7c510"
}

rule MalwareBazaar_Prometei_087_2eeead45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2eeead458784350d2c50b3d09199ba3f341c4057ca77f825fdceead03444fabd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:59:06"
  condition:
    hash.sha256(0, filesize) == "2eeead458784350d2c50b3d09199ba3f341c4057ca77f825fdceead03444fabd"
}

rule MalwareBazaar_Prometei_088_06d42ae2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06d42ae2cb82107178ecde2202228a0351b0ef914d61630d9c2cddf29969ea41"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:53:04"
  condition:
    hash.sha256(0, filesize) == "06d42ae2cb82107178ecde2202228a0351b0ef914d61630d9c2cddf29969ea41"
}

rule MalwareBazaar_Prometei_089_6705d815
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6705d815cea6999c71ee257401571b9d0ebc19a756bd18187b7b8ef6788e9e94"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:46:05"
  condition:
    hash.sha256(0, filesize) == "6705d815cea6999c71ee257401571b9d0ebc19a756bd18187b7b8ef6788e9e94"
}

rule MalwareBazaar_Prometei_090_b0ff6318
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0ff631826769ab1f1e311e129db587b247f25d01ca8a29892b68e3d81b4031b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:43:06"
  condition:
    hash.sha256(0, filesize) == "b0ff631826769ab1f1e311e129db587b247f25d01ca8a29892b68e3d81b4031b"
}

rule MalwareBazaar_unknown_091_c039426c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56"
    family = "unknown"
    file_name = "c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56"
    file_type = "sh"
    first_seen = "2026-12-25 01:40:25"
  condition:
    hash.sha256(0, filesize) == "c039426ceb2e50451e7ed443285b0e99e9476c217f7146e913ee3ef9b770cc56"
}

rule MalwareBazaar_unknown_092_0ff0e5a5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ff0e5a5e4f43bb390445736a10b242d4913af3427dc7d58dd0c51ba093e2edf"
    family = "unknown"
    file_name = "macho_0ff0e5a5e4f4.bin"
    file_type = "macho"
    first_seen = "2026-12-25 01:37:43"
  condition:
    hash.sha256(0, filesize) == "0ff0e5a5e4f43bb390445736a10b242d4913af3427dc7d58dd0c51ba093e2edf"
}

rule MalwareBazaar_Mirai_093_28c71d66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28c71d663c4886656cced3284d5f8b5db09b6822710d0d1b9907e3a8e3c15a73"
    family = "Mirai"
    file_name = "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
    file_type = "elf"
    first_seen = "2026-12-25 01:28:19"
  condition:
    hash.sha256(0, filesize) == "28c71d663c4886656cced3284d5f8b5db09b6822710d0d1b9907e3a8e3c15a73"
}

rule MalwareBazaar_Mirai_094_1f64aa85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
    family = "Mirai"
    file_name = "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
    file_type = "elf"
    first_seen = "2026-12-25 01:27:48"
  condition:
    hash.sha256(0, filesize) == "1f64aa85a9ab60d769a2d16167bfb4b652b4314b72a33d3d42805ba3feb05e85"
}

rule MalwareBazaar_unknown_095_560619bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca"
    family = "unknown"
    file_name = "560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca"
    file_type = "elf"
    first_seen = "2026-12-25 01:27:44"
  condition:
    hash.sha256(0, filesize) == "560619bdfeb408b6b989cf43b1c95d41799e832bc44ad5e9171dc4ebd91ddcca"
}

rule MalwareBazaar_unknown_096_69a7ede8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69a7ede806e504c8eb1a4ef32b70a1344b972d210548ed484588b15d4e2d4410"
    family = "unknown"
    file_name = "69a7ede806e504c8.bin"
    file_type = "exe"
    first_seen = "2026-12-25 01:23:54"
  condition:
    hash.sha256(0, filesize) == "69a7ede806e504c8eb1a4ef32b70a1344b972d210548ed484588b15d4e2d4410"
}

rule MalwareBazaar_Prometei_097_84b2df3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84b2df3d89e4efe473eb1464f17676a44f19bb088b7f5f928db4ee6ba1ac2e86"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-25 01:22:05"
  condition:
    hash.sha256(0, filesize) == "84b2df3d89e4efe473eb1464f17676a44f19bb088b7f5f928db4ee6ba1ac2e86"
}

rule MalwareBazaar_unknown_098_56782aab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a"
    family = "unknown"
    file_name = "56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a.exe"
    file_type = "dll"
    first_seen = "2026-12-25 01:17:59"
  condition:
    hash.sha256(0, filesize) == "56782aab759d2b2696b566c52e9040df3b90a583ac0ebb39508c88b9d73a484a"
}

rule MalwareBazaar_unknown_099_a2aff4c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2aff4c30ccb7a88e74a31eccd0d78659a24f8d7c0a55feb79c6545caf1be58c"
    family = "unknown"
    file_name = "FOhPeIUnrvs4.apk"
    file_type = "apk"
    first_seen = "2026-12-25 01:03:24"
  condition:
    hash.sha256(0, filesize) == "a2aff4c30ccb7a88e74a31eccd0d78659a24f8d7c0a55feb79c6545caf1be58c"
}

rule MalwareBazaar_unknown_100_c6d16fde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c6d16fde38c6df966e88f43c607db5d6efca51f3cfe9d1d7b3147d6bf2c9bb6b"
    family = "unknown"
    file_name = "macho_c6d16fde38c6.bin"
    file_type = "macho"
    first_seen = "2026-12-25 01:01:24"
  condition:
    hash.sha256(0, filesize) == "c6d16fde38c6df966e88f43c607db5d6efca51f3cfe9d1d7b3147d6bf2c9bb6b"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
