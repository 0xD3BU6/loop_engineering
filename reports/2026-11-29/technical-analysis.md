# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-11-29

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 687 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 687 |
| Unique family labels | 10 |
| Unique file types | 5 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 44 |
| Mirai | 18 |
| Prometei | 16 |
| Snowlight | 10 |
| QuasarRAT | 4 |
| Vidar | 3 |
| WannaCry | 2 |
| VShell | 1 |
| RemusStealer | 1 |
| CoinMiner | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 71 |
| exe | 19 |
| macho | 7 |
| sh | 2 |
| lnk | 1 |

## Per-Sample Analysis

### Sample 1: `d4eeeea12d4c0f2e`

| Field | Value |
|---|---|
| SHA-256 | `d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c` |
| Family label | `unknown` |
| File name | `.kw` |
| File type | `elf` |
| First seen | `2026-11-29 07:34:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1478b2be6d80066d69a2836ffed2a44` |
| SHA-1 | `0fbb9a1cb92aa3e3d637e1d2f08910355a4ae01e` |
| SHA-256 | `d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c` |
| SHA3-384 | `90a8568c53b64187201dddddbfcc4d75f94eef336d5b452e81ac7d0c82a6b82d9ca7a704e3ebec0e17a16a3f56fb3020` |
| TLSH | `T191A67C97B4AB14FDC5BAC470835FD672BE3038540161BA3B769496702F63E201B6EFA1` |
| SSDEEP | `98304:64fsxk39bukEI7rMqybbHigRzhdB/ESAg1CMoDZeVA2zPVwN5QqDYAe8bGNS3J4Q:/vXZekjbLJzLIgFdp4h9NcOr6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_d4eeeea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c"
    family = "unknown"
    file_name = ".kw"
    file_type = "elf"
    first_seen = "2026-11-29 07:34:04"
  condition:
    hash.sha256(0, filesize) == "d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c"
}
```

### Sample 2: `a358cc87482abdb9`

| Field | Value |
|---|---|
| SHA-256 | `a358cc87482abdb961e199398a398557b6d9396c15775f046911b10131cdd3b3` |
| Family label | `Mirai` |
| File name | `armv7l` |
| File type | `elf` |
| First seen | `2026-11-29 07:03:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c485ab1afa58e08e12f7e2f42ac7b769` |
| SHA-1 | `884e53f89eb0cd7b9fbf5d125290808315189ce9` |
| SHA-256 | `a358cc87482abdb961e199398a398557b6d9396c15775f046911b10131cdd3b3` |
| SHA3-384 | `76bd94b0a1ba1969ba32e5274a39fa9a98c4eadd6d2602f0cc6ffaab0b0d43af95dfa14e4b4cd718779f6e1b5f2aa6d8` |
| TLSH | `T176442A477AB6AF40C9E654B9F2DA037C724797EAD3FDB009CE114FD1A6490462B3D242` |
| SSDEEP | `6144:eZjYwyXn1QEU9gtyaDDHnCZBZ+2pwHUqUkJSFp5BPr:epYwyXnOl9gtyaDjCZBZ+2qdUkJCB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_002_a358cc87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a358cc87482abdb961e199398a398557b6d9396c15775f046911b10131cdd3b3"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-11-29 07:03:06"
  condition:
    hash.sha256(0, filesize) == "a358cc87482abdb961e199398a398557b6d9396c15775f046911b10131cdd3b3"
}
```

### Sample 3: `85714cc329c072ad`

| Field | Value |
|---|---|
| SHA-256 | `85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2` |
| Family label | `unknown` |
| File name | `macho_85714cc329c0.bin` |
| File type | `macho` |
| First seen | `2026-11-29 07:01:35` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eab2c548a4358032fd628fe5199f97b0` |
| SHA-1 | `3d0e4d36849dedf8b02cb6fe2bfb839b8fa3144f` |
| SHA-256 | `85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2` |
| SHA3-384 | `059b4b93dd4fc34087d82a4c0e0d6e653c4e645e51c4055efbeb14d6e69698d199316356ae602c6b8748838df3702dad` |
| TLSH | `T1EB3612108A2FA0AAD4655033AC960B2541B02E80D94CFFE55792F767DF37393725A8FB` |
| SSDEEP | `49152:RaWbO1fxxPOHS7ACy+JfvT2WoqxREUIswetA8g4VfFjm7qlUokMpfj5MeUqjLE2+:Pk4n` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_85714cc3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2"
    family = "unknown"
    file_name = "macho_85714cc329c0.bin"
    file_type = "macho"
    first_seen = "2026-11-29 07:01:35"
  condition:
    hash.sha256(0, filesize) == "85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2"
}
```

### Sample 4: `1e25cf4bb97e5179`

| Field | Value |
|---|---|
| SHA-256 | `1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858` |
| Family label | `unknown` |
| File name | `macho_1e25cf4bb97e.bin` |
| File type | `macho` |
| First seen | `2026-11-29 07:00:21` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4934a26986666ef514cec36426ae34b` |
| SHA-1 | `8378abbc9478b2047e327880ddfc3caadfd86c5d` |
| SHA-256 | `1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858` |
| SHA3-384 | `440de987f87b7ad716ee5c6a1e4a85997c5f4c696bdefa2a793e22929efc769b0f2da6d1f39db33e0daaf9775a03bf76` |
| TLSH | `T1E7662324EB2721B9C94314739C1A3F15A49066E31948AEFF6261CF7617BDEC3BD63620` |
| SSDEEP | `49152:Sv8A+CAJeiK0/fCApUVPwGd/cfsbNdtbnTQOgXcyaUKlCkm0h4eeaNBRaNV2vFDV:m+8Zm0h4eXcVm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_1e25cf4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858"
    family = "unknown"
    file_name = "macho_1e25cf4bb97e.bin"
    file_type = "macho"
    first_seen = "2026-11-29 07:00:21"
  condition:
    hash.sha256(0, filesize) == "1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858"
}
```

### Sample 5: `d3ae53089d4a700b`

| Field | Value |
|---|---|
| SHA-256 | `d3ae53089d4a700b72f5944de2e7fd9688adcfa35e63e923e354c8e2aeea51ba` |
| Family label | `unknown` |
| File name | `bzminer` |
| File type | `elf` |
| First seen | `2026-11-29 06:57:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3bd79524674803d1afadd282ce9fc056` |
| SHA-1 | `658e18672cc9504939a8ff41a14f1d9711203d3b` |
| SHA-256 | `d3ae53089d4a700b72f5944de2e7fd9688adcfa35e63e923e354c8e2aeea51ba` |
| SHA3-384 | `608800c89c8e20ca5f4052ab31c69fd878eea954bdcc0cbf35995bbf6c0c866b528c52a61d39cb2dbda5b22ea6d62fad` |
| TLSH | `T1FA9733F7CEECA442CD3B4571BAECDC275A762634DE8D2919241632615A053BA039CFCB` |
| SSDEEP | `786432:be96gje3sSf6pTCOuHFGoILkQYluLFK5y4tMKialJ6ByVFnXi9GbC5apsKwbK3TI:beUWiCpWOkGoIA9uLdKwqFXiU2gpKbYI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_d3ae5308
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3ae53089d4a700b72f5944de2e7fd9688adcfa35e63e923e354c8e2aeea51ba"
    family = "unknown"
    file_name = "bzminer"
    file_type = "elf"
    first_seen = "2026-11-29 06:57:06"
  condition:
    hash.sha256(0, filesize) == "d3ae53089d4a700b72f5944de2e7fd9688adcfa35e63e923e354c8e2aeea51ba"
}
```

### Sample 6: `40b7e58a99048510`

| Field | Value |
|---|---|
| SHA-256 | `40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de` |
| Family label | `Vidar` |
| File name | `40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de.bin` |
| File type | `exe` |
| First seen | `2026-11-29 06:54:24` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27cf065838c9fed903de1fadff2d03b6` |
| SHA-1 | `96aa6a576115fb4e4d7913d5caf37feeef42aa09` |
| SHA-256 | `40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de` |
| SHA3-384 | `f3f70039164475951ffb444ff43c9bc08e1267cd01f85a3259440779d87034d47db84f8d5fde233fb5ac0dc68c4181aa` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1C9E58E17BCD149EAD4AA933289B612927B70FC494B3223D72E90B6782F337E09D35754` |
| SSDEEP | `49152:t2UVBdZWD7wva5aSNvcrUpJCPqR74wdvK:tzqZFvpj/` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_006_40b7e58a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de"
    family = "Vidar"
    file_name = "40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de.bin"
    file_type = "exe"
    first_seen = "2026-11-29 06:54:24"
  condition:
    hash.sha256(0, filesize) == "40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de"
}
```

### Sample 7: `79915da26e6a0f8d`

| Field | Value |
|---|---|
| SHA-256 | `79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3` |
| Family label | `Vidar` |
| File name | `79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3.bin` |
| File type | `exe` |
| First seen | `2026-11-29 06:54:20` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ae50a801a3fbdf40aa5e1ed9efe3967e` |
| SHA-1 | `10c590c8a8b8162ccaf337d336744142298f608b` |
| SHA-256 | `79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3` |
| SHA3-384 | `9f8ac129fe9ab55db53b60c84f4c3dbbebd92e6bd769178f63831b8c9288fc0eddec10ca7e2d4c74ca8140b3aa375349` |
| IMPHASH | `d8b31f8c03e0c76ff245ed05a15ffe6c` |
| TLSH | `T10806AD0B7C919868D8A57B3198F761527B3DBC184BBD27D32F50EA382E323D18972B45` |
| SSDEEP | `49152:82sDsKGqhnecTVHTmBLiIW1K8eREThaYkWCKsbZkUwq2ORiRZWStbxfoeghQxD:8nr8cHCFi9KggYkWN8tIZWSVdT4QxD` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_007_79915da2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3"
    family = "Vidar"
    file_name = "79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3.bin"
    file_type = "exe"
    first_seen = "2026-11-29 06:54:20"
  condition:
    hash.sha256(0, filesize) == "79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3"
}
```

### Sample 8: `19a702f67e2e5643`

| Field | Value |
|---|---|
| SHA-256 | `19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a` |
| Family label | `Vidar` |
| File name | `19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a.bin` |
| File type | `exe` |
| First seen | `2026-11-29 06:40:23` |
| Reporter | `anonymous` |
| Tags | `exe, signed, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3a813cd75dbdfbf22082558e92edf50e` |
| SHA-1 | `6e8e44e0c65ba592d28252ba0bbc0613180d28b7` |
| SHA-256 | `19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a` |
| SHA3-384 | `ec81867f1b9c830e0467c1d8c86915047064601ca77f635d99c1722821189711e3dfea3b192f8d8c56d11de5c62cff46` |
| IMPHASH | `d8b31f8c03e0c76ff245ed05a15ffe6c` |
| TLSH | `T14C469E47BF8149A0C46DCB3649760181B768BC5F8B3AF3A71C55A97A3F223D2A935F10` |
| SSDEEP | `49152:+2q1ZRDzoGR32iJLzQZ6m+3DkXTOoU9x5fnBY843CUXpRXmthq2WB+MoqVU6MVmD:+2q9PYjF+TZgr0cDTNKVVXk` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_008_19a702f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a"
    family = "Vidar"
    file_name = "19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a.bin"
    file_type = "exe"
    first_seen = "2026-11-29 06:40:23"
  condition:
    hash.sha256(0, filesize) == "19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a"
}
```

### Sample 9: `e43bc40bcf7e4e72`

| Field | Value |
|---|---|
| SHA-256 | `e43bc40bcf7e4e722661570c74b9ab6ede6e1b2878debe4f6f339a34fdceef56` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:32:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd47ca17012ea0e5d9c3ec49f65a0fd1` |
| SHA-1 | `803ea9d92bfbb473053071a937fd59099b5b0b5f` |
| SHA-256 | `e43bc40bcf7e4e722661570c74b9ab6ede6e1b2878debe4f6f339a34fdceef56` |
| SHA3-384 | `749d6ce21eaaf49ea45c426ee496a9743d187cc8243d69f4ed25917509f78ae107bbaa0b7ee6bf76108282da65442767` |
| TLSH | `T14A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSX:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_009_e43bc40b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e43bc40bcf7e4e722661570c74b9ab6ede6e1b2878debe4f6f339a34fdceef56"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:32:04"
  condition:
    hash.sha256(0, filesize) == "e43bc40bcf7e4e722661570c74b9ab6ede6e1b2878debe4f6f339a34fdceef56"
}
```

### Sample 10: `222c168d21809561`

| Field | Value |
|---|---|
| SHA-256 | `222c168d218095610dd47f14acf9b0dbb961a1adb96aa3d7ffc21066de95cf03` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:30:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `69371371b762b78370e171ab53917aab` |
| SHA-1 | `a6a7453dca79e7f039ab61b581d98fd05cc6b50f` |
| SHA-256 | `222c168d218095610dd47f14acf9b0dbb961a1adb96aa3d7ffc21066de95cf03` |
| SHA3-384 | `4b456a25191fd5c10549494925a77231225b2b26193145e06761a4d0983a38db7bc74f791e714d9695cd9f9a53daf734` |
| TLSH | `T1F3556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSA:SDjxB4m5n8XlaPWi+d+a4TjxQP4W` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_010_222c168d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "222c168d218095610dd47f14acf9b0dbb961a1adb96aa3d7ffc21066de95cf03"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:30:05"
  condition:
    hash.sha256(0, filesize) == "222c168d218095610dd47f14acf9b0dbb961a1adb96aa3d7ffc21066de95cf03"
}
```

### Sample 11: `f48a52834c970ef6`

| Field | Value |
|---|---|
| SHA-256 | `f48a52834c970ef6ac78e936d0997e54e8da53ece451af78291e0de6c86973bb` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:27:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1dd88b05812d696e4a4155490869cf4b` |
| SHA-1 | `aaf249e46afe370dee61b5a0b88c6f3e9491adb0` |
| SHA-256 | `f48a52834c970ef6ac78e936d0997e54e8da53ece451af78291e0de6c86973bb` |
| SHA3-384 | `484e85653ffcb7bf3fbf2d42f25121c7dd182ee5e9fc5e62fa8ebc4bb5a4582f68143eef983817c658057cf80d7e893e` |
| TLSH | `T1FA556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSK:SDjxB4m5n8XlaPWi+d+a4TjxQP4Q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_011_f48a5283
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f48a52834c970ef6ac78e936d0997e54e8da53ece451af78291e0de6c86973bb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:27:04"
  condition:
    hash.sha256(0, filesize) == "f48a52834c970ef6ac78e936d0997e54e8da53ece451af78291e0de6c86973bb"
}
```

### Sample 12: `99b41fde6df04a8d`

| Field | Value |
|---|---|
| SHA-256 | `99b41fde6df04a8d09a2cc3e7b5d951ebb35e5b7fb9d913730a8fa61ca131585` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:17:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `26eb5ea9f91a3b2abef784fe7bb1354d` |
| SHA-1 | `08c50badfec27513e4bea158446634429b8f34e1` |
| SHA-256 | `99b41fde6df04a8d09a2cc3e7b5d951ebb35e5b7fb9d913730a8fa61ca131585` |
| SHA3-384 | `ccd503a0476a4c54e51266b1b5d94d834bad33e4e9806b89d85558e387adc0bb710a27ed0a4dcfa90064a1b337e2909c` |
| TLSH | `T1F0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSw:SDjxB4m5n8XlaPWi+d+a4TjxQP4W` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_012_99b41fde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99b41fde6df04a8d09a2cc3e7b5d951ebb35e5b7fb9d913730a8fa61ca131585"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:17:03"
  condition:
    hash.sha256(0, filesize) == "99b41fde6df04a8d09a2cc3e7b5d951ebb35e5b7fb9d913730a8fa61ca131585"
}
```

### Sample 13: `3aa3cdb48f23818f`

| Field | Value |
|---|---|
| SHA-256 | `3aa3cdb48f23818f011146cfaf2a1de1f44097c4cf07b4a55d04e47165ef1e8c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:15:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81077ed273c896da24230c32859cdb63` |
| SHA-1 | `0a759c6d088287deb0cd9dfcb3d12d39dcd3b13a` |
| SHA-256 | `3aa3cdb48f23818f011146cfaf2a1de1f44097c4cf07b4a55d04e47165ef1e8c` |
| SHA3-384 | `4d72507dd93a4fa3ec70e8933aa02cefc00816abf61c8051b7cf12f08969d7db01de609765168dee0fb6685c9bdc704e` |
| TLSH | `T102556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSQ:SDjxB4m5n8XlaPWi+d+a4TjxQP4e` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_013_3aa3cdb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3aa3cdb48f23818f011146cfaf2a1de1f44097c4cf07b4a55d04e47165ef1e8c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:15:08"
  condition:
    hash.sha256(0, filesize) == "3aa3cdb48f23818f011146cfaf2a1de1f44097c4cf07b4a55d04e47165ef1e8c"
}
```

### Sample 14: `900fdaf3b77e3736`

| Field | Value |
|---|---|
| SHA-256 | `900fdaf3b77e3736a19d84fa5068236d858e4dd101cc50afc02d614379ea3fa3` |
| Family label | `unknown` |
| File name | `main_mpsl` |
| File type | `elf` |
| First seen | `2026-11-29 06:15:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `904c40702ec044d5464d9cd416175746` |
| SHA-1 | `d38cb6746199b0b006a99d32374b0ad6b0926397` |
| SHA-256 | `900fdaf3b77e3736a19d84fa5068236d858e4dd101cc50afc02d614379ea3fa3` |
| SHA3-384 | `a1b880b9b69d2e58fa38a4d3b898330ee9beeeb0511bf3bab9e9ff3abf0c9726c23c73ff071f26391aeab847d7188e5f` |
| TLSH | `T14966F905AD842BE6C42C4B3454FACA9612705E540BF14B3A65A4FFADBCB72797F0788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:l8ZY4R6rY7hd8ekBaH+RZ1Ce+WLgdlnia7BXJY5E0:vcH+xgdLdXJqE0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_900fdaf3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "900fdaf3b77e3736a19d84fa5068236d858e4dd101cc50afc02d614379ea3fa3"
    family = "unknown"
    file_name = "main_mpsl"
    file_type = "elf"
    first_seen = "2026-11-29 06:15:06"
  condition:
    hash.sha256(0, filesize) == "900fdaf3b77e3736a19d84fa5068236d858e4dd101cc50afc02d614379ea3fa3"
}
```

### Sample 15: `25fa3cfcd793e3a7`

| Field | Value |
|---|---|
| SHA-256 | `25fa3cfcd793e3a7fcdfd5ef68bf1f5bc50f81b72ae64ddeb285c06506954b0a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:07:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dac78857d3223d51061352c6b12c221` |
| SHA-1 | `ba5bc581478a56b097eae3392f07bf69c004915c` |
| SHA-256 | `25fa3cfcd793e3a7fcdfd5ef68bf1f5bc50f81b72ae64ddeb285c06506954b0a` |
| SHA3-384 | `8d9c860c180a678cb3d3a60c33e18b7a582da477a024007b2e78ccbadbe20cfdfb07054062c54a02bfb0295f063bfa50` |
| TLSH | `T14B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSW:SDjxB4m5n8XlaPWi+d+a4TjxQP4I` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_015_25fa3cfc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25fa3cfcd793e3a7fcdfd5ef68bf1f5bc50f81b72ae64ddeb285c06506954b0a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:07:06"
  condition:
    hash.sha256(0, filesize) == "25fa3cfcd793e3a7fcdfd5ef68bf1f5bc50f81b72ae64ddeb285c06506954b0a"
}
```

### Sample 16: `61fbe595f2ce68b3`

| Field | Value |
|---|---|
| SHA-256 | `61fbe595f2ce68b36d52ffcebdc76c34c52407d6f79b09048028a2dee5170525` |
| Family label | `unknown` |
| File name | `main_arm5` |
| File type | `elf` |
| First seen | `2026-11-29 06:07:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bf40fb805c58a6a8c3e8ca1c7377a13` |
| SHA-1 | `40c6098741011b3eed5395c69742dc6c50597078` |
| SHA-256 | `61fbe595f2ce68b36d52ffcebdc76c34c52407d6f79b09048028a2dee5170525` |
| SHA3-384 | `db57c8fa5b4ba20b7d0c888b12db4536cd2613400556be0350f0dc4d9c11ea0da99d931e6bd3243db593707999a8f4b1` |
| TLSH | `T145561897B9D24943C4E43A77BCBD80C432630EBA9B8652565D05FE383EBE1D90E39358` |
| TELFHASH | `t1c6e0edaa8e8d22dc02d646590785029c9aa934e90710bbb88ecff31b0d00880b1c983e` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:o9ymZlxgLjFb5ipzVs9r5MUsAY2gCbQa15En:sZIQpk5zbfEn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_61fbe595
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61fbe595f2ce68b36d52ffcebdc76c34c52407d6f79b09048028a2dee5170525"
    family = "unknown"
    file_name = "main_arm5"
    file_type = "elf"
    first_seen = "2026-11-29 06:07:04"
  condition:
    hash.sha256(0, filesize) == "61fbe595f2ce68b36d52ffcebdc76c34c52407d6f79b09048028a2dee5170525"
}
```

### Sample 17: `b71b3cf4bc7e4dfb`

| Field | Value |
|---|---|
| SHA-256 | `b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc` |
| Family label | `unknown` |
| File name | `b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc` |
| File type | `elf` |
| First seen | `2026-11-29 06:06:05` |
| Reporter | `anonymous` |
| Tags | `elf, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f936f5bbe83854c8f66a2475559ba2e9` |
| SHA-1 | `31a970e925d6ed52d866bcb1b33296cc20d6c692` |
| SHA-256 | `b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc` |
| SHA3-384 | `605c36a4c6d42bf3a2520a8ae52d7e924a6f08913d6f5e3567e4bb8fe67b160aa5636958f186bf1e05950279cf162795` |
| TLSH | `T1C011066F4F5BABF1C5241B35651583750BF3C8B646274347DE3459175D032C10D91974` |
| SSDEEP | `12:BvwnML85XSpkPK3ZvwnML85XSpkPK3ZvwnML85XSpkPK3:GpSQ3pSQ3pSQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_b71b3cf4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc"
    family = "unknown"
    file_name = "b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc"
    file_type = "elf"
    first_seen = "2026-11-29 06:06:05"
  condition:
    hash.sha256(0, filesize) == "b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc"
}
```

### Sample 18: `1d7ac9218e116160`

| Field | Value |
|---|---|
| SHA-256 | `1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b` |
| Family label | `unknown` |
| File name | `1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b` |
| File type | `elf` |
| First seen | `2026-11-29 06:06:02` |
| Reporter | `anonymous` |
| Tags | `elf, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7891fa8359d7fe6f01af5c44f25fc422` |
| SHA-1 | `22355f3b3108fbda34af8865e62d38d0f98d110e` |
| SHA-256 | `1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b` |
| SHA3-384 | `5022834e803697677110de903f18c4faea709751c4205813c72503f89f12b08b237efa1d10d3370a63b62ce108b93aa1` |
| TLSH | `T1C2E0026F4F5BABF1C5241B35651583750BF3C8B646274343DE3459174C032C10D91974` |
| SSDEEP | `3:Bnks//xlEldl1llXllNsUlsllglllt3llvlcXlUldl5xqR4DlElE5l1PldmlMlP6:BnX//Ins8Mgt8185gqDSG0kPKU8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_1d7ac921
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b"
    family = "unknown"
    file_name = "1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b"
    file_type = "elf"
    first_seen = "2026-11-29 06:06:02"
  condition:
    hash.sha256(0, filesize) == "1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b"
}
```

### Sample 19: `ee99b9839cbc741c`

| Field | Value |
|---|---|
| SHA-256 | `ee99b9839cbc741cec8463cd4827c1aa1fa5ce56f8f030ff24dbe86ed8855185` |
| Family label | `unknown` |
| File name | `b_x86_64` |
| File type | `elf` |
| First seen | `2026-11-29 06:01:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f73d8e0d42211fc82be06ca62d44a517` |
| SHA-1 | `6dcfccdca92780959b96b2af4ae62972b7b85fc3` |
| SHA-256 | `ee99b9839cbc741cec8463cd4827c1aa1fa5ce56f8f030ff24dbe86ed8855185` |
| SHA3-384 | `f3b2785714089f3d4bc42621fd1eceec964db4a37e652ecb9888b8b353d996bff9fbcbdc09d4922a3499dd9ed440d764` |
| TLSH | `T13B564C03FCA555E9C0AAE6318A629253BB717C495B3123D73FA0F7282F72BD06A75740` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:kzvpw3mr5uxJcaFxcxj2eVq9e2Z0kevEOc1GPdZrd9PNry9Vj/jC2WdVl02I1Me8:kdrVE7CIJnOvlZpdiLMVetDCklEX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_ee99b983
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee99b9839cbc741cec8463cd4827c1aa1fa5ce56f8f030ff24dbe86ed8855185"
    family = "unknown"
    file_name = "b_x86_64"
    file_type = "elf"
    first_seen = "2026-11-29 06:01:06"
  condition:
    hash.sha256(0, filesize) == "ee99b9839cbc741cec8463cd4827c1aa1fa5ce56f8f030ff24dbe86ed8855185"
}
```

### Sample 20: `295b870745b861d1`

| Field | Value |
|---|---|
| SHA-256 | `295b870745b861d1e4aa9baa4a3b233a6df42deb3b2bf25ca7a59c9352d0cf6e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 06:01:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `999c89e14e5c133a1edd6a976c232a78` |
| SHA-1 | `5f74b11151b54dd8c2df475024d34c9cfa2a36fd` |
| SHA-256 | `295b870745b861d1e4aa9baa4a3b233a6df42deb3b2bf25ca7a59c9352d0cf6e` |
| SHA3-384 | `609434843c7f081f56d3b1d9cd7286e94a33b83d08e618f9265631c2708dc5346ecf5d2b2766bdc85650440bf45b0b8d` |
| TLSH | `T14D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSd:SDjxB4m5n8XlaPWi+d+a4TjxQP4/` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_020_295b8707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "295b870745b861d1e4aa9baa4a3b233a6df42deb3b2bf25ca7a59c9352d0cf6e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:01:03"
  condition:
    hash.sha256(0, filesize) == "295b870745b861d1e4aa9baa4a3b233a6df42deb3b2bf25ca7a59c9352d0cf6e"
}
```

### Sample 21: `74f25b23e5c8a366`

| Field | Value |
|---|---|
| SHA-256 | `74f25b23e5c8a366f8d4d7b3d0958ca5fc0304d82835f76d1eeba250356a3d46` |
| Family label | `unknown` |
| File name | `main_mips` |
| File type | `elf` |
| First seen | `2026-11-29 06:00:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74a7cf07a8ee3dbbb89e90cfd8a35214` |
| SHA-1 | `c7b1265470978f45047c1aee2be21748412e5107` |
| SHA-256 | `74f25b23e5c8a366f8d4d7b3d0958ca5fc0304d82835f76d1eeba250356a3d46` |
| SHA3-384 | `686ab1a7991e53a503400c88f4b8ef03f43f55cb632cd813a8d132beb8fba37e272ae832e7ef72953b7b7f09b53b0a20` |
| TLSH | `T1666617137A68EB0EC22821344CB1DA8467692C8605D79917F396F318F9F34BC996EDF1` |
| TELFHASH | `t10b9002100845540c256448785dacf60161e0a82260350458ba441e93884c827230c464` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Icl4gIUANxaJQpbu0dXSPOaFa9QtdI51G9ee9t8Keqmyh3eLuRHHEt5ED:1PpLF81i3eLuRnEjED` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_74f25b23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74f25b23e5c8a366f8d4d7b3d0958ca5fc0304d82835f76d1eeba250356a3d46"
    family = "unknown"
    file_name = "main_mips"
    file_type = "elf"
    first_seen = "2026-11-29 06:00:06"
  condition:
    hash.sha256(0, filesize) == "74f25b23e5c8a366f8d4d7b3d0958ca5fc0304d82835f76d1eeba250356a3d46"
}
```

### Sample 22: `94b4a699ba11c610`

| Field | Value |
|---|---|
| SHA-256 | `94b4a699ba11c61031bf0a806c1db852b12050058cc6f1f3e093457b01ad6af2` |
| Family label | `unknown` |
| File name | `aarch64` |
| File type | `elf` |
| First seen | `2026-11-29 05:57:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3560f547e2a1a68e361f1aece5bc2985` |
| SHA-1 | `21a885d773aa66a6587b548d03171b4550b16dfa` |
| SHA-256 | `94b4a699ba11c61031bf0a806c1db852b12050058cc6f1f3e093457b01ad6af2` |
| SHA3-384 | `1ad4445cb93ad44ec0a02a3bf1b3d9b1b5fb3de1d9694301a657d4824b6061bde7c71ecf6f592b44e8620ee920dab5cb` |
| TLSH | `T1D0466B59BC6DB463D5C976B42F3612993339BC045F82C7232A14BB3DBAF27588F12261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:5b+YrwNX1Ml9OwmS+bq29xK4WzNJFr3v+nNjMEUGE+cwuOXy5E6:5b+ywMl9OA+bqXfYIE6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_94b4a699
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94b4a699ba11c61031bf0a806c1db852b12050058cc6f1f3e093457b01ad6af2"
    family = "unknown"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-11-29 05:57:05"
  condition:
    hash.sha256(0, filesize) == "94b4a699ba11c61031bf0a806c1db852b12050058cc6f1f3e093457b01ad6af2"
}
```

### Sample 23: `a9a0edab7c352704`

| Field | Value |
|---|---|
| SHA-256 | `a9a0edab7c35270425004e22b4cd3e8b32908a770d9f52b670eb4ebcbdef7cca` |
| Family label | `unknown` |
| File name | `ppc64` |
| File type | `elf` |
| First seen | `2026-11-29 05:56:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f49ca15fb6e4bfda7512de5a7bbc851a` |
| SHA-1 | `2cd72fb49c05b02f1065c48e509be7956d38b5fd` |
| SHA-256 | `a9a0edab7c35270425004e22b4cd3e8b32908a770d9f52b670eb4ebcbdef7cca` |
| SHA3-384 | `7494008b1e7713d8bbb3120cebe5121d751191ba2b299551fc1e3513e396993a1310c71450d31d58519aa045a7cfb995` |
| TLSH | `T17F466C81FB08A12AFA4A0B324C630FB0B3616D46D2E4C92B5709F76F55B16F6594FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:qA0fUnq0/IfzxJ/pj01ETJWrNI4xnEjEX:Pq2mzxJdbqpnfX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_a9a0edab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9a0edab7c35270425004e22b4cd3e8b32908a770d9f52b670eb4ebcbdef7cca"
    family = "unknown"
    file_name = "ppc64"
    file_type = "elf"
    first_seen = "2026-11-29 05:56:07"
  condition:
    hash.sha256(0, filesize) == "a9a0edab7c35270425004e22b4cd3e8b32908a770d9f52b670eb4ebcbdef7cca"
}
```

### Sample 24: `e2e4c4473eefef22`

| Field | Value |
|---|---|
| SHA-256 | `e2e4c4473eefef224b19752e160d648cf1043dad620a7db54e47d698e3ace6aa` |
| Family label | `unknown` |
| File name | `b_armv7l` |
| File type | `elf` |
| First seen | `2026-11-29 05:56:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34c2cfe9752916d71644317ef8e193dc` |
| SHA-1 | `a3a4565f319fba9748b299be9be8e65a00513245` |
| SHA-256 | `e2e4c4473eefef224b19752e160d648cf1043dad620a7db54e47d698e3ace6aa` |
| SHA3-384 | `9065ae4f82b9afffd015f9d779889374e074f44df7efac8ef6edb914804776ce1542b0da4a0736680ad1081e5d4813b4` |
| TLSH | `T1FA561997B9924942C4E43A37B9BD81C432630EBA9BCA52576D04FE3C3EBE5D90E35314` |
| TELFHASH | `t1c3e068c6d98d23cc97d6c089425a02861eb932fd0720bbc84ecf7b8b1982945f1cd82b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ZEGaos9Xw21AvELN6Jh9sw0rWg2W6gJ5N5EB:v+w2RcJ3LthgvDEB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_e2e4c447
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2e4c4473eefef224b19752e160d648cf1043dad620a7db54e47d698e3ace6aa"
    family = "unknown"
    file_name = "b_armv7l"
    file_type = "elf"
    first_seen = "2026-11-29 05:56:04"
  condition:
    hash.sha256(0, filesize) == "e2e4c4473eefef224b19752e160d648cf1043dad620a7db54e47d698e3ace6aa"
}
```

### Sample 25: `8a08bd2fe19f49c2`

| Field | Value |
|---|---|
| SHA-256 | `8a08bd2fe19f49c2a06ab7b06343dc27fcda76421edc9f0a5678257b3a202581` |
| Family label | `unknown` |
| File name | `boot.sh` |
| File type | `sh` |
| First seen | `2026-11-29 05:28:08` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `def3e72ad81fb7a6706a308075af7fc8` |
| SHA-1 | `d2741424f8cb21644609e65b1f2450c8894ed26d` |
| SHA-256 | `8a08bd2fe19f49c2a06ab7b06343dc27fcda76421edc9f0a5678257b3a202581` |
| SHA3-384 | `e62aa4c859cd266124e3b699d28cf24ad443f27b05bd77e4faf227052dc3b9251e4081f6557f717997815f19d629b34f` |
| TLSH | `T1BA02BDA5FD2CC2B0B0E9142DA54D39942AAF187E41F8FB54726EAC9CA43C65470E4D3E` |
| SSDEEP | `192:QPMrYJ7gBNkWCiA7weX4SkOvuml9tY0tX:QBgzCi47X4SWml9y0tX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_8a08bd2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a08bd2fe19f49c2a06ab7b06343dc27fcda76421edc9f0a5678257b3a202581"
    family = "unknown"
    file_name = "boot.sh"
    file_type = "sh"
    first_seen = "2026-11-29 05:28:08"
  condition:
    hash.sha256(0, filesize) == "8a08bd2fe19f49c2a06ab7b06343dc27fcda76421edc9f0a5678257b3a202581"
}
```

### Sample 26: `826e1089e83a3802`

| Field | Value |
|---|---|
| SHA-256 | `826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10` |
| Family label | `WannaCry` |
| File name | `826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10` |
| File type | `exe` |
| First seen | `2026-11-29 05:15:30` |
| Reporter | `pawscobbler` |
| Tags | `dionaea, exe, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0523fa5d2b657f5c14fa841233bdde3` |
| SHA-1 | `ef04f274158bcce0667affad4f474b8b3ad0b431` |
| SHA-256 | `826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10` |
| SHA3-384 | `0721796ef8ed58505ded8acc1c4fe056a1fbfde7ed0fef23e953927128c94a0c027f85ef03d3dadd8bd9e384002e583e` |
| IMPHASH | `0cdadfa1098d845dd3b4cf92625b5f04` |
| TLSH | `T140363358626CA1BCF0450EB444B38E1AF7B33C5967BA4F0F9780866B0D53B9BABD4741` |
| SSDEEP | `98304:D1DqPoBhz1aRxcSUDk36SAEdhvxWa9P593R8yAVp2H:D1DqPe1Cxcxk3ZAEUadzR8yc4H` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_026_826e1089
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10"
    family = "WannaCry"
    file_name = "826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10"
    file_type = "exe"
    first_seen = "2026-11-29 05:15:30"
  condition:
    hash.sha256(0, filesize) == "826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10"
}
```

### Sample 27: `6750d98e7a91b914`

| Field | Value |
|---|---|
| SHA-256 | `6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac` |
| Family label | `WannaCry` |
| File name | `6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac` |
| File type | `exe` |
| First seen | `2026-11-29 05:15:20` |
| Reporter | `pawscobbler` |
| Tags | `dionaea, exe, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cee1397e8fdb96627c2287ad2e20c220` |
| SHA-1 | `f2ea9213b96d9fb6dbd371ea42e8970d2941496c` |
| SHA-256 | `6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac` |
| SHA3-384 | `33661a8bb57a55bf66258169a53d47347fb5cbb3a62b4d1737c1f17568f82f2b49639d911d19edf20fca09c82ee2b291` |
| IMPHASH | `0cdadfa1098d845dd3b4cf92625b5f04` |
| TLSH | `T1B836F601D2E51AA0DAF25FF7267ADB10933A6E45895BA66E1221500F0C77F0CDDE6F2C` |
| SSDEEP | `49152:jnxnAQqMSPbcBVQej/1INRx+TSqTdX1HkQo6SAAI:DVDqPoBhz1aRxcSUDk36SA` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_027_6750d98e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac"
    family = "WannaCry"
    file_name = "6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac"
    file_type = "exe"
    first_seen = "2026-11-29 05:15:20"
  condition:
    hash.sha256(0, filesize) == "6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac"
}
```

### Sample 28: `b907a8f9be45cd8d`

| Field | Value |
|---|---|
| SHA-256 | `b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560` |
| Family label | `unknown` |
| File name | `b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560` |
| File type | `elf` |
| First seen | `2026-11-29 05:08:41` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bb85ce45487ed06cc44ceb43dd87d2bd` |
| SHA-1 | `77170c117461f2b4f8b4edc015cc2289dc7e106a` |
| SHA-256 | `b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560` |
| SHA3-384 | `6d796934596dbc85dc2dcc9927185961b06ea8927c008cb3cd5dde5f025dc7d1e2ae6dc4ec9948c1e8e32505a369ff5c` |
| TLSH | `T13331CD96AFA03F3FC95EDC310065E64A17EC011E636E7FA66364D500FF066495AC399C` |
| SSDEEP | `24:9FwU25VgVNmpj2av1fJjlyo0UwGz2bmt8tReQgXYtkLgsYEQLrdS7tMPiZz9r0+b:Xj2kkVtf58o9wGz/2yX+ZdSJLDb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_b907a8f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560"
    family = "unknown"
    file_name = "b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560"
    file_type = "elf"
    first_seen = "2026-11-29 05:08:41"
  condition:
    hash.sha256(0, filesize) == "b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560"
}
```

### Sample 29: `817a6d5d043e8402`

| Field | Value |
|---|---|
| SHA-256 | `817a6d5d043e84024e02cf9918dcf53456dfe9ddae8bfa934931e312070b9164` |
| Family label | `unknown` |
| File name | `b_armv6l` |
| File type | `elf` |
| First seen | `2026-11-29 04:50:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ecb1a0b1cbe98b0099d6fda8bc5501e9` |
| SHA-1 | `ef5840d4b1e9e487ea9b8d270aee05ab6e8d667f` |
| SHA-256 | `817a6d5d043e84024e02cf9918dcf53456dfe9ddae8bfa934931e312070b9164` |
| SHA3-384 | `9245fd26b85a0564f042c7e43937764a9266adb4b71818e5fc5ecd69312d6514e94f2dacabf718a4ca290413ec1cb2bb` |
| TLSH | `T198562997B9924943C4E43A77BCBD81C432631EBA9B8652566D04FE3C3EBE1D90E35318` |
| TELFHASH | `t14ae02b89ca8c23cc13d68719428803855ebd31ee4710a6a44fdeb3270840841b0ce529` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:vdTxG1LLL5j86xNN2cRVlZLspzPUJXor4lkVfr5EO:rcL99rNZsxPHrg6EO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_817a6d5d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "817a6d5d043e84024e02cf9918dcf53456dfe9ddae8bfa934931e312070b9164"
    family = "unknown"
    file_name = "b_armv6l"
    file_type = "elf"
    first_seen = "2026-11-29 04:50:05"
  condition:
    hash.sha256(0, filesize) == "817a6d5d043e84024e02cf9918dcf53456dfe9ddae8bfa934931e312070b9164"
}
```

### Sample 30: `8414bc880c6cede4`

| Field | Value |
|---|---|
| SHA-256 | `8414bc880c6cede47f2e05e39880e96d9705b6a1ae2d61cd02b3df365cea7390` |
| Family label | `unknown` |
| File name | `b_i686` |
| File type | `elf` |
| First seen | `2026-11-29 04:35:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `345d9bf63bac506244bc3e5887e20770` |
| SHA-1 | `33093990fe433da1b5d76abf7979fed027680512` |
| SHA-256 | `8414bc880c6cede47f2e05e39880e96d9705b6a1ae2d61cd02b3df365cea7390` |
| SHA3-384 | `e32f156e1e8497c002246cb9b27d91febde50f8de8d96a78c50f9b9fedee353c22abdbbde96e814511d95065a7127480` |
| TLSH | `T13D461650FE8B14F2E9031E3144BBA26F63315D058F28DBE7EA447F29EA776911833259` |
| TELFHASH | `t1e1d2cf73059da4ec67e0440b96af7114cef6e02726f0787269f77cc09672d53aa368b4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:4Sw4ofO4K6ejlgIie9y6erb7XetNuLyj4g+dCMbtHL5UT1Y5Eh:R0OVJgOyJrGtNKyMPVMqEh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_8414bc88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8414bc880c6cede47f2e05e39880e96d9705b6a1ae2d61cd02b3df365cea7390"
    family = "unknown"
    file_name = "b_i686"
    file_type = "elf"
    first_seen = "2026-11-29 04:35:05"
  condition:
    hash.sha256(0, filesize) == "8414bc880c6cede47f2e05e39880e96d9705b6a1ae2d61cd02b3df365cea7390"
}
```

### Sample 31: `dc3d00e793b2ff03`

| Field | Value |
|---|---|
| SHA-256 | `dc3d00e793b2ff03f901ea71ab8372a37068f07d1c585cae18cf336d02b3d24c` |
| Family label | `Mirai` |
| File name | `bin.sh` |
| File type | `elf` |
| First seen | `2026-11-29 04:18:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d44cd2dfd2589ca57eabc22d77040f9b` |
| SHA-1 | `e245c785bd8183544a3130d467dbaa78f7d216fc` |
| SHA-256 | `dc3d00e793b2ff03f901ea71ab8372a37068f07d1c585cae18cf336d02b3d24c` |
| SHA3-384 | `cecedbcd3884e90c2a89024aa8833ec60493e15f4641af7ad9028fbe8f21dac7a1dee25523a1f2d74e0fca5747ef3d33` |
| TLSH | `T177B2F881AC8285628AD813BFF92D41CD3312B3B6D1CF7162DD455F18B7C994F0DA7A92` |
| SSDEEP | `768:CMn1EjZA//+1vTRfRiOC7wYqT4JqsWA3B5dE:CMn12A//SrRftY97WARk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_dc3d00e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc3d00e793b2ff03f901ea71ab8372a37068f07d1c585cae18cf336d02b3d24c"
    family = "Mirai"
    file_name = "bin.sh"
    file_type = "elf"
    first_seen = "2026-11-29 04:18:03"
  condition:
    hash.sha256(0, filesize) == "dc3d00e793b2ff03f901ea71ab8372a37068f07d1c585cae18cf336d02b3d24c"
}
```

### Sample 32: `af2c7199d579a63d`

| Field | Value |
|---|---|
| SHA-256 | `af2c7199d579a63d7df11503ac8b65826240fa4a0d8c376aeb24ff230b9f03ec` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-11-29 03:38:10` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa8816b014ca32ed9874f4b50482108f` |
| SHA-1 | `7c27c35640ac13232fdf8b30fe33321adf84f519` |
| SHA-256 | `af2c7199d579a63d7df11503ac8b65826240fa4a0d8c376aeb24ff230b9f03ec` |
| SHA3-384 | `f8404e6e2e1869f032cbc2fd329007705d992a3b58460d4400177f7355512d244f91aba5940033f09df1460cb44950c3` |
| TLSH | `T13DF08B9BF47CEF31F509143C3A893544C94228AB48112D54B496A8483F3D819F06AA66` |
| SSDEEP | `12:kSM/+FFVkYudnwFxSVXa0Jvil1V8Inupw5NtX:kWF1SwFwVUl1VRuaNZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_af2c7199
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af2c7199d579a63d7df11503ac8b65826240fa4a0d8c376aeb24ff230b9f03ec"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-11-29 03:38:10"
  condition:
    hash.sha256(0, filesize) == "af2c7199d579a63d7df11503ac8b65826240fa4a0d8c376aeb24ff230b9f03ec"
}
```

### Sample 33: `fb0be85cb7a4779b`

| Field | Value |
|---|---|
| SHA-256 | `fb0be85cb7a4779b8cadbf8f826848895cf0475e8af5d1481695350eb9b52397` |
| Family label | `unknown` |
| File name | `국세환급금지급통지서.lnk` |
| File type | `lnk` |
| First seen | `2026-11-29 03:33:36` |
| Reporter | `Daydream` |
| Tags | `APT43, DPRK, Kimsuky, lnk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00b700fe61a066e848e6bf712e86d28e` |
| SHA-1 | `1ba6bdd8bb8fd688f924c89a156f4be6a7de44f5` |
| SHA-256 | `fb0be85cb7a4779b8cadbf8f826848895cf0475e8af5d1481695350eb9b52397` |
| SHA3-384 | `91f8b84f591006576b2499fa01b126337307a26ad7027fdd0cfd73ac3c18744142f7214c6c0bb9c6c2b06faf5ed06f47` |
| TLSH | `T102F1793D588E023FDBF5EB76C0A5914EF551AE733502AD0FA8DB0786481A642B9C931E` |
| SSDEEP | `192:8QKTLwCdWZbYK/BtNIPT9lyTmn612GJUk+9hy+aG7:5KTzG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `lnk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_fb0be85c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb0be85cb7a4779b8cadbf8f826848895cf0475e8af5d1481695350eb9b52397"
    family = "unknown"
    file_name = "국세환급금지급통지서.lnk"
    file_type = "lnk"
    first_seen = "2026-11-29 03:33:36"
  condition:
    hash.sha256(0, filesize) == "fb0be85cb7a4779b8cadbf8f826848895cf0475e8af5d1481695350eb9b52397"
}
```

### Sample 34: `89835a534b209623`

| Field | Value |
|---|---|
| SHA-256 | `89835a534b2096234933f9aba56e5a54f6ed8b436fe5bc4b568de05c25670c0d` |
| Family label | `unknown` |
| File name | `89835a534b209623.bin` |
| File type | `elf` |
| First seen | `2026-11-29 03:31:37` |
| Reporter | `anonymous` |
| Tags | `arm, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bee0feed88194ef9d51a4609ef62f0c3` |
| SHA-1 | `21515fd17d5a296117331f399e3a2c44d13f666c` |
| SHA-256 | `89835a534b2096234933f9aba56e5a54f6ed8b436fe5bc4b568de05c25670c0d` |
| SHA3-384 | `acc90bf30d9aa6f12f1985e543b2266569b125e3f1ef7b99b54e905efe6bd41f38f05e4cdf58e9641b30ea4a79bc025b` |
| TLSH | `T175E295A9FD81D623C5E868BAED6B42CC33474368E2EF3542CC155A3482CE7594F36E46` |
| TELFHASH | `t1f3a00252ac462accb19740100824591452fa6e9d0410b6058f0c779f1101d72608d011` |
| SSDEEP | `768:h6XNWotqBPC1/byHu+86Z085l/FOL+8wimqkhS5Uk:h6d9gPieO+86a855FOL+87mqHh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_89835a53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89835a534b2096234933f9aba56e5a54f6ed8b436fe5bc4b568de05c25670c0d"
    family = "unknown"
    file_name = "89835a534b209623.bin"
    file_type = "elf"
    first_seen = "2026-11-29 03:31:37"
  condition:
    hash.sha256(0, filesize) == "89835a534b2096234933f9aba56e5a54f6ed8b436fe5bc4b568de05c25670c0d"
}
```

### Sample 35: `5ecb725d2556d51f`

| Field | Value |
|---|---|
| SHA-256 | `5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0` |
| Family label | `unknown` |
| File name | `5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0.exe` |
| File type | `exe` |
| First seen | `2026-11-29 03:14:04` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e700717af94bca5cebe7a50713211fe5` |
| SHA-1 | `161b1e5063e6a6511cab206b9f88e2b00544f4b1` |
| SHA-256 | `5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0` |
| SHA3-384 | `f48d59e1ce1d4a86abb849d54fc903b9680b815ecf48fd3da26aceb2d3d9d43003b88b2a2c364fc5c4020d718bd1011c` |
| IMPHASH | `a57fb3da6c2c5925f8eeaa6172931a55` |
| TLSH | `T13A150216FB9582DDC527C5748722453AF9A57C1717609EFB2BC42A1A0F3BAE18F39B00` |
| SSDEEP | `12288:UmWRwbsFhat1yBZV9xpo5RBfsaNrPb2ywSjKkig8gzBlQBH33cP+YczVhdM5lHZE:n6wgxvUxsapj2ANzAd3XVz8ZHk` |
| ICON-DHASH | `6866696969692004` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_5ecb725d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0"
    family = "unknown"
    file_name = "5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0.exe"
    file_type = "exe"
    first_seen = "2026-11-29 03:14:04"
  condition:
    hash.sha256(0, filesize) == "5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0"
}
```

### Sample 36: `e834bba95d475f06`

| Field | Value |
|---|---|
| SHA-256 | `e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7` |
| Family label | `Prometei` |
| File name | `e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7` |
| File type | `elf` |
| First seen | `2026-11-29 03:09:40` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, Prometei, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51e5f6e242058abf5a33e986eef5e39b` |
| SHA-1 | `8635fbb98dee2ad217710dc64f496815abc24968` |
| SHA-256 | `e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7` |
| SHA3-384 | `dfefe8f9bd8d976017792b04bcd1531cb987ffb41b6f346b065eb0de50c99d5ae67c7a4470652134c0f94f996ccd1fe7` |
| TLSH | `T1AB556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSL:SDjxB4m5n8XlaPWi+d+a4TjxQP4R` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_036_e834bba9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7"
    family = "Prometei"
    file_name = "e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7"
    file_type = "elf"
    first_seen = "2026-11-29 03:09:40"
  condition:
    hash.sha256(0, filesize) == "e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7"
}
```

### Sample 37: `3c2b33e46944de1c`

| Field | Value |
|---|---|
| SHA-256 | `3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7` |
| Family label | `unknown` |
| File name | `lnx_relay.upx` |
| File type | `elf` |
| First seen | `2026-11-29 03:09:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dd03362172e831c3d84020bb0f2796ed` |
| SHA-1 | `2f98fdd4feff054dc338eaaeee00c2af33232edf` |
| SHA-256 | `3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7` |
| SHA3-384 | `809802aadcfff51841f440235982e6c0eeee5c51810728410799b3fd1ff5cc3fc62bd8d803217d4a65d590b04f26051d` |
| TLSH | `T170E64B07F8A545E8C0AEC6758AB7A563BB317C8E5E3023671F50F6243F33B6069A9744` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:plb/KVr+b4DChtLCgNOnqewGR/+VAsyCEEjuJNEkd11jpQqoEu:PTwr+EDetGgNuqej/3syCE5J5PpQqBu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_3c2b33e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7"
    family = "unknown"
    file_name = "lnx_relay.upx"
    file_type = "elf"
    first_seen = "2026-11-29 03:09:21"
  condition:
    hash.sha256(0, filesize) == "3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7"
}
```

### Sample 38: `c8394df92710328d`

| Field | Value |
|---|---|
| SHA-256 | `c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156` |
| Family label | `unknown` |
| File name | `lnx_relay.upx` |
| File type | `elf` |
| First seen | `2026-11-29 03:08:25` |
| Reporter | `Daydream` |
| Tags | `elf, Garble, Linux, mTLS, Sliver, UPX` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `80c22a3f895d92d1449cd74ae46e5f39` |
| SHA-1 | `e816f9e8ac53e5007bca5aa6fb90f716220f9731` |
| SHA-256 | `c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156` |
| SHA3-384 | `4a8fcfc2135ff82c66d451d2a4093ef90d80d4cc0f4a480addf52419b824d12cd35dd91a42f365169f091bca99b71b6e` |
| TLSH | `T1B24633F4211AD2F7A40283F90B1875DB709794B33B580E627F98C835537E5DBAA72E48` |
| SSDEEP | `98304:O2GphdjqIm2W8bjW/wFfZ/kgStoU+ngRHw40cWZReKHEhXJ2ouXrYfdyfC5Ee:FG7dFBWEjWO/kJKUnqcWZ4XDIUcCSe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_c8394df9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156"
    family = "unknown"
    file_name = "lnx_relay.upx"
    file_type = "elf"
    first_seen = "2026-11-29 03:08:25"
  condition:
    hash.sha256(0, filesize) == "c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156"
}
```

### Sample 39: `fa0e3636d7bdbfd0`

| Field | Value |
|---|---|
| SHA-256 | `fa0e3636d7bdbfd015954d6abe27aec3bf76afe6c410dc0bd66903aef5ad2a27` |
| Family label | `unknown` |
| File name | `840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b` |
| File type | `exe` |
| First seen | `2026-11-29 02:55:20` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `66c456d0b6392c9ca02e1eb54ad7b3b4` |
| SHA-1 | `4866bda5dcf6f296a7be945999ce4b5bdbaac130` |
| SHA-256 | `fa0e3636d7bdbfd015954d6abe27aec3bf76afe6c410dc0bd66903aef5ad2a27` |
| SHA3-384 | `05136917ec1dbccde1ac11558f1cdcf3490d516f8b90e5bb38419bf2bebd692bd5af007c998a674b10f0f037813a8a92` |
| IMPHASH | `d9210cd966b2e5956644b71b6805e8d7` |
| TLSH | `T14374DF63F6B8F14EE88297324B57CB0287A53FA58842E09E79B4230F28756544F74F76` |
| SSDEEP | `6144:7+LQwhNI65MY5wH2l3D5YolYvRjf6yl/5JTFw1iKzHk2oGbksEb5iFer:7MQwA65YHWDeXvRjf6YnyixGbk1o+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_fa0e3636
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa0e3636d7bdbfd015954d6abe27aec3bf76afe6c410dc0bd66903aef5ad2a27"
    family = "unknown"
    file_name = "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
    file_type = "exe"
    first_seen = "2026-11-29 02:55:20"
  condition:
    hash.sha256(0, filesize) == "fa0e3636d7bdbfd015954d6abe27aec3bf76afe6c410dc0bd66903aef5ad2a27"
}
```

### Sample 40: `a17d708693fc13d9`

| Field | Value |
|---|---|
| SHA-256 | `a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873` |
| Family label | `Prometei` |
| File name | `a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873` |
| File type | `elf` |
| First seen | `2026-11-29 02:54:40` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, Prometei, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aada794b43acdbcf1ae173dd4d573d63` |
| SHA-1 | `3f62e5e3192b906b119a9899d0c7b20e5ce12739` |
| SHA-256 | `a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873` |
| SHA3-384 | `3cfac67e2530d2f3c2aee31cf11cb0aba9bc05eefb8401a01545b72ab4033e1a0e902e970b68f69b276f46e8604c9f49` |
| TLSH | `T1E09423FA5B8EF3FB49127F7027A0980181A47470F99D675986CBFDDA0FA52639CC4118` |
| SSDEEP | `12288:4a6aYYIX2dWVxeJAaLYxAOfUhjXb44UfhlBeLK:V+2WejYxUxsF` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_040_a17d7086
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873"
    family = "Prometei"
    file_name = "a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873"
    file_type = "elf"
    first_seen = "2026-11-29 02:54:40"
  condition:
    hash.sha256(0, filesize) == "a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873"
}
```

### Sample 41: `840f20baae021c2a`

| Field | Value |
|---|---|
| SHA-256 | `840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b` |
| Family label | `unknown` |
| File name | `840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b` |
| File type | `exe` |
| First seen | `2026-11-29 02:54:29` |
| Reporter | `spydisec` |
| Tags | `cowrie, exe, honeypot, i386, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b930ea5d7230223730c283c0e9255cd6` |
| SHA-1 | `929152eda21dc0d3f359c396b2fe8baf5588825f` |
| SHA-256 | `840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b` |
| SHA3-384 | `e56c7d352a5900ca4bd9da55990c81f2da7576fd4264f88b0db72220cd6be55ea76cde046c758675f09745662b55ddf6` |
| IMPHASH | `f418afe0379776397753ae40798cc2e3` |
| TLSH | `T16534F13628B82F04D4637335B1071F3196F59B1F3B7A129EEAFE47B5B1A4A0119630DA` |
| SSDEEP | `6144:VMooVQnnOBccnskYPmTpUxrr1XRA7WHxWoN+J0EafCUSYibN6WGb:OQnO/s1mTpG5bUo4bafVibve` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_840f20ba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
    family = "unknown"
    file_name = "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
    file_type = "exe"
    first_seen = "2026-11-29 02:54:29"
  condition:
    hash.sha256(0, filesize) == "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
}
```

### Sample 42: `29373dd90175724b`

| Field | Value |
|---|---|
| SHA-256 | `29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9` |
| Family label | `VShell` |
| File name | `29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:44:02` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0829216638f26081d3abb23aa3211a42` |
| SHA-1 | `1e217594293adfdb30394a8d703dd572f30bf35f` |
| SHA-256 | `29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9` |
| SHA3-384 | `1065f50bb92a427eb14fd02a4ff409f3ef4b75298be9ea1ecd6ebca95d08297b7037628b284b8886359201918491252d` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T12D716198F3135EF1E42C86F940D3A624C059ABBCC250BF4D5F60381D3C214BA255EF96` |
| SSDEEP | `48:6Icwm0zt2WdJ8zrD7TLjpSpc1ZsSYr8XxhxhwcRaK:4jSt/SNSYp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_042_29373dd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9"
    family = "VShell"
    file_name = "29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:44:02"
  condition:
    hash.sha256(0, filesize) == "29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9"
}
```

### Sample 43: `423a86e8071d572e`

| Field | Value |
|---|---|
| SHA-256 | `423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4` |
| Family label | `Snowlight` |
| File name | `423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:43:58` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `65c8983f80cb7f4fa7470b799952fcbf` |
| SHA-1 | `6b0528b2334f65ebea451bf6914d4d97b18fe5b1` |
| SHA-256 | `423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4` |
| SHA3-384 | `e0aef548546f2be0bcfe5eec1049bcc138952907e830651bc82807de8c277a466d7dd76133150b76cf6a1fc6c9cdf625` |
| TLSH | `T17B123047A2D0CE3FC8D95338446B122472B794BEDF629713064925B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6dH5ML09V1J9G8Ymc+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHaZMWT1Ym9hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_043_423a86e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4"
    family = "Snowlight"
    file_name = "423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:43:58"
  condition:
    hash.sha256(0, filesize) == "423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4"
}
```

### Sample 44: `5f988117f1da6c4d`

| Field | Value |
|---|---|
| SHA-256 | `5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c` |
| Family label | `unknown` |
| File name | `5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:43:53` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1b399e2c294faa42525021964226129e` |
| SHA-1 | `f1fad766847a7193e6b821e6c7ee03b8acd15b9f` |
| SHA-256 | `5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c` |
| SHA3-384 | `af86889c5dedb2424e8824ed315ea8b76a200300b5c4f89ad6dac16a7a9c02c3781f67144b104406b0dc072bd2415605` |
| TLSH | `T1E6E12382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsQLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvdg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_5f988117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c"
    family = "unknown"
    file_name = "5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:43:53"
  condition:
    hash.sha256(0, filesize) == "5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c"
}
```

### Sample 45: `1a45aac95ed13dfd`

| Field | Value |
|---|---|
| SHA-256 | `1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5` |
| Family label | `Mirai` |
| File name | `1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:41:26` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d467a1bf76652660c1f0f52a192a1a6d` |
| SHA-1 | `b2f564d88141949b2a9499ccd73ca4d7b57692cc` |
| SHA-256 | `1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5` |
| SHA3-384 | `13191e6c34ead5942c09ec8576f96d8882b17253152f8db967228cb798e9614dcba15095835802c14c5affd8a2122b25` |
| TLSH | `T187126147A2D1CE7FC8E813384467122472BBD47ADFA29713050C64B66E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5clTTej6TNJ9VINddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WT8TTfTpVodfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_1a45aac9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5"
    family = "Mirai"
    file_name = "1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:26"
  condition:
    hash.sha256(0, filesize) == "1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5"
}
```

### Sample 46: `dc6fe183b5e64fbc`

| Field | Value |
|---|---|
| SHA-256 | `dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5` |
| Family label | `Mirai` |
| File name | `dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:41:21` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc7ed6e3762deb3c13e49074913c5470` |
| SHA-1 | `bdd7910763b2558434f15ea807b7cac1c2a0308d` |
| SHA-256 | `dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5` |
| SHA3-384 | `f13e5527582101600f522a4681db0a9095a2d76584f938ea8db63ed34e5b8bb1e1e3e816263ced8ddd89b0f80cfdccbb` |
| TLSH | `T1F8124047A2D1CE7BC8E813384467122472BBD47ADFA29713050C65B66E923D81E69F8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5jlTTej6TNJ9VWNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTjTTfTpVqdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_dc6fe183
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5"
    family = "Mirai"
    file_name = "dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:21"
  condition:
    hash.sha256(0, filesize) == "dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5"
}
```

### Sample 47: `b5087ebc6dad099f`

| Field | Value |
|---|---|
| SHA-256 | `b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71` |
| Family label | `Snowlight` |
| File name | `b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:41:15` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9bfcebfaacefd1e692f4df5cf309292` |
| SHA-1 | `f6b08c7952f9a63eb1755103f56b917f5075d807` |
| SHA-256 | `b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71` |
| SHA3-384 | `e1ae92c9b8f68efdbc4112bd62cd69323909f282e36867122cb38bc23e282bd4d9d47f3878566eca02ec9ed6daa399a8` |
| TLSH | `T199E17217E2E2CD32D8D4137E45930A1A227DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw38JheuhiA5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbMJhAWZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_047_b5087ebc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71"
    family = "Snowlight"
    file_name = "b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:15"
  condition:
    hash.sha256(0, filesize) == "b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71"
}
```

### Sample 48: `787d187e8ad140f3`

| Field | Value |
|---|---|
| SHA-256 | `787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e` |
| Family label | `Snowlight` |
| File name | `787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:41:11` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d74a788122dd87b97151278fb8cfdde` |
| SHA-1 | `37ec7154af3c92b8c0a9a70c5aaeedbcd1001d32` |
| SHA-256 | `787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e` |
| SHA3-384 | `f575262627c2396e0aff1ea1f3ee141f745abbd071e1b5cda752b27dabe2dfe2e39088f9dd52946544b16b9ccf932634` |
| TLSH | `T10BE16207E2D5CE72D8CD133846935749213AC86EAB83AF03650C599AEE43BDC7A63752` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccF+146gwz7cSym4S2ofahbpZiQ:fsue7cdJLFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_048_787d187e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e"
    family = "Snowlight"
    file_name = "787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:11"
  condition:
    hash.sha256(0, filesize) == "787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e"
}
```

### Sample 49: `09f987672d51b012`

| Field | Value |
|---|---|
| SHA-256 | `09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a` |
| Family label | `Snowlight` |
| File name | `09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:40:11` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aeeb78f02b795d170050448e87e89819` |
| SHA-1 | `a921bf4586372b07058a3019513245bda3444eb9` |
| SHA-256 | `09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a` |
| SHA3-384 | `057835f0627c52b19992c9c7677c61f1d713320b16fbfc409d7506f19624b108efeabb194443e05f9902a8dc810d49cb` |
| TLSH | `T1AEE18217E2E2CD32D8D0137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3PJheuhiM5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb/JhASZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_049_09f98767
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a"
    family = "Snowlight"
    file_name = "09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:40:11"
  condition:
    hash.sha256(0, filesize) == "09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a"
}
```

### Sample 50: `27d548cf66c185bd`

| Field | Value |
|---|---|
| SHA-256 | `27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9` |
| Family label | `unknown` |
| File name | `27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:39:09` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3045b59348711de24f04d67cfd0800f3` |
| SHA-1 | `9878fcb1c1d6def0f2c500a420eeb4ce81980775` |
| SHA-256 | `27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9` |
| SHA3-384 | `d6021f962699218e25f4e07aba47aa9dfc20f0c9e23df8f35756595a7e653a7be30ef8d20f76a36172a60b0b2d3c8f0a` |
| TLSH | `T19EE13482BDD6CE3BCCA9627A1673C6203372C551AB435B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsILmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv1g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_27d548cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9"
    family = "unknown"
    file_name = "27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:39:09"
  condition:
    hash.sha256(0, filesize) == "27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9"
}
```

### Sample 51: `a968a22fa225637a`

| Field | Value |
|---|---|
| SHA-256 | `a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96` |
| Family label | `Mirai` |
| File name | `a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:39:05` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3251c78231f8bc0abb1efd5ff647d5bb` |
| SHA-1 | `aa6f48deb8d954a4c9663da557529a4a8dd4b619` |
| SHA-256 | `a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96` |
| SHA3-384 | `ff06e63fdb73c5fd00d301d4414b6274acd691914e381787c2407a58ff89749245272bfb50478f8febf8b83d640b7e19` |
| TLSH | `T1A2E16207E2D5CD72D8CD133846931749213AD86EAB83EF03650C199AEE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFS146pwz7cSym4S2ofahbpZiQ:fsue7c9JyFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_a968a22f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96"
    family = "Mirai"
    file_name = "a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:39:05"
  condition:
    hash.sha256(0, filesize) == "a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96"
}
```

### Sample 52: `5fe9d0b365e6e5ad`

| Field | Value |
|---|---|
| SHA-256 | `5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e` |
| Family label | `Mirai` |
| File name | `5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:38:59` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8805f87e0298cfebd6e2d86b626d0a77` |
| SHA-1 | `9f5010db662fffcf6dc576ed4efb828f169d96d6` |
| SHA-256 | `5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e` |
| SHA3-384 | `616f53b2c0913bbf5b2c08ff8a0f1bcfc72aa1a12c00e52d3bfcc36b12bb30adc20c9052b7b5c56a69e1189eee18aedb` |
| TLSH | `T1A2E15207E2D5CD72D8CD133847935749213AC86EAB83EF03650C59A9EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFjd1461cwz7cSym4S2ofahbpZiQ:fsue7cIJtFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_5fe9d0b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e"
    family = "Mirai"
    file_name = "5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:38:59"
  condition:
    hash.sha256(0, filesize) == "5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e"
}
```

### Sample 53: `a6fb570f78ecb2af`

| Field | Value |
|---|---|
| SHA-256 | `a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643` |
| Family label | `Snowlight` |
| File name | `a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:38:54` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c73c220ce752736964647b09b0397a43` |
| SHA-1 | `36102f4cc84718d5510fbbfdbdb13bb85601dbbb` |
| SHA-256 | `a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643` |
| SHA3-384 | `280709755de9c084684f41869465bc8a11b39c85014d7a200352dbabd86c516ffe4591af3f40b0d5a6f7fdb5d8f09711` |
| TLSH | `T18B124047A2D0CE3FC8D953384467122472B794BEDF629713064815B53F427E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ym8+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmdhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_053_a6fb570f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643"
    family = "Snowlight"
    file_name = "a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:38:54"
  condition:
    hash.sha256(0, filesize) == "a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643"
}
```

### Sample 54: `4446cd066ec797d9`

| Field | Value |
|---|---|
| SHA-256 | `4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1` |
| Family label | `Mirai` |
| File name | `4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:36:36` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13d124205a4d442b5e4740694468dae8` |
| SHA-1 | `0a0b4b34ad057d117cba7483b1f7803538be4130` |
| SHA-256 | `4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1` |
| SHA3-384 | `d3c4122711d77492be83f1effb9e399562c07c6ecfde636b64c02f83a57c5f29123f7b1c9ea2b4f8479a675ae0e93c53` |
| TLSH | `T1D7125147A2D1CE7FC8E813384457122472BBD47ADFA29713050C65B66E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5/PlTTej6TNJ9VCZNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTN9TTfTpVCBdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_4446cd06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1"
    family = "Mirai"
    file_name = "4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:36:36"
  condition:
    hash.sha256(0, filesize) == "4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1"
}
```

### Sample 55: `34385bc6ed8b1bb9`

| Field | Value |
|---|---|
| SHA-256 | `34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f` |
| Family label | `Mirai` |
| File name | `34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:36:31` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6cae2f6ed06500c0265a78c78c94c30e` |
| SHA-1 | `2cdf19e6c10083e36c46e4beb5c936d116c66fc8` |
| SHA-256 | `34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f` |
| SHA3-384 | `a31b99f8d1de6326f1d0d59c214a50a388bb8136dc52170899b44ba34b3a96832e59f78f360ea94ab7ffcfc4f406310f` |
| TLSH | `T157F14356BAEBCD73CCAD233907678B14337588D2AB42AB13510C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8Dt3WC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7L4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_34385bc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f"
    family = "Mirai"
    file_name = "34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:36:31"
  condition:
    hash.sha256(0, filesize) == "34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f"
}
```

### Sample 56: `8c098c6c2535dff9`

| Field | Value |
|---|---|
| SHA-256 | `8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec` |
| Family label | `Mirai` |
| File name | `8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:36:15` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7eeef1a0605e280ed5c340fae1773c9c` |
| SHA-1 | `517eb2ba38ef56df92bf90707db9c85a52b21c1f` |
| SHA-256 | `8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec` |
| SHA3-384 | `1c26565ba6383c8434517bb523b7dd0fabc2c49f43d633c90089ce6360cf81ccd5e4a46af4b6ece50d29f3c126313870` |
| TLSH | `T146124147A2D1CE7FC8E813384457122472BBD47ADFA29713060C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5AlTTej6TNJ9VrNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTcTTfTpVvdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_8c098c6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec"
    family = "Mirai"
    file_name = "8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:36:15"
  condition:
    hash.sha256(0, filesize) == "8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec"
}
```

### Sample 57: `617a5ccc00a6747c`

| Field | Value |
|---|---|
| SHA-256 | `617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7` |
| Family label | `unknown` |
| File name | `617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:36:10` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33251b19b06c9f797f284aa7f0e186e2` |
| SHA-1 | `f8aa366c7b37fb7bb347c09a2db3fbc4b5e62281` |
| SHA-256 | `617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7` |
| SHA3-384 | `f7ea479a8fd146469f2a0e045337cff762b9deeb1cb968443f77d38ec0c9e3b362dcdc9bea3155446eef93bcc5504bf5` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T11E91A5C5F75BE6B2EC1C17F500A379A4C4682E18927C9B564FE16F1C3C111AA3C3EA52` |
| SSDEEP | `48:6I7lwe7j2jM08SwJdSR1Ig9TPe1YpV1ZsSZIXxhxhwcRaK:Pl1N096q1Ig9T2Enwp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_617a5ccc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7"
    family = "unknown"
    file_name = "617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:36:10"
  condition:
    hash.sha256(0, filesize) == "617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7"
}
```

### Sample 58: `9cecc7c79946db36`

| Field | Value |
|---|---|
| SHA-256 | `9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8` |
| Family label | `RemusStealer` |
| File name | `9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:34:03` |
| Reporter | `Tuxxin` |
| Tags | `exe, RemusStealer, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `acf80141dff81cfe7c3ec5de2a45834a` |
| SHA-1 | `3bc8ac18b36d038fc68164c6bd8522729640dbfe` |
| SHA-256 | `9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8` |
| SHA3-384 | `5756fd318002dbd2cb8c3ada7ef907798786e8457ce0f35b06621bb32de063f008f4bca7ffce377cd56d23266d7e3ba2` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T1B3660743766441F0D5998F38C66E9253E729BC8CD73873570E60AA301F6A7C27EB970A` |
| SSDEEP | `49152:YZuPlP/vnUBB4ZQ0X2/+1+/r3b/qvda5F9S6xpwon8TnG3TKukp1gaLYMLdHG:YE1/MBDjjLEOR` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_058_9cecc7c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8"
    family = "RemusStealer"
    file_name = "9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:34:03"
  condition:
    hash.sha256(0, filesize) == "9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8"
}
```

### Sample 59: `14c8dafc5f3ad04f`

| Field | Value |
|---|---|
| SHA-256 | `14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db` |
| Family label | `unknown` |
| File name | `14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:33:55` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f0abcd985f8a4878439ed4dfa0683b13` |
| SHA-1 | `7d1ba2111ef6b338cba57cd4cc3742b7e1902393` |
| SHA-256 | `14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db` |
| SHA3-384 | `62d1d22a711340c19a26e499184ad8f9a7732ebe63c003893ac3e61a981772c79623b0ce07a7f5689688afff986af23b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T19A55B541B6004A26C96D72BAC3A7194207F21CE71B71E29AAFDA76D115B2B477C0F3C7` |
| SSDEEP | `24576:F2CuZ/WiIxmuWjMUwAeJHpq3E1fyvDHXG4U3lyf6r+slduhyfAk8UKcdu:F2CuZ/WiIxmuWjMUwAeJHpq3E1fSDHXn` |
| ICON-DHASH | `70f4a4f4d2ece471` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_14c8dafc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db"
    family = "unknown"
    file_name = "14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:33:55"
  condition:
    hash.sha256(0, filesize) == "14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db"
}
```

### Sample 60: `8e27e8b23148d2c2`

| Field | Value |
|---|---|
| SHA-256 | `8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f` |
| Family label | `Mirai` |
| File name | `8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:31:04` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6ba46414b346982f16313b2be7e0f99f` |
| SHA-1 | `9ba71adb2b398a206cae0ae9f86a577036319696` |
| SHA-256 | `8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f` |
| SHA3-384 | `2bcb019f49b51cfe30baa8f357aecd475cf406cf0e67555cb09b9bb60f1eaf08f65cb0dd2d7fc368bf42db54b4d47332` |
| TLSH | `T1ECF13356BAEBCD73CCAD233907678714337588D2AB42AB13511C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtoWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7E4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_8e27e8b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f"
    family = "Mirai"
    file_name = "8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:31:04"
  condition:
    hash.sha256(0, filesize) == "8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f"
}
```

### Sample 61: `298fbd37bd095c2f`

| Field | Value |
|---|---|
| SHA-256 | `298fbd37bd095c2fb15cf2eb742be22ba2679027f692e8bf25e392273844259c` |
| Family label | `unknown` |
| File name | `sshd` |
| File type | `elf` |
| First seen | `2026-11-29 02:28:23` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b1752da33a5b7d31521c27c75332929` |
| SHA-1 | `0eb93b6be3f3f85bcc36236952da97a35efd10f2` |
| SHA-256 | `298fbd37bd095c2fb15cf2eb742be22ba2679027f692e8bf25e392273844259c` |
| SHA3-384 | `57a50219417abac41fcc85b2f383d48a077a8fcf0d4adbea996dffb44945fa7a38f4c0dff7b2ddaec9d10b4a3e5bf202` |
| TLSH | `T1EF261933A59154E4C2EED574C6256213BEE0389B273423DB7BD0A6E11B76FE49A78330` |
| SSDEEP | `49152:c8nxDgC7g9rb/TBvO90dL3BmAFd4A64nsfJ7QQzjFHWkMNRCdQqzB0dSyG2VjMQh:cqYUQuVDt0TZE+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_298fbd37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "298fbd37bd095c2fb15cf2eb742be22ba2679027f692e8bf25e392273844259c"
    family = "unknown"
    file_name = "sshd"
    file_type = "elf"
    first_seen = "2026-11-29 02:28:23"
  condition:
    hash.sha256(0, filesize) == "298fbd37bd095c2fb15cf2eb742be22ba2679027f692e8bf25e392273844259c"
}
```

### Sample 62: `bd2199a1e140c209`

| Field | Value |
|---|---|
| SHA-256 | `bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d` |
| Family label | `unknown` |
| File name | `bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:21:06` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8d87a92c0b3210d7a90b17955d22ad4` |
| SHA-1 | `77304c705f46d0c22396b3336b6af4d849b1b253` |
| SHA-256 | `bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d` |
| SHA3-384 | `8dda14103a25e4eac370bf0c6807c542e0bc0dfe7fb812f216b57b0017f2fb44c912db46cbb4a079349279ddbe5833f8` |
| TLSH | `T1E2E12382BED6CE3BCCE9627A1673C6203372C551AB439B17210C48753D83AAC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsXLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvKg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_bd2199a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d"
    family = "unknown"
    file_name = "bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:21:06"
  condition:
    hash.sha256(0, filesize) == "bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d"
}
```

### Sample 63: `0ff8cb5278bc3ff9`

| Field | Value |
|---|---|
| SHA-256 | `0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434` |
| Family label | `Snowlight` |
| File name | `0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:20:01` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f87c67c58456b9a3e14f3d4a744be0c3` |
| SHA-1 | `f64947448eec2f690fc4d1eba139f5a346d3ac9c` |
| SHA-256 | `0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434` |
| SHA3-384 | `2e7a2a0ccaccafec03cac173a60deb5a35b67edd55f3d465c28492b04e9f54e1ec552c35b1be9b2bce865f4e68ec033b` |
| TLSH | `T131E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3sOJheuhiF5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb8OJhAjZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_063_0ff8cb52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434"
    family = "Snowlight"
    file_name = "0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:20:01"
  condition:
    hash.sha256(0, filesize) == "0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434"
}
```

### Sample 64: `a6429f83506a16b2`

| Field | Value |
|---|---|
| SHA-256 | `a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46` |
| Family label | `Snowlight` |
| File name | `a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:19:05` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d3dbae1921f424d8096b3524d34eb5a` |
| SHA-1 | `81ea509f267ab78c990cda2f63b47f19b7bfc829` |
| SHA-256 | `a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46` |
| SHA3-384 | `4b05fd04fe48036e5ac5d97dd3bf9e8052e7c0cc03f5a1e3ff760d01dfd8aebb28ca267b1dca6a94ba8f16392fb2f65a` |
| TLSH | `T1B3123047A2D0CE3FC8D953384467122472B794BEDF629713064925B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6dH5ML09V1J9G8YmN+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHaZMWT1YmghrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_064_a6429f83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46"
    family = "Snowlight"
    file_name = "a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:19:05"
  condition:
    hash.sha256(0, filesize) == "a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46"
}
```

### Sample 65: `a8a0d9ed3bf9c305`

| Field | Value |
|---|---|
| SHA-256 | `a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8` |
| Family label | `Snowlight` |
| File name | `a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:16:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9835d6f90d9a78e30a924ca587581b5d` |
| SHA-1 | `0f49f30bc5bc2a1f4899847510516cbf6681b0b1` |
| SHA-256 | `a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8` |
| SHA3-384 | `844078da89fb5d6782d6384d04c83139aa2fd2269af51e9518527d748b726a229ebd71a66424f88e56ecdc8bd5665b46` |
| TLSH | `T198E15207E2D5CD72D8CD133846931649213AC86EAA83AF03650C5999EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccF91461wz7cSym4S2ofahbpZiQ:fsue7c8JuFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_065_a8a0d9ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8"
    family = "Snowlight"
    file_name = "a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:16:08"
  condition:
    hash.sha256(0, filesize) == "a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8"
}
```

### Sample 66: `c2a52eadb76066a5`

| Field | Value |
|---|---|
| SHA-256 | `c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79` |
| Family label | `Snowlight` |
| File name | `c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:16:04` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7d3604064219e059f378b860474b5b5` |
| SHA-1 | `b0f1f0c1c9106356b75567e1e71ab3f35a8a6586` |
| SHA-256 | `c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79` |
| SHA3-384 | `9e642b5a0b4198c767658108d7452808a48f45ec058a6cf3293722509c2fa9b172730b4cca9a9ed0e702566ad5800aaa` |
| TLSH | `T1D8E17117E2E2CD32D8D4137E45930A1A227DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw38Jheuhir5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbMJhAdZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_066_c2a52ead
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79"
    family = "Snowlight"
    file_name = "c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:16:04"
  condition:
    hash.sha256(0, filesize) == "c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79"
}
```

### Sample 67: `e481b9845296b16b`

| Field | Value |
|---|---|
| SHA-256 | `e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5` |
| Family label | `Mirai` |
| File name | `e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:14:04` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17eb4b4e4ceb3e981417c107b6ecb2fa` |
| SHA-1 | `4b753b635bb0597fc9d023d012be2cda6f9a84f9` |
| SHA-256 | `e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5` |
| SHA3-384 | `6c584294a55d79f7d4eb51347d0b8ccb48244df6e080eca029825181aeef07820a020088a7a4efae068779650d4bb342` |
| TLSH | `T111125147A2D1CE7FC8E813384457122472BBD47ADFA29713050C65B66E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5jlTTej6TNJ9VTNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTjTTfTpV3dfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_e481b984
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5"
    family = "Mirai"
    file_name = "e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:14:04"
  condition:
    hash.sha256(0, filesize) == "e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5"
}
```

### Sample 68: `13426f6341520b0c`

| Field | Value |
|---|---|
| SHA-256 | `13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799` |
| Family label | `unknown` |
| File name | `13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:13:59` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1bad5b36871df89a930e8e12de2921cf` |
| SHA-1 | `3c855531f921e6dc18c854d3969eac8c0d9dc76c` |
| SHA-256 | `13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799` |
| SHA3-384 | `de11ee61fe424dee382b2db196838fc24f1bf576d9fbbdf7a7d183bc23e28b1c50c32f8bcafe456a7be8f0fa0d752818` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T11AE2BF20B3DD4269F6DF27709833060103B07D91EA326ADF2B8472895C257EAC1677BB` |
| SSDEEP | `384:41E266vjytk0AwwuYedpi45YMjPqN0TaTzJH66qYRVlcFYNAb0Qh2FEzSoTLbXbY:4O2xvYkBu/dpi45Y+q3dqyUIQt3oj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_13426f63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799"
    family = "unknown"
    file_name = "13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:13:59"
  condition:
    hash.sha256(0, filesize) == "13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799"
}
```

### Sample 69: `056fffc6463e4c64`

| Field | Value |
|---|---|
| SHA-256 | `056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f` |
| Family label | `unknown` |
| File name | `056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:10:18` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `939cff60141bc682453c5ea2aef2e511` |
| SHA-1 | `4410fe1b74c7ea5a81417e3c0cb9e4f14669b552` |
| SHA-256 | `056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f` |
| SHA3-384 | `ef392fa3e9c021fa15da6f1f5b89f17a77e5057aa017325c2271f7494e8f6f710e2708713f6a60586723a6fb10f13375` |
| TLSH | `T126F13356BAEBCD73CCAD233907678714337588D2AB42AB13511C08752D835ECAD76BE1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8Dt0WC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7E4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_056fffc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f"
    family = "unknown"
    file_name = "056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:10:18"
  condition:
    hash.sha256(0, filesize) == "056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f"
}
```

### Sample 70: `b56d00e74a207013`

| Field | Value |
|---|---|
| SHA-256 | `b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d` |
| Family label | `unknown` |
| File name | `b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:10:14` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `441712b9b5f99526984b517f62c03910` |
| SHA-1 | `535d973b3f5cf6739dab6a10c885d6bfe48f0dbd` |
| SHA-256 | `b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d` |
| SHA3-384 | `6db8f44ec405bdcb6ca8b3c0a21f3c86e45694cc6cc955171d082e09e9abb29f5c5c3892ae51f12774dd641c5537df3d` |
| TLSH | `T180E13382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsqLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvPg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_b56d00e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d"
    family = "unknown"
    file_name = "b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:10:14"
  condition:
    hash.sha256(0, filesize) == "b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d"
}
```

### Sample 71: `1a6c0894ccd11695`

| Field | Value |
|---|---|
| SHA-256 | `1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529` |
| Family label | `unknown` |
| File name | `1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:06:17` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61ffd8d459551ccfcad51347d647196b` |
| SHA-1 | `0e172829397b6ff9c7f7e77f56da2c62fb6687d5` |
| SHA-256 | `1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529` |
| SHA3-384 | `431f4f0c83af95338861db980c08cd9779ec2f1d5192997a015afa2fc97df52f6c2efae1ed6c0d79a3b7a6b4617e4b70` |
| IMPHASH | `c8459bf304a8d3fb49d0e194a63ed3a8` |
| TLSH | `T102062326E35C40FCD1B7A13C89565242E3BABC4943A48BEF1790C9AB1F672D19E7DB10` |
| SSDEEP | `49152:K/OA2kXP9JdGHUEyUU/IghhupghqPqAKia1YrmJuQVepgWgxMfYSUKwL4:0O097GH5Rmrj7h6HaQFQVeqW0SUn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_1a6c0894
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529"
    family = "unknown"
    file_name = "1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:06:17"
  condition:
    hash.sha256(0, filesize) == "1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529"
}
```

### Sample 72: `3b96162dce0a7b44`

| Field | Value |
|---|---|
| SHA-256 | `3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91` |
| Family label | `unknown` |
| File name | `3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:06:10` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1dec0599476ce458b6b4c26f0a787183` |
| SHA-1 | `e682fef4df9d42a5a3568ef0d7d576c2432ac4a5` |
| SHA-256 | `3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91` |
| SHA3-384 | `17160ba3394e90b4c382fd33e58d9e5a2e8a5ca68b9202bfe53ddd0400877f3955e8edac9ea1155dda2159c1a68f6367` |
| TLSH | `T14BF13356BAEBCD73CCAD233A07678714337588D2AB42AB13511C08752D835ECAD76BE1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtWWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7W4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_3b96162d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91"
    family = "unknown"
    file_name = "3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:06:10"
  condition:
    hash.sha256(0, filesize) == "3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91"
}
```

### Sample 73: `c3801907ac061188`

| Field | Value |
|---|---|
| SHA-256 | `c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e` |
| Family label | `CoinMiner` |
| File name | `c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e.exe` |
| File type | `exe` |
| First seen | `2026-11-29 02:05:15` |
| Reporter | `Tuxxin` |
| Tags | `CoinMiner, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1281725c05b66a84ee77585b46cfeff` |
| SHA-1 | `f20c9386976dd6fb6a9917aeb5c55f583bb1d64b` |
| SHA-256 | `c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e` |
| SHA3-384 | `ba1e8becd8a191959c6c9516688a77548c7107e713d026632743173d194c9876991e7d326ea64ae4dd1f776ec392288f` |
| IMPHASH | `3ada3fedc79f027d10a9ec0881e69359` |
| TLSH | `T16CD48D59A6A402F8D1B6C178CA834513FA737C4547B09ADB23D05AA65F237E09F3FB21` |
| SSDEEP | `6144:DBJ+P6sbeZ/D6O+Sgs+OtomqPtryIxSGqKAzFbYR1kYiPfrJgp+D7hqM6pQbfSMu:KUZ/DaitF/QkzKXiLfncrMu` |
| ICON-DHASH | `b485f00b2b333333` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_073_c3801907
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e"
    family = "CoinMiner"
    file_name = "c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:05:15"
  condition:
    hash.sha256(0, filesize) == "c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e"
}
```

### Sample 74: `b04c5f11b41c2223`

| Field | Value |
|---|---|
| SHA-256 | `b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f` |
| Family label | `Snowlight` |
| File name | `b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f.elf` |
| File type | `elf` |
| First seen | `2026-11-29 02:05:07` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d70dcea55d35774591b0ce4d70ca7804` |
| SHA-1 | `e988060e80a1432309b44b915391d20d9d644aa9` |
| SHA-256 | `b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f` |
| SHA3-384 | `8fd3d1f2953924b2428bceaf559b0eb58eb2144d28feb3d45b0d44b99b158ceb3843fe62d967f878367a15a0670f4018` |
| TLSH | `T18AE15207E2D5CD72D8CD133846931749213AC86EAA83EF03650C5999EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccF91463wz7cSym4S2ofahbpZiQ:fsue7c8JgFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_074_b04c5f11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f"
    family = "Snowlight"
    file_name = "b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:05:07"
  condition:
    hash.sha256(0, filesize) == "b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f"
}
```

### Sample 75: `b4e2851b90b8b5d9`

| Field | Value |
|---|---|
| SHA-256 | `b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65` |
| Family label | `QuasarRAT` |
| File name | `b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65.exe` |
| File type | `exe` |
| First seen | `2026-11-29 01:24:15` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d1d29b3f192aae29683537e4d78205b` |
| SHA-1 | `e5dddbeb73737984760352e341a88ad7373b9634` |
| SHA-256 | `b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65` |
| SHA3-384 | `763b71b7482d5c3b228820d8490d908ebc18b64f7bcb0eb07e76a6abba6ca7b5849953802666b8ca12b8fc880261daab` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1BEE55B0437F85F33E1BAE67395B0441A67F0F82AB3A3EB1B5191677E1C53B4058426AB` |
| SSDEEP | `49152:CvHI22SsaNYfdPBldt698dBcjHzo5UEp/mk/tdhoGdrH0THHB72eh2NT:Cvo22SsaNYfdPBldt6+dBcjHzo59bT` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_075_b4e2851b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65"
    family = "QuasarRAT"
    file_name = "b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:24:15"
  condition:
    hash.sha256(0, filesize) == "b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65"
}
```

### Sample 76: `356c8f14835b5963`

| Field | Value |
|---|---|
| SHA-256 | `356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d` |
| Family label | `QuasarRAT` |
| File name | `356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d.exe` |
| File type | `exe` |
| First seen | `2026-11-29 01:24:09` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2447cdc5697330e44ecc166b5cc18bd2` |
| SHA-1 | `73ba12fca3eb4b6c097f62d267dcfbe806aa2b52` |
| SHA-256 | `356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d` |
| SHA3-384 | `b50b1daaf0f3d0fe7ed8d5d548c94c5394d6f1dfee61b519beda502ad96c2f469484c8442d31f63fd01d5191f1464e89` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T140E54A1037F85E23E1ABE37795B0041767F1FC2AB3A3EB0B2591A77A5C53B5048426A7` |
| SSDEEP | `49152:Ev4go2QSaNpzyPllgamb0CZof/J5Bl3GarILoGdQTHHB72eh2NT:Evpo2QSaNpzyPllgamYCZof/Jt3m` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_076_356c8f14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d"
    family = "QuasarRAT"
    file_name = "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:24:09"
  condition:
    hash.sha256(0, filesize) == "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d"
}
```

### Sample 77: `68784263fe353fcc`

| Field | Value |
|---|---|
| SHA-256 | `68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0` |
| Family label | `QuasarRAT` |
| File name | `68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0.exe` |
| File type | `exe` |
| First seen | `2026-11-29 01:24:04` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `36e9838b4897f36fab4ba8db26dc1b70` |
| SHA-1 | `8356c6daa136f6d72ced44c2b008cbf869d38a43` |
| SHA-256 | `68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0` |
| SHA3-384 | `38839c3a6434c5fba3c40bc4effe83274cb27588dd03217aa6bca81f6c59e170bec59b23ccb233b4d4c0acfacbd59e8e` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10FE56B0537F85E32E16BD7B3E5B0501263F1F82AF363EB0B6181677A5C93B5488426A7` |
| SSDEEP | `49152:rvsG42pda6D+/PjlLOlg6yQipV1z7zavoGdGWTHHB72eh2NT:rv342pda6D+/PjlLOlZyQipV1z7zq` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_077_68784263
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0"
    family = "QuasarRAT"
    file_name = "68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:24:04"
  condition:
    hash.sha256(0, filesize) == "68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0"
}
```

### Sample 78: `f2855b8f7715aa39`

| Field | Value |
|---|---|
| SHA-256 | `f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1` |
| Family label | `QuasarRAT` |
| File name | `f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1.exe` |
| File type | `exe` |
| First seen | `2026-11-29 01:23:58` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b0e95bc551845b879cc8a28359213ea2` |
| SHA-1 | `966566e64c4e53d8b9ef05dc087815c12567333f` |
| SHA-256 | `f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1` |
| SHA3-384 | `4c5c479ce8b7010ee98818127f7f8d463d3b531549edfeedcbc03674a9286d63343a60ec86cd3cf5157eaa028bc433e3` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T176E55B043BF85E23E1BBE27395B0041667F0FC2AB3A3EB1B6591677D1C53B4059426AB` |
| SSDEEP | `49152:rvIz92YpaQI6oPZlhP3ReybewoRUDPEQsykC6nLoGB7bHTHHB72eh2NT:rvS92YpaQI6oPZlhP3YybewoRUD+L` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_078_f2855b8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1"
    family = "QuasarRAT"
    file_name = "f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:23:58"
  condition:
    hash.sha256(0, filesize) == "f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1"
}
```

### Sample 79: `fa92c95c424f7b50`

| Field | Value |
|---|---|
| SHA-256 | `fa92c95c424f7b50deca9ba04d893ab977e5b43a0254b6017210c3e41680a74c` |
| Family label | `unknown` |
| File name | `macho_fa92c95c424f.bin` |
| File type | `macho` |
| First seen | `2026-11-29 01:23:50` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `451a2bf2cbd22b36cd007a4547eb76be` |
| SHA-1 | `3a6d913b9542b1b3afd3717ef900274f61914b48` |
| SHA-256 | `fa92c95c424f7b50deca9ba04d893ab977e5b43a0254b6017210c3e41680a74c` |
| SHA3-384 | `ee5b86117647e8608a0fef38c7f99e352ec486a6d718d425d380351d006a39d881f0e69cd215f29bd8491540c2a9a97f` |
| TLSH | `T1CD4623281EB72AE9E05700B396194FC9655117E0090479FADF24C736ED397A3F9E3A32` |
| SSDEEP | `49152:YQXmwoQihpDRw7BAag25/Fypbwm83sT7AZlwxKGQx8YCOAyT8LfBtm1RNv1pdl0B:rhdGQOYLAyT8Lf7m1RNv1pdl0B` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_fa92c95c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa92c95c424f7b50deca9ba04d893ab977e5b43a0254b6017210c3e41680a74c"
    family = "unknown"
    file_name = "macho_fa92c95c424f.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:23:50"
  condition:
    hash.sha256(0, filesize) == "fa92c95c424f7b50deca9ba04d893ab977e5b43a0254b6017210c3e41680a74c"
}
```

### Sample 80: `e283c7d75d73e545`

| Field | Value |
|---|---|
| SHA-256 | `e283c7d75d73e54541df66dfe56ce0d7af501580ea7fc4e6b05e27cc50324e78` |
| Family label | `unknown` |
| File name | `macho_e283c7d75d73.bin` |
| File type | `macho` |
| First seen | `2026-11-29 01:22:56` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `24a78afabbafc6297a98ed32be6356ac` |
| SHA-1 | `68cb49c561d38f8762755f9909ef74f09ea21e7d` |
| SHA-256 | `e283c7d75d73e54541df66dfe56ce0d7af501580ea7fc4e6b05e27cc50324e78` |
| SHA3-384 | `a85ff6e7b9719bd8e2eb612ba0ee82655e5aa71886a295d0eada1697d5e4c6a0782659d0df994721fb30fdb2ef6c139f` |
| TLSH | `T1A33612408F6ED156D5A80173ACD58F160AB03690CE88DED5531293ABDE3A3C3726F5EB` |
| SSDEEP | `49152:hWd2EQKNI7M2L91QwFMw/JjxCTXZIf0myyZgCNVAVSCd37QiVC2vpZU0F+e/ppxr:gdpQKKkl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_e283c7d7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e283c7d75d73e54541df66dfe56ce0d7af501580ea7fc4e6b05e27cc50324e78"
    family = "unknown"
    file_name = "macho_e283c7d75d73.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:22:56"
  condition:
    hash.sha256(0, filesize) == "e283c7d75d73e54541df66dfe56ce0d7af501580ea7fc4e6b05e27cc50324e78"
}
```

### Sample 81: `ca594668d363bd9d`

| Field | Value |
|---|---|
| SHA-256 | `ca594668d363bd9d20cd0b1b40f70ee319649b21aa5b2c528d27c3c4d1d8e703` |
| Family label | `unknown` |
| File name | `macho_ca594668d363.bin` |
| File type | `macho` |
| First seen | `2026-11-29 01:21:43` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `44389d0f660cecfa3d9f29b100b78a6e` |
| SHA-1 | `fe7dbde1ab8db5c2511f6fd9aa9569b8b4860ec6` |
| SHA-256 | `ca594668d363bd9d20cd0b1b40f70ee319649b21aa5b2c528d27c3c4d1d8e703` |
| SHA3-384 | `655e6920fbf79c43e3c215fcafd7f477fff5c490bea43952ba592b9d728dc1f22765661981b5224299643e795c73bf75` |
| TLSH | `T168561250CF5FA1AAD4495033AD5F4B6984B02041CD88EEFB4741F7AAED3A7937A03876` |
| SSDEEP | `49152:N9c/ksOvQ6YXqWYtL3+GR0OjdqAP6kZgdU2+818Szzrt17D2QvEq6vqE8thtMOT2:Hc/hkZgu68+zR1E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_ca594668
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca594668d363bd9d20cd0b1b40f70ee319649b21aa5b2c528d27c3c4d1d8e703"
    family = "unknown"
    file_name = "macho_ca594668d363.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:21:43"
  condition:
    hash.sha256(0, filesize) == "ca594668d363bd9d20cd0b1b40f70ee319649b21aa5b2c528d27c3c4d1d8e703"
}
```

### Sample 82: `b3ccca833ee6b3b6`

| Field | Value |
|---|---|
| SHA-256 | `b3ccca833ee6b3b6512e0cb20343a2709566c8d6c6c370abd1286bda0b65a637` |
| Family label | `unknown` |
| File name | `macho_b3ccca833ee6.bin` |
| File type | `macho` |
| First seen | `2026-11-29 01:20:27` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e82ad3ad3901f1a8fb507cb87f3c366` |
| SHA-1 | `3fc1f288273b48c9a3c21d452c29cc78b4318cf8` |
| SHA-256 | `b3ccca833ee6b3b6512e0cb20343a2709566c8d6c6c370abd1286bda0b65a637` |
| SHA3-384 | `bdfd61fd818e6c5a607e26742037ebadb39dc27140e731fe8c3da280ba96e8fd5b9f5fed516eaca324f24e5cf50e4d43` |
| TLSH | `T1654623F06F760A56E4C4E4F674190F0619905BE20B88B1F96632E5A66C35BC32EE7337` |
| SSDEEP | `49152:aLK/e4NtfSpIRcGMX0rWmctxTw5MjnOurvKaCm1hJEGIneu+RxywoL3ParOXcAqV:SvJfTRx5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_b3ccca83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3ccca833ee6b3b6512e0cb20343a2709566c8d6c6c370abd1286bda0b65a637"
    family = "unknown"
    file_name = "macho_b3ccca833ee6.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:20:27"
  condition:
    hash.sha256(0, filesize) == "b3ccca833ee6b3b6512e0cb20343a2709566c8d6c6c370abd1286bda0b65a637"
}
```

### Sample 83: `6a22d1d36d28600a`

| Field | Value |
|---|---|
| SHA-256 | `6a22d1d36d28600a812e47f29e9e9fd8a0f813e47fdbfe4084aa0b6c24fc43b0` |
| Family label | `unknown` |
| File name | `macho_6a22d1d36d28.bin` |
| File type | `macho` |
| First seen | `2026-11-29 01:19:13` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6badbcaec78e953f815d4139f2459134` |
| SHA-1 | `c89236b2408245d63ef8aa76328e66791e60df1e` |
| SHA-256 | `6a22d1d36d28600a812e47f29e9e9fd8a0f813e47fdbfe4084aa0b6c24fc43b0` |
| SHA3-384 | `882653ccdff90b209114380a659122d21e521aa7725abab1f2ab4c80254c14a4831ffae7ffcc4a391471d64c1278a612` |
| TLSH | `T17146235066BF2966C8842972A8216FD865F05D81684CBFF51377CFB62D33A036FA3271` |
| SSDEEP | `49152:/3plaoxmdmyPpKAoHXjGCyZyznA3zgOnmhGI1dqg6/LD5:ha` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_6a22d1d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a22d1d36d28600a812e47f29e9e9fd8a0f813e47fdbfe4084aa0b6c24fc43b0"
    family = "unknown"
    file_name = "macho_6a22d1d36d28.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:19:13"
  condition:
    hash.sha256(0, filesize) == "6a22d1d36d28600a812e47f29e9e9fd8a0f813e47fdbfe4084aa0b6c24fc43b0"
}
```

### Sample 84: `98e26052157cc8ba`

| Field | Value |
|---|---|
| SHA-256 | `98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7` |
| Family label | `unknown` |
| File name | `kswapd0` |
| File type | `elf` |
| First seen | `2026-11-29 00:57:21` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e669035757efa108fbbbbf22b0d278d2` |
| SHA-1 | `a61bb46c823dc2ff7c866e63c6da1d5274e89eed` |
| SHA-256 | `98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7` |
| SHA3-384 | `6a6f5cb325f469d2a2df69fb964ca887c3848da9ae650763747cd55d4d895bfcc93f37d6924c3b4185c3ce40d5d0f185` |
| TLSH | `T1DD76F7177A18E70FC22421385CB1DED86B2A1C9645DB9617B391F30AF9F20AD496ECF1` |
| TELFHASH | `t1829002160445544c65640874693cf20166e0ac1290341818bb141d92000c419230c469` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:LNHSQbgswAvDArOKge8y1WAeg3yhibhO71VhL8OwWtPrpmPhcFHHEt5EI:Q8Uy4OBl8hAnEjEI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_98e26052
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7"
    family = "unknown"
    file_name = "kswapd0"
    file_type = "elf"
    first_seen = "2026-11-29 00:57:21"
  condition:
    hash.sha256(0, filesize) == "98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7"
}
```

### Sample 85: `171fcc709ece4882`

| Field | Value |
|---|---|
| SHA-256 | `171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3` |
| Family label | `Mirai` |
| File name | `sora.mips` |
| File type | `elf` |
| First seen | `2026-11-29 00:56:37` |
| Reporter | `adliwahid` |
| Tags | `Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cabdf2447529473b7ce9abddbff4fa26` |
| SHA-1 | `d3a32543381260a34c54dcdab5ec3c3f91db8d67` |
| SHA-256 | `171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3` |
| SHA3-384 | `3f6269b43825f4ab7411d832016d76079f2f3fb4a23017c55261b15b1962f9ee68d4b645bb20ccbd942e429c15aad414` |
| TLSH | `T1C944CA1A3E21DFBFF568873047B38A3096D975962AE19746F25CD71C1F2028E680F7A4` |
| TELFHASH | `t1d6712f48983c09d9af232c2968ac6bf35957e52a32e6bb19ff16ddc0044e429f148d1f` |
| SSDEEP | `6144:iKvSFt60O6d/0y65YI/OjongCzBYjAUW7gaQP:Z6OSwOjongCzBYjAUW7gaQP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_171fcc70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3"
    family = "Mirai"
    file_name = "sora.mips"
    file_type = "elf"
    first_seen = "2026-11-29 00:56:37"
  condition:
    hash.sha256(0, filesize) == "171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3"
}
```

### Sample 86: `be4eec00cbbeab56`

| Field | Value |
|---|---|
| SHA-256 | `be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e` |
| Family label | `Mirai` |
| File name | `sora.armv4l` |
| File type | `elf` |
| First seen | `2026-11-29 00:56:35` |
| Reporter | `adliwahid` |
| Tags | `Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61607d25996a2fceded01c4e6dd18a05` |
| SHA-1 | `4d283b23870221b43562230019f78363086b3771` |
| SHA-256 | `be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e` |
| SHA3-384 | `9301d0fcbf161d4cbcb670cd8af40bc4675ec86ddce0d8f0703131988bc6759d4646c180c7df4dbf961ce761cb61cf91` |
| TLSH | `T1C524FA01B9108F53C5C32BBBB79F429437366729D7EB3302AA19BFB42F4669D1E29111` |
| TELFHASH | `t1d6712f48983c09d9af232c2968ac6bf35957e52a32e6bb19ff16ddc0044e429f148d1f` |
| SSDEEP | `6144:Lx8aH7Wwt6yr4yTVhYGEKJsCdZeBDxuNbXjuWFStcXtoqV/3k:Lxx7gyr4cNaCd0MNbXjuWFStcXtoqV/U` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_be4eec00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e"
    family = "Mirai"
    file_name = "sora.armv4l"
    file_type = "elf"
    first_seen = "2026-11-29 00:56:35"
  condition:
    hash.sha256(0, filesize) == "be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e"
}
```

### Sample 87: `3d39b4ac20bd6286`

| Field | Value |
|---|---|
| SHA-256 | `3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921` |
| Family label | `Mirai` |
| File name | `sora.armv6l` |
| File type | `elf` |
| First seen | `2026-11-29 00:56:33` |
| Reporter | `adliwahid` |
| Tags | `Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb4c353398b7e7b3b0c92739bc8b5d3f` |
| SHA-1 | `67a361e691fd76a4f86e2a91b5481720a7f7139b` |
| SHA-256 | `3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921` |
| SHA3-384 | `61bfe8bebe74a65e51d48a6f9548c7b1e49e09b26042c484f6a4b0a733fadedfe208e9130077cc4bda591b9ccd9b447f` |
| TLSH | `T1C9342A0295518F53C5C21B7ABBAF865537336B74D3DB3302AA18BFB42F4669E0E2E111` |
| TELFHASH | `t14a812f59943c09d9ef232c29acac6bf35547e52a22a6af28ff16ddc0044e429f548d1f` |
| SSDEEP | `6144:QPTnfKZ8GsXN4y3avnGbYDcavTse2I2fQmyVOAZ7ZQu6aRqh:QzfufsX13avnngavTsHcmyVOAZ7ZQu6b` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_3d39b4ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921"
    family = "Mirai"
    file_name = "sora.armv6l"
    file_type = "elf"
    first_seen = "2026-11-29 00:56:33"
  condition:
    hash.sha256(0, filesize) == "3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921"
}
```

### Sample 88: `fa198c186041f6c7`

| Field | Value |
|---|---|
| SHA-256 | `fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f` |
| Family label | `Mirai` |
| File name | `f5_mips` |
| File type | `elf` |
| First seen | `2026-11-29 00:55:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22d2ed634e103159196a2f0fc8fd7db5` |
| SHA-1 | `5cd699672256bc4536a95474ec10784507387cbf` |
| SHA-256 | `fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f` |
| SHA3-384 | `78b3751ff7d3d7963ff5d8d7455daf1b1fb0bf23df23d3097178da0fc4f54bd7d1d35d31bd9b6770e68dce7d9513f45f` |
| TLSH | `T148E46C637711CFA5E315D27009F3C6555AE425A30AE28496B3BCC3287E2162E3D5FEE8` |
| TELFHASH | `t1c33150184a3813f063355c9d56edff76e5a330db6a222d378d10a86ea76d9825d10c1c` |
| SSDEEP | `12288:G2r05+w1N4fCtAbLxXiKhncKOMISlsi7icigp6woDuFl:Jr05+cN4f0AbLRncKOMsi7ic6DO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_fa198c18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f"
    family = "Mirai"
    file_name = "f5_mips"
    file_type = "elf"
    first_seen = "2026-11-29 00:55:23"
  condition:
    hash.sha256(0, filesize) == "fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f"
}
```

### Sample 89: `3fdc667effb850f4`

| Field | Value |
|---|---|
| SHA-256 | `3fdc667effb850f4fb5172a138fecee5e7eeb17f8b1061abb4829dee2576fc13` |
| Family label | `Mirai` |
| File name | `f5_mips` |
| File type | `elf` |
| First seen | `2026-11-29 00:55:05` |
| Reporter | `adliwahid` |
| Tags | `upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `873455728b57df1712d1cc8c82281035` |
| SHA-1 | `9e2dc738752d16ff970f32503b39830bdc4bdaa6` |
| SHA-256 | `3fdc667effb850f4fb5172a138fecee5e7eeb17f8b1061abb4829dee2576fc13` |
| SHA3-384 | `8045cbd71247f304ff076d6afd62ace54394d16ecee79c4b4669e18c3ae19262fd21532c5fb0f73d4608d2f1769916cf` |
| TLSH | `T1DB6413F636445BB3FC2B457E587498092E36377D4F7F9372C0622922B82BA194D122ED` |
| SSDEEP | `6144:pIzDGq64l+H/Meupt/kkh52T3nzaESCH2Zina5doNT4uFa3kl6XS5:2Oq6NHYp6A52T3zaoHCanT4uF36Xk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_3fdc667e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fdc667effb850f4fb5172a138fecee5e7eeb17f8b1061abb4829dee2576fc13"
    family = "Mirai"
    file_name = "f5_mips"
    file_type = "elf"
    first_seen = "2026-11-29 00:55:05"
  condition:
    hash.sha256(0, filesize) == "3fdc667effb850f4fb5172a138fecee5e7eeb17f8b1061abb4829dee2576fc13"
}
```

### Sample 90: `23f2c80a167ba8d4`

| Field | Value |
|---|---|
| SHA-256 | `23f2c80a167ba8d42aef53d1c748d97f1f9852df9a1d697e1f2f5b0e52e3689d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 00:38:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea003e6f3aa44961fa838ff0b22a10a5` |
| SHA-1 | `c08b0d8db8aaaf1b5d7e65e060781779c10c5be9` |
| SHA-256 | `23f2c80a167ba8d42aef53d1c748d97f1f9852df9a1d697e1f2f5b0e52e3689d` |
| SHA3-384 | `fb54a219c40145353349680beff7a1250283d8f16005a54b8e2930e5c504eed7eef92e40ae227039c810e35091d80b7d` |
| TLSH | `T1A4556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSb:SDjxB4m5n8XlaPWi+d+a4TjxQP4t` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_090_23f2c80a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23f2c80a167ba8d42aef53d1c748d97f1f9852df9a1d697e1f2f5b0e52e3689d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:38:04"
  condition:
    hash.sha256(0, filesize) == "23f2c80a167ba8d42aef53d1c748d97f1f9852df9a1d697e1f2f5b0e52e3689d"
}
```

### Sample 91: `e63d32662bff5bf2`

| Field | Value |
|---|---|
| SHA-256 | `e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8` |
| Family label | `unknown` |
| File name | `e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8` |
| File type | `elf` |
| First seen | `2026-11-29 00:34:57` |
| Reporter | `Portfwd` |
| Tags | `arm, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c51c51ef79dbd750963c9986e6c07100` |
| SHA-1 | `f3c3cf970ff3e1cd1ff1b1eb3d23294f878e2873` |
| SHA-256 | `e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8` |
| SHA3-384 | `ade7978628e9b5b327fbecea8a9d1effdd785a422c118e0be1039cb3b468dd2cb1f22666bd952e4ca9e339d2d910d901` |
| TLSH | `T137D2C5A8FE81D523C1D879BAED6B46CC33478398F2EE3502CC15563985CE7590B3AE52` |
| TELFHASH | `t11da00263ec86664c33b304580421655453f96a9b0810f2054f0c795f1002d32508d010` |
| SSDEEP | `768:S6XNWyJ1pWYkww3OmZTZebjcZX1kBCLAhJVq:S6dVJ1zYNTZ8CX1knU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_e63d3266
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8"
    family = "unknown"
    file_name = "e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8"
    file_type = "elf"
    first_seen = "2026-11-29 00:34:57"
  condition:
    hash.sha256(0, filesize) == "e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8"
}
```

### Sample 92: `3595ccc8a7cbaa48`

| Field | Value |
|---|---|
| SHA-256 | `3595ccc8a7cbaa488a384e7f3fc15442655011a76645173f795e497c9fdae683` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 00:32:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bac2bd83c197306fac82ec6dbe0e74af` |
| SHA-1 | `e56d47db2015c081e501091081c07633b6e69dcd` |
| SHA-256 | `3595ccc8a7cbaa488a384e7f3fc15442655011a76645173f795e497c9fdae683` |
| SHA3-384 | `460971097f99e3ae9adcaed53e45f5cc48859d062f133b291d880e2f67d495a010e07d1765700f407e082901769f45d8` |
| TLSH | `T175556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS1:SDjxB4m5n8XlaPWi+d+a4TjxQP4b` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_092_3595ccc8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3595ccc8a7cbaa488a384e7f3fc15442655011a76645173f795e497c9fdae683"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:32:04"
  condition:
    hash.sha256(0, filesize) == "3595ccc8a7cbaa488a384e7f3fc15442655011a76645173f795e497c9fdae683"
}
```

### Sample 93: `0eaafa44d29e19fc`

| Field | Value |
|---|---|
| SHA-256 | `0eaafa44d29e19fcfc2fdb14f1b4a37106e42184a361b819b95c2dc400770673` |
| Family label | `Mirai` |
| File name | `Mddos.mpsl` |
| File type | `elf` |
| First seen | `2026-11-29 00:29:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bdcdeaed366185db464900a1ee4172c3` |
| SHA-1 | `d2c0de1651dce8bf205a49434ff502daa0cb736c` |
| SHA-256 | `0eaafa44d29e19fcfc2fdb14f1b4a37106e42184a361b819b95c2dc400770673` |
| SHA3-384 | `6a64746ae49eb88cb14e0980ec140c3f002133fa650033da27dbe8440e636b01f31248baa3868211c0bb29a4af7c99b6` |
| TLSH | `T1ABB3D90ABFA05FB7D89FDD374AEA1755148EA41726553B35B930EC28B30A28E15E3C70` |
| TELFHASH | `t1d1210f3257304a2a6e61cc509cee6372262887172748bf33de3884cc640a0ede63bc4f` |
| SSDEEP | `1536:oiPwkTsLiIR/SSGOIE37tCEaZxFPIygRz7pZ+DDHALw7EI076SyYOEr1A/S8a1:ogwkTsL3/NGOIfWz7pj826SgEre/S8a1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_0eaafa44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0eaafa44d29e19fcfc2fdb14f1b4a37106e42184a361b819b95c2dc400770673"
    family = "Mirai"
    file_name = "Mddos.mpsl"
    file_type = "elf"
    first_seen = "2026-11-29 00:29:03"
  condition:
    hash.sha256(0, filesize) == "0eaafa44d29e19fcfc2fdb14f1b4a37106e42184a361b819b95c2dc400770673"
}
```

### Sample 94: `dfa9fb169094da2b`

| Field | Value |
|---|---|
| SHA-256 | `dfa9fb169094da2bbe752f7657ce58d3dc171024b98650cdc3230125dc41f8be` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 00:25:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cac7f6bbe2462963821186af67c9cb17` |
| SHA-1 | `e13b2212a0354326916bb48f884fff1d9a1a793a` |
| SHA-256 | `dfa9fb169094da2bbe752f7657ce58d3dc171024b98650cdc3230125dc41f8be` |
| SHA3-384 | `7f11deda5f1f7a97fd591b85ae5742a816af51b81fcd3d96a86d734c56d2a2cd2a914af57435c7a025c9c0c5a40f0ab0` |
| TLSH | `T12D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSh:SDjxB4m5n8XlaPWi+d+a4TjxQP4D` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_094_dfa9fb16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dfa9fb169094da2bbe752f7657ce58d3dc171024b98650cdc3230125dc41f8be"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:25:03"
  condition:
    hash.sha256(0, filesize) == "dfa9fb169094da2bbe752f7657ce58d3dc171024b98650cdc3230125dc41f8be"
}
```

### Sample 95: `04d8d377cfb4a150`

| Field | Value |
|---|---|
| SHA-256 | `04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e` |
| Family label | `Mirai` |
| File name | `honeypot-sample-04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e` |
| File type | `elf` |
| First seen | `2026-11-29 00:15:30` |
| Reporter | `loryy` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e9bcd342029a14fb908541a9cc96f805` |
| SHA-1 | `de360f235beadb37de97131fdabfb6f73404fae4` |
| SHA-256 | `04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e` |
| SHA3-384 | `de3e4e69c786de577111ebb649eca315282c3ee76947942d6503bc9b3accc5187c62112f298598026b0689a4f3eaf690` |
| TLSH | `T10B415CE178905EB8DDDCC1760EDE1729250F9CBE4A859D9A3C1A41E9B70B3C5F128C4D` |
| SSDEEP | `24:waBdGtJ5yaFxfzN9fpmk6eCg05ZsJEru36hQ/d0CbkN7m1jCiOfy:waBdqBxfzN9fpmk6Ddru3CQ/9A72tOa` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_04d8d377
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e"
    family = "Mirai"
    file_name = "honeypot-sample-04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e"
    file_type = "elf"
    first_seen = "2026-11-29 00:15:30"
  condition:
    hash.sha256(0, filesize) == "04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e"
}
```

### Sample 96: `79d7f30d9c745d16`

| Field | Value |
|---|---|
| SHA-256 | `79d7f30d9c745d161f5c4db471909bb5eeac1736615ad53331fc960b16c7f96a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 00:00:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0929dced8af9b14cb02d597a6b5ba3f` |
| SHA-1 | `10d3a5c95c584a574237b2795f7e4883bc08c3e1` |
| SHA-256 | `79d7f30d9c745d161f5c4db471909bb5eeac1736615ad53331fc960b16c7f96a` |
| SHA3-384 | `8427ad213247656b8f494fc7f36aff82a26348a49bfebf145a84ce9f1353e02c19748ac60d47aed91d3df259d09b302c` |
| TLSH | `T191556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS7:SDjxB4m5n8XlaPWi+d+a4TjxQP4B` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_096_79d7f30d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79d7f30d9c745d161f5c4db471909bb5eeac1736615ad53331fc960b16c7f96a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:00:13"
  condition:
    hash.sha256(0, filesize) == "79d7f30d9c745d161f5c4db471909bb5eeac1736615ad53331fc960b16c7f96a"
}
```

### Sample 97: `49febeca3c38877d`

| Field | Value |
|---|---|
| SHA-256 | `49febeca3c38877daa974d33a04f88515c18182e625a28a1422fc1300ae4f7cc` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 00:00:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a11e86c4f8d0c68e11c7e3633cbbf394` |
| SHA-1 | `d83ecc1ce09c58b14f54008d15060aef0ee1d5e4` |
| SHA-256 | `49febeca3c38877daa974d33a04f88515c18182e625a28a1422fc1300ae4f7cc` |
| SHA3-384 | `33e59c5289a0879a0d34e2eccfc9cc520e93cb509a18750ad3e4b92fb6ecd6b8d265dd50a52bb910e4974266f073e7e2` |
| TLSH | `T1E3556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSH:SDjxB4m5n8XlaPWi+d+a4TjxQP4Z` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_097_49febeca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49febeca3c38877daa974d33a04f88515c18182e625a28a1422fc1300ae4f7cc"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:00:10"
  condition:
    hash.sha256(0, filesize) == "49febeca3c38877daa974d33a04f88515c18182e625a28a1422fc1300ae4f7cc"
}
```

### Sample 98: `01733e70a58105a4`

| Field | Value |
|---|---|
| SHA-256 | `01733e70a58105a4c87c3a269c13dffe201fe3ae9863199655a31f8783b50892` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-29 00:00:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9ea37a76324c39557fc90e6c04538af2` |
| SHA-1 | `55b24e7110edb252f81be05f6d7d0280c82f44b7` |
| SHA-256 | `01733e70a58105a4c87c3a269c13dffe201fe3ae9863199655a31f8783b50892` |
| SHA3-384 | `a2a73f1879101928c5e0da840f9828c0e447f65a4b9c540f1685fa34a65998fcad5c8e557748f46b74ff2deb2dd31677` |
| TLSH | `T12B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSS:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_098_01733e70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01733e70a58105a4c87c3a269c13dffe201fe3ae9863199655a31f8783b50892"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:00:07"
  condition:
    hash.sha256(0, filesize) == "01733e70a58105a4c87c3a269c13dffe201fe3ae9863199655a31f8783b50892"
}
```

### Sample 99: `88e4677fea11498f`

| Field | Value |
|---|---|
| SHA-256 | `88e4677fea11498fbd71c681ce3e5b7f8f25d5f64e2f462d1c9fd60d4ed2b80a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-28 23:56:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f70f4386e0ee3c3e2150d4c56c58c73f` |
| SHA-1 | `828e4b93606bd726a6c85d96e8815924ad874df0` |
| SHA-256 | `88e4677fea11498fbd71c681ce3e5b7f8f25d5f64e2f462d1c9fd60d4ed2b80a` |
| SHA3-384 | `86d276ff52730b98267d764f3142591b43caefc30e74b20661b5fae3fdd8f890b5015d2bba8fa77a625a246b04fb3f0d` |
| TLSH | `T101556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSm:SDjxB4m5n8XlaPWi+d+a4TjxQP4g` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_099_88e4677f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88e4677fea11498fbd71c681ce3e5b7f8f25d5f64e2f462d1c9fd60d4ed2b80a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-28 23:56:03"
  condition:
    hash.sha256(0, filesize) == "88e4677fea11498fbd71c681ce3e5b7f8f25d5f64e2f462d1c9fd60d4ed2b80a"
}
```

### Sample 100: `4c9ea1794d88f3fc`

| Field | Value |
|---|---|
| SHA-256 | `4c9ea1794d88f3fcb9695e1134c8b35f82bf7d91e09946f97eff041519ed0d51` |
| Family label | `unknown` |
| File name | `socksd` |
| File type | `elf` |
| First seen | `2026-11-28 23:32:22` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eed16a1f0adc64ac22c918a42339da8f` |
| SHA-1 | `ebe9ca945f4f8d6491696abb5c776e5e7937d8cd` |
| SHA-256 | `4c9ea1794d88f3fcb9695e1134c8b35f82bf7d91e09946f97eff041519ed0d51` |
| SHA3-384 | `52ecba72a1f9a15638fa4f2500dc53e270c29cb8e78939c8f5b35f68c40c19a2ffc3906c0dcdd78885339247973702c7` |
| TLSH | `T1AD3629136F28D70FC628123458B1CE9567391C8646CAA527B392F719F8F21BC5A6ECF1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Tq5xDubIgjQYSFn3b/7caxdv1Vct6szgPopE9iZrxXTULqJeStz1V/ABtW0+bzml:9+EtzBy4bYz76/1a0nE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_4c9ea179
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c9ea1794d88f3fcb9695e1134c8b35f82bf7d91e09946f97eff041519ed0d51"
    family = "unknown"
    file_name = "socksd"
    file_type = "elf"
    first_seen = "2026-11-28 23:32:22"
  condition:
    hash.sha256(0, filesize) == "4c9ea1794d88f3fcb9695e1134c8b35f82bf7d91e09946f97eff041519ed0d51"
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
 * Generated: 2026-11-29T07:40:43.566382+00:00
 */

rule MalwareBazaar_unknown_001_d4eeeea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c"
    family = "unknown"
    file_name = ".kw"
    file_type = "elf"
    first_seen = "2026-11-29 07:34:04"
  condition:
    hash.sha256(0, filesize) == "d4eeeea12d4c0f2e9e5c1e5421c7993f2627af00521465c9ad942457e519888c"
}

rule MalwareBazaar_Mirai_002_a358cc87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a358cc87482abdb961e199398a398557b6d9396c15775f046911b10131cdd3b3"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-11-29 07:03:06"
  condition:
    hash.sha256(0, filesize) == "a358cc87482abdb961e199398a398557b6d9396c15775f046911b10131cdd3b3"
}

rule MalwareBazaar_unknown_003_85714cc3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2"
    family = "unknown"
    file_name = "macho_85714cc329c0.bin"
    file_type = "macho"
    first_seen = "2026-11-29 07:01:35"
  condition:
    hash.sha256(0, filesize) == "85714cc329c072ad145960d1465af250f2a71941f981b7951abbe2b90f47f8f2"
}

rule MalwareBazaar_unknown_004_1e25cf4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858"
    family = "unknown"
    file_name = "macho_1e25cf4bb97e.bin"
    file_type = "macho"
    first_seen = "2026-11-29 07:00:21"
  condition:
    hash.sha256(0, filesize) == "1e25cf4bb97e51793c7bfbafc5b2e67eda9dcac1e189a1ff393d79930dd51858"
}

rule MalwareBazaar_unknown_005_d3ae5308
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3ae53089d4a700b72f5944de2e7fd9688adcfa35e63e923e354c8e2aeea51ba"
    family = "unknown"
    file_name = "bzminer"
    file_type = "elf"
    first_seen = "2026-11-29 06:57:06"
  condition:
    hash.sha256(0, filesize) == "d3ae53089d4a700b72f5944de2e7fd9688adcfa35e63e923e354c8e2aeea51ba"
}

rule MalwareBazaar_Vidar_006_40b7e58a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de"
    family = "Vidar"
    file_name = "40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de.bin"
    file_type = "exe"
    first_seen = "2026-11-29 06:54:24"
  condition:
    hash.sha256(0, filesize) == "40b7e58a9904851028105175a8bfb1fa0e483793aea0f1eb0c2564d1d9d422de"
}

rule MalwareBazaar_Vidar_007_79915da2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3"
    family = "Vidar"
    file_name = "79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3.bin"
    file_type = "exe"
    first_seen = "2026-11-29 06:54:20"
  condition:
    hash.sha256(0, filesize) == "79915da26e6a0f8d1b19ad5678fee78aab8357f93405f1044896f12e95abfea3"
}

rule MalwareBazaar_Vidar_008_19a702f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a"
    family = "Vidar"
    file_name = "19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a.bin"
    file_type = "exe"
    first_seen = "2026-11-29 06:40:23"
  condition:
    hash.sha256(0, filesize) == "19a702f67e2e5643d6b39523674384859e617a59310eb97a9a89be4426aabe5a"
}

rule MalwareBazaar_Prometei_009_e43bc40b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e43bc40bcf7e4e722661570c74b9ab6ede6e1b2878debe4f6f339a34fdceef56"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:32:04"
  condition:
    hash.sha256(0, filesize) == "e43bc40bcf7e4e722661570c74b9ab6ede6e1b2878debe4f6f339a34fdceef56"
}

rule MalwareBazaar_Prometei_010_222c168d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "222c168d218095610dd47f14acf9b0dbb961a1adb96aa3d7ffc21066de95cf03"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:30:05"
  condition:
    hash.sha256(0, filesize) == "222c168d218095610dd47f14acf9b0dbb961a1adb96aa3d7ffc21066de95cf03"
}

rule MalwareBazaar_Prometei_011_f48a5283
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f48a52834c970ef6ac78e936d0997e54e8da53ece451af78291e0de6c86973bb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:27:04"
  condition:
    hash.sha256(0, filesize) == "f48a52834c970ef6ac78e936d0997e54e8da53ece451af78291e0de6c86973bb"
}

rule MalwareBazaar_Prometei_012_99b41fde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99b41fde6df04a8d09a2cc3e7b5d951ebb35e5b7fb9d913730a8fa61ca131585"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:17:03"
  condition:
    hash.sha256(0, filesize) == "99b41fde6df04a8d09a2cc3e7b5d951ebb35e5b7fb9d913730a8fa61ca131585"
}

rule MalwareBazaar_Prometei_013_3aa3cdb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3aa3cdb48f23818f011146cfaf2a1de1f44097c4cf07b4a55d04e47165ef1e8c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:15:08"
  condition:
    hash.sha256(0, filesize) == "3aa3cdb48f23818f011146cfaf2a1de1f44097c4cf07b4a55d04e47165ef1e8c"
}

rule MalwareBazaar_unknown_014_900fdaf3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "900fdaf3b77e3736a19d84fa5068236d858e4dd101cc50afc02d614379ea3fa3"
    family = "unknown"
    file_name = "main_mpsl"
    file_type = "elf"
    first_seen = "2026-11-29 06:15:06"
  condition:
    hash.sha256(0, filesize) == "900fdaf3b77e3736a19d84fa5068236d858e4dd101cc50afc02d614379ea3fa3"
}

rule MalwareBazaar_Prometei_015_25fa3cfc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25fa3cfcd793e3a7fcdfd5ef68bf1f5bc50f81b72ae64ddeb285c06506954b0a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:07:06"
  condition:
    hash.sha256(0, filesize) == "25fa3cfcd793e3a7fcdfd5ef68bf1f5bc50f81b72ae64ddeb285c06506954b0a"
}

rule MalwareBazaar_unknown_016_61fbe595
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61fbe595f2ce68b36d52ffcebdc76c34c52407d6f79b09048028a2dee5170525"
    family = "unknown"
    file_name = "main_arm5"
    file_type = "elf"
    first_seen = "2026-11-29 06:07:04"
  condition:
    hash.sha256(0, filesize) == "61fbe595f2ce68b36d52ffcebdc76c34c52407d6f79b09048028a2dee5170525"
}

rule MalwareBazaar_unknown_017_b71b3cf4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc"
    family = "unknown"
    file_name = "b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc"
    file_type = "elf"
    first_seen = "2026-11-29 06:06:05"
  condition:
    hash.sha256(0, filesize) == "b71b3cf4bc7e4dfb300cd6f11c54a0c2bd1fee8025d53ce99f0d25085ea3ffbc"
}

rule MalwareBazaar_unknown_018_1d7ac921
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b"
    family = "unknown"
    file_name = "1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b"
    file_type = "elf"
    first_seen = "2026-11-29 06:06:02"
  condition:
    hash.sha256(0, filesize) == "1d7ac9218e116160bdd82e4f3ac28eea96596ca2cc0ed68520b5cf5a23f7a46b"
}

rule MalwareBazaar_unknown_019_ee99b983
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee99b9839cbc741cec8463cd4827c1aa1fa5ce56f8f030ff24dbe86ed8855185"
    family = "unknown"
    file_name = "b_x86_64"
    file_type = "elf"
    first_seen = "2026-11-29 06:01:06"
  condition:
    hash.sha256(0, filesize) == "ee99b9839cbc741cec8463cd4827c1aa1fa5ce56f8f030ff24dbe86ed8855185"
}

rule MalwareBazaar_Prometei_020_295b8707
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "295b870745b861d1e4aa9baa4a3b233a6df42deb3b2bf25ca7a59c9352d0cf6e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 06:01:03"
  condition:
    hash.sha256(0, filesize) == "295b870745b861d1e4aa9baa4a3b233a6df42deb3b2bf25ca7a59c9352d0cf6e"
}

rule MalwareBazaar_unknown_021_74f25b23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74f25b23e5c8a366f8d4d7b3d0958ca5fc0304d82835f76d1eeba250356a3d46"
    family = "unknown"
    file_name = "main_mips"
    file_type = "elf"
    first_seen = "2026-11-29 06:00:06"
  condition:
    hash.sha256(0, filesize) == "74f25b23e5c8a366f8d4d7b3d0958ca5fc0304d82835f76d1eeba250356a3d46"
}

rule MalwareBazaar_unknown_022_94b4a699
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94b4a699ba11c61031bf0a806c1db852b12050058cc6f1f3e093457b01ad6af2"
    family = "unknown"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-11-29 05:57:05"
  condition:
    hash.sha256(0, filesize) == "94b4a699ba11c61031bf0a806c1db852b12050058cc6f1f3e093457b01ad6af2"
}

rule MalwareBazaar_unknown_023_a9a0edab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9a0edab7c35270425004e22b4cd3e8b32908a770d9f52b670eb4ebcbdef7cca"
    family = "unknown"
    file_name = "ppc64"
    file_type = "elf"
    first_seen = "2026-11-29 05:56:07"
  condition:
    hash.sha256(0, filesize) == "a9a0edab7c35270425004e22b4cd3e8b32908a770d9f52b670eb4ebcbdef7cca"
}

rule MalwareBazaar_unknown_024_e2e4c447
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2e4c4473eefef224b19752e160d648cf1043dad620a7db54e47d698e3ace6aa"
    family = "unknown"
    file_name = "b_armv7l"
    file_type = "elf"
    first_seen = "2026-11-29 05:56:04"
  condition:
    hash.sha256(0, filesize) == "e2e4c4473eefef224b19752e160d648cf1043dad620a7db54e47d698e3ace6aa"
}

rule MalwareBazaar_unknown_025_8a08bd2f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a08bd2fe19f49c2a06ab7b06343dc27fcda76421edc9f0a5678257b3a202581"
    family = "unknown"
    file_name = "boot.sh"
    file_type = "sh"
    first_seen = "2026-11-29 05:28:08"
  condition:
    hash.sha256(0, filesize) == "8a08bd2fe19f49c2a06ab7b06343dc27fcda76421edc9f0a5678257b3a202581"
}

rule MalwareBazaar_WannaCry_026_826e1089
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10"
    family = "WannaCry"
    file_name = "826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10"
    file_type = "exe"
    first_seen = "2026-11-29 05:15:30"
  condition:
    hash.sha256(0, filesize) == "826e1089e83a3802c831b77a3a65e5063b20427b8a4461da6ae7faf93e405d10"
}

rule MalwareBazaar_WannaCry_027_6750d98e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac"
    family = "WannaCry"
    file_name = "6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac"
    file_type = "exe"
    first_seen = "2026-11-29 05:15:20"
  condition:
    hash.sha256(0, filesize) == "6750d98e7a91b91406136dbdb3d6f55725003a2f5ab7d69c1196e7f9207712ac"
}

rule MalwareBazaar_unknown_028_b907a8f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560"
    family = "unknown"
    file_name = "b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560"
    file_type = "elf"
    first_seen = "2026-11-29 05:08:41"
  condition:
    hash.sha256(0, filesize) == "b907a8f9be45cd8d7f1c36814d3a7a3f500a6832a12926796f0340217e136560"
}

rule MalwareBazaar_unknown_029_817a6d5d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "817a6d5d043e84024e02cf9918dcf53456dfe9ddae8bfa934931e312070b9164"
    family = "unknown"
    file_name = "b_armv6l"
    file_type = "elf"
    first_seen = "2026-11-29 04:50:05"
  condition:
    hash.sha256(0, filesize) == "817a6d5d043e84024e02cf9918dcf53456dfe9ddae8bfa934931e312070b9164"
}

rule MalwareBazaar_unknown_030_8414bc88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8414bc880c6cede47f2e05e39880e96d9705b6a1ae2d61cd02b3df365cea7390"
    family = "unknown"
    file_name = "b_i686"
    file_type = "elf"
    first_seen = "2026-11-29 04:35:05"
  condition:
    hash.sha256(0, filesize) == "8414bc880c6cede47f2e05e39880e96d9705b6a1ae2d61cd02b3df365cea7390"
}

rule MalwareBazaar_Mirai_031_dc3d00e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc3d00e793b2ff03f901ea71ab8372a37068f07d1c585cae18cf336d02b3d24c"
    family = "Mirai"
    file_name = "bin.sh"
    file_type = "elf"
    first_seen = "2026-11-29 04:18:03"
  condition:
    hash.sha256(0, filesize) == "dc3d00e793b2ff03f901ea71ab8372a37068f07d1c585cae18cf336d02b3d24c"
}

rule MalwareBazaar_unknown_032_af2c7199
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af2c7199d579a63d7df11503ac8b65826240fa4a0d8c376aeb24ff230b9f03ec"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-11-29 03:38:10"
  condition:
    hash.sha256(0, filesize) == "af2c7199d579a63d7df11503ac8b65826240fa4a0d8c376aeb24ff230b9f03ec"
}

rule MalwareBazaar_unknown_033_fb0be85c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb0be85cb7a4779b8cadbf8f826848895cf0475e8af5d1481695350eb9b52397"
    family = "unknown"
    file_name = "국세환급금지급통지서.lnk"
    file_type = "lnk"
    first_seen = "2026-11-29 03:33:36"
  condition:
    hash.sha256(0, filesize) == "fb0be85cb7a4779b8cadbf8f826848895cf0475e8af5d1481695350eb9b52397"
}

rule MalwareBazaar_unknown_034_89835a53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89835a534b2096234933f9aba56e5a54f6ed8b436fe5bc4b568de05c25670c0d"
    family = "unknown"
    file_name = "89835a534b209623.bin"
    file_type = "elf"
    first_seen = "2026-11-29 03:31:37"
  condition:
    hash.sha256(0, filesize) == "89835a534b2096234933f9aba56e5a54f6ed8b436fe5bc4b568de05c25670c0d"
}

rule MalwareBazaar_unknown_035_5ecb725d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0"
    family = "unknown"
    file_name = "5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0.exe"
    file_type = "exe"
    first_seen = "2026-11-29 03:14:04"
  condition:
    hash.sha256(0, filesize) == "5ecb725d2556d51f6387be260ac7fe37f91c6bc0a37887f32501876eba29f1c0"
}

rule MalwareBazaar_Prometei_036_e834bba9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7"
    family = "Prometei"
    file_name = "e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7"
    file_type = "elf"
    first_seen = "2026-11-29 03:09:40"
  condition:
    hash.sha256(0, filesize) == "e834bba95d475f06791d6485572f609596196ffff4d28a6abfbf4ff871ae29d7"
}

rule MalwareBazaar_unknown_037_3c2b33e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7"
    family = "unknown"
    file_name = "lnx_relay.upx"
    file_type = "elf"
    first_seen = "2026-11-29 03:09:21"
  condition:
    hash.sha256(0, filesize) == "3c2b33e46944de1c2272f90e7273a070298e6412fbfd429a7dfc8300124c83b7"
}

rule MalwareBazaar_unknown_038_c8394df9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156"
    family = "unknown"
    file_name = "lnx_relay.upx"
    file_type = "elf"
    first_seen = "2026-11-29 03:08:25"
  condition:
    hash.sha256(0, filesize) == "c8394df92710328d785b8581a90f856d09f9f0907c94250092b752626ef72156"
}

rule MalwareBazaar_unknown_039_fa0e3636
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa0e3636d7bdbfd015954d6abe27aec3bf76afe6c410dc0bd66903aef5ad2a27"
    family = "unknown"
    file_name = "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
    file_type = "exe"
    first_seen = "2026-11-29 02:55:20"
  condition:
    hash.sha256(0, filesize) == "fa0e3636d7bdbfd015954d6abe27aec3bf76afe6c410dc0bd66903aef5ad2a27"
}

rule MalwareBazaar_Prometei_040_a17d7086
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873"
    family = "Prometei"
    file_name = "a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873"
    file_type = "elf"
    first_seen = "2026-11-29 02:54:40"
  condition:
    hash.sha256(0, filesize) == "a17d708693fc13d9b594dd8cf90ad966b0638bee941bad3ac3ea32a567aae873"
}

rule MalwareBazaar_unknown_041_840f20ba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
    family = "unknown"
    file_name = "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
    file_type = "exe"
    first_seen = "2026-11-29 02:54:29"
  condition:
    hash.sha256(0, filesize) == "840f20baae021c2aa3d20fc3f80cfe4d699f0e05190c49d9a694f3ecb3e76c3b"
}

rule MalwareBazaar_VShell_042_29373dd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9"
    family = "VShell"
    file_name = "29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:44:02"
  condition:
    hash.sha256(0, filesize) == "29373dd90175724bac7e20379cf4f31250e5c5f9962c325b3e1149b2743765e9"
}

rule MalwareBazaar_Snowlight_043_423a86e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4"
    family = "Snowlight"
    file_name = "423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:43:58"
  condition:
    hash.sha256(0, filesize) == "423a86e8071d572e7ca257de07b3d0f28de140f8f59d375bf5b0ba87610bd5d4"
}

rule MalwareBazaar_unknown_044_5f988117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c"
    family = "unknown"
    file_name = "5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:43:53"
  condition:
    hash.sha256(0, filesize) == "5f988117f1da6c4d6096828d17295cbb8e7a10824f6851707c2d89745f7ab08c"
}

rule MalwareBazaar_Mirai_045_1a45aac9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5"
    family = "Mirai"
    file_name = "1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:26"
  condition:
    hash.sha256(0, filesize) == "1a45aac95ed13dfd45b9f7685b96cc801e5f103259cd235a6e0dfbd1596732b5"
}

rule MalwareBazaar_Mirai_046_dc6fe183
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5"
    family = "Mirai"
    file_name = "dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:21"
  condition:
    hash.sha256(0, filesize) == "dc6fe183b5e64fbcfdc9029949bfabd3ec5f508c5e707617f26c5448860050c5"
}

rule MalwareBazaar_Snowlight_047_b5087ebc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71"
    family = "Snowlight"
    file_name = "b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:15"
  condition:
    hash.sha256(0, filesize) == "b5087ebc6dad099f02e341d1b49d491abfa41a028963c0e36db282a55ce82b71"
}

rule MalwareBazaar_Snowlight_048_787d187e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e"
    family = "Snowlight"
    file_name = "787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:41:11"
  condition:
    hash.sha256(0, filesize) == "787d187e8ad140f3c6a7c6868dce971732e1da40fed410b8d5ac95b83d89063e"
}

rule MalwareBazaar_Snowlight_049_09f98767
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a"
    family = "Snowlight"
    file_name = "09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:40:11"
  condition:
    hash.sha256(0, filesize) == "09f987672d51b01263bf98b93481f3cefaf68b3ca9ad920e6c5478eeaf116c7a"
}

rule MalwareBazaar_unknown_050_27d548cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9"
    family = "unknown"
    file_name = "27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:39:09"
  condition:
    hash.sha256(0, filesize) == "27d548cf66c185bd2bda5ca753f2ca96200111cf575c65368f5c0305ee8e4bf9"
}

rule MalwareBazaar_Mirai_051_a968a22f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96"
    family = "Mirai"
    file_name = "a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:39:05"
  condition:
    hash.sha256(0, filesize) == "a968a22fa225637a80bf232c70d1a5440af53191ab08fdbcd6deafec754d9e96"
}

rule MalwareBazaar_Mirai_052_5fe9d0b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e"
    family = "Mirai"
    file_name = "5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:38:59"
  condition:
    hash.sha256(0, filesize) == "5fe9d0b365e6e5adc2a5d2cf28708fca7381d329af98a9c04da41fa352ca3c6e"
}

rule MalwareBazaar_Snowlight_053_a6fb570f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643"
    family = "Snowlight"
    file_name = "a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:38:54"
  condition:
    hash.sha256(0, filesize) == "a6fb570f78ecb2af854908755bd6da5c4e75c0d76af946e8bb940a13b46a9643"
}

rule MalwareBazaar_Mirai_054_4446cd06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1"
    family = "Mirai"
    file_name = "4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:36:36"
  condition:
    hash.sha256(0, filesize) == "4446cd066ec797d90c0a6705dea5527a8f47ac484adfa9e000944826974219f1"
}

rule MalwareBazaar_Mirai_055_34385bc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f"
    family = "Mirai"
    file_name = "34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:36:31"
  condition:
    hash.sha256(0, filesize) == "34385bc6ed8b1bb923ca22d6a3d5fafcbbb3c644a4f19622f774807296db4b9f"
}

rule MalwareBazaar_Mirai_056_8c098c6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec"
    family = "Mirai"
    file_name = "8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:36:15"
  condition:
    hash.sha256(0, filesize) == "8c098c6c2535dff910a2e317424475d3da572092d4bd4ac407bb536935e974ec"
}

rule MalwareBazaar_unknown_057_617a5ccc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7"
    family = "unknown"
    file_name = "617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:36:10"
  condition:
    hash.sha256(0, filesize) == "617a5ccc00a6747c053d911fec500d39f3ec941ca2b1f6f3f5faffb2b43b4db7"
}

rule MalwareBazaar_RemusStealer_058_9cecc7c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8"
    family = "RemusStealer"
    file_name = "9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:34:03"
  condition:
    hash.sha256(0, filesize) == "9cecc7c79946db36976e6f7b27c9165705058ae74f6f3e6553b13133e9dc2ec8"
}

rule MalwareBazaar_unknown_059_14c8dafc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db"
    family = "unknown"
    file_name = "14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:33:55"
  condition:
    hash.sha256(0, filesize) == "14c8dafc5f3ad04f07566b8dde8939fd00c3a8b44233b5622821170a3f3024db"
}

rule MalwareBazaar_Mirai_060_8e27e8b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f"
    family = "Mirai"
    file_name = "8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:31:04"
  condition:
    hash.sha256(0, filesize) == "8e27e8b23148d2c209f35b7742aa712e4cab6f235ecb631d7402885a72404b4f"
}

rule MalwareBazaar_unknown_061_298fbd37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "298fbd37bd095c2fb15cf2eb742be22ba2679027f692e8bf25e392273844259c"
    family = "unknown"
    file_name = "sshd"
    file_type = "elf"
    first_seen = "2026-11-29 02:28:23"
  condition:
    hash.sha256(0, filesize) == "298fbd37bd095c2fb15cf2eb742be22ba2679027f692e8bf25e392273844259c"
}

rule MalwareBazaar_unknown_062_bd2199a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d"
    family = "unknown"
    file_name = "bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:21:06"
  condition:
    hash.sha256(0, filesize) == "bd2199a1e140c20936bd7e1331f22cebcfb8d010fb9d88a882f636208d98704d"
}

rule MalwareBazaar_Snowlight_063_0ff8cb52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434"
    family = "Snowlight"
    file_name = "0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:20:01"
  condition:
    hash.sha256(0, filesize) == "0ff8cb5278bc3ff990e046cc5e837f912512e8f0b1b4a72d7dbc38c08f547434"
}

rule MalwareBazaar_Snowlight_064_a6429f83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46"
    family = "Snowlight"
    file_name = "a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:19:05"
  condition:
    hash.sha256(0, filesize) == "a6429f83506a16b2d9d25f88c72a6fd3d6c327f906a2f32973e695a32d91ae46"
}

rule MalwareBazaar_Snowlight_065_a8a0d9ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8"
    family = "Snowlight"
    file_name = "a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:16:08"
  condition:
    hash.sha256(0, filesize) == "a8a0d9ed3bf9c305a5d3175456571d4aad26b747403ff23ff4203f11afecb7d8"
}

rule MalwareBazaar_Snowlight_066_c2a52ead
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79"
    family = "Snowlight"
    file_name = "c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:16:04"
  condition:
    hash.sha256(0, filesize) == "c2a52eadb76066a574afe475a27da0c0377eb4afdc98e7964606505437a8ec79"
}

rule MalwareBazaar_Mirai_067_e481b984
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5"
    family = "Mirai"
    file_name = "e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:14:04"
  condition:
    hash.sha256(0, filesize) == "e481b9845296b16be0b74c09d3920f01da4419b5b637ed18eea503d48c4266d5"
}

rule MalwareBazaar_unknown_068_13426f63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799"
    family = "unknown"
    file_name = "13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:13:59"
  condition:
    hash.sha256(0, filesize) == "13426f6341520b0c4e9b62633ba056842f8dd2ddd46a17b84420306998495799"
}

rule MalwareBazaar_unknown_069_056fffc6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f"
    family = "unknown"
    file_name = "056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:10:18"
  condition:
    hash.sha256(0, filesize) == "056fffc6463e4c64541931a292ad7d153cbb4d19e2b2bdc9341807adf9305c2f"
}

rule MalwareBazaar_unknown_070_b56d00e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d"
    family = "unknown"
    file_name = "b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:10:14"
  condition:
    hash.sha256(0, filesize) == "b56d00e74a2070138bd95cb6f9e6c401faaec0fcce0353818168969f1307519d"
}

rule MalwareBazaar_unknown_071_1a6c0894
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529"
    family = "unknown"
    file_name = "1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:06:17"
  condition:
    hash.sha256(0, filesize) == "1a6c0894ccd116956677726bcb5c0db798a6f103efaff47140c2520dc2fc3529"
}

rule MalwareBazaar_unknown_072_3b96162d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91"
    family = "unknown"
    file_name = "3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:06:10"
  condition:
    hash.sha256(0, filesize) == "3b96162dce0a7b44d0167f942cf362b427d7b15decf3b5cb2f3746ef245eca91"
}

rule MalwareBazaar_CoinMiner_073_c3801907
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e"
    family = "CoinMiner"
    file_name = "c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e.exe"
    file_type = "exe"
    first_seen = "2026-11-29 02:05:15"
  condition:
    hash.sha256(0, filesize) == "c3801907ac0611888348d3d14c86253b635135325289be7caf3757ce38f3ef7e"
}

rule MalwareBazaar_Snowlight_074_b04c5f11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f"
    family = "Snowlight"
    file_name = "b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f.elf"
    file_type = "elf"
    first_seen = "2026-11-29 02:05:07"
  condition:
    hash.sha256(0, filesize) == "b04c5f11b41c222341f8f9d4cc4e29d069455f9a618408e7497ef284f5868b1f"
}

rule MalwareBazaar_QuasarRAT_075_b4e2851b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65"
    family = "QuasarRAT"
    file_name = "b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:24:15"
  condition:
    hash.sha256(0, filesize) == "b4e2851b90b8b5d991bb421d03e7fa5ab5e7836316c0ad36a49eca881ef13f65"
}

rule MalwareBazaar_QuasarRAT_076_356c8f14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d"
    family = "QuasarRAT"
    file_name = "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:24:09"
  condition:
    hash.sha256(0, filesize) == "356c8f14835b59639b801f6cb3ac58ff3a0b839c21b3be1d4a5b94068dc9136d"
}

rule MalwareBazaar_QuasarRAT_077_68784263
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0"
    family = "QuasarRAT"
    file_name = "68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:24:04"
  condition:
    hash.sha256(0, filesize) == "68784263fe353fcc06b1ed4b6c286511e8cbcca5570ccdd7e86e3e02a6076af0"
}

rule MalwareBazaar_QuasarRAT_078_f2855b8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1"
    family = "QuasarRAT"
    file_name = "f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1.exe"
    file_type = "exe"
    first_seen = "2026-11-29 01:23:58"
  condition:
    hash.sha256(0, filesize) == "f2855b8f7715aa39dfa163da3551cf4758f396764115fb8950c79e9a653748e1"
}

rule MalwareBazaar_unknown_079_fa92c95c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa92c95c424f7b50deca9ba04d893ab977e5b43a0254b6017210c3e41680a74c"
    family = "unknown"
    file_name = "macho_fa92c95c424f.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:23:50"
  condition:
    hash.sha256(0, filesize) == "fa92c95c424f7b50deca9ba04d893ab977e5b43a0254b6017210c3e41680a74c"
}

rule MalwareBazaar_unknown_080_e283c7d7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e283c7d75d73e54541df66dfe56ce0d7af501580ea7fc4e6b05e27cc50324e78"
    family = "unknown"
    file_name = "macho_e283c7d75d73.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:22:56"
  condition:
    hash.sha256(0, filesize) == "e283c7d75d73e54541df66dfe56ce0d7af501580ea7fc4e6b05e27cc50324e78"
}

rule MalwareBazaar_unknown_081_ca594668
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca594668d363bd9d20cd0b1b40f70ee319649b21aa5b2c528d27c3c4d1d8e703"
    family = "unknown"
    file_name = "macho_ca594668d363.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:21:43"
  condition:
    hash.sha256(0, filesize) == "ca594668d363bd9d20cd0b1b40f70ee319649b21aa5b2c528d27c3c4d1d8e703"
}

rule MalwareBazaar_unknown_082_b3ccca83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3ccca833ee6b3b6512e0cb20343a2709566c8d6c6c370abd1286bda0b65a637"
    family = "unknown"
    file_name = "macho_b3ccca833ee6.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:20:27"
  condition:
    hash.sha256(0, filesize) == "b3ccca833ee6b3b6512e0cb20343a2709566c8d6c6c370abd1286bda0b65a637"
}

rule MalwareBazaar_unknown_083_6a22d1d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a22d1d36d28600a812e47f29e9e9fd8a0f813e47fdbfe4084aa0b6c24fc43b0"
    family = "unknown"
    file_name = "macho_6a22d1d36d28.bin"
    file_type = "macho"
    first_seen = "2026-11-29 01:19:13"
  condition:
    hash.sha256(0, filesize) == "6a22d1d36d28600a812e47f29e9e9fd8a0f813e47fdbfe4084aa0b6c24fc43b0"
}

rule MalwareBazaar_unknown_084_98e26052
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7"
    family = "unknown"
    file_name = "kswapd0"
    file_type = "elf"
    first_seen = "2026-11-29 00:57:21"
  condition:
    hash.sha256(0, filesize) == "98e26052157cc8bad989fd2eceab0df0b3e48729c63490b2e936a1944b1146f7"
}

rule MalwareBazaar_Mirai_085_171fcc70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3"
    family = "Mirai"
    file_name = "sora.mips"
    file_type = "elf"
    first_seen = "2026-11-29 00:56:37"
  condition:
    hash.sha256(0, filesize) == "171fcc709ece48829360e77fff80e4ba03a17ff5cf99677c78b6735e2ceeebc3"
}

rule MalwareBazaar_Mirai_086_be4eec00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e"
    family = "Mirai"
    file_name = "sora.armv4l"
    file_type = "elf"
    first_seen = "2026-11-29 00:56:35"
  condition:
    hash.sha256(0, filesize) == "be4eec00cbbeab56d7f382b0b8308fd453fe98d182d36f6d90f419235bb7b75e"
}

rule MalwareBazaar_Mirai_087_3d39b4ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921"
    family = "Mirai"
    file_name = "sora.armv6l"
    file_type = "elf"
    first_seen = "2026-11-29 00:56:33"
  condition:
    hash.sha256(0, filesize) == "3d39b4ac20bd628635b832b9fc6508bd3799021f2d6084cd2168765ccce01921"
}

rule MalwareBazaar_Mirai_088_fa198c18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f"
    family = "Mirai"
    file_name = "f5_mips"
    file_type = "elf"
    first_seen = "2026-11-29 00:55:23"
  condition:
    hash.sha256(0, filesize) == "fa198c186041f6c704c4b19bbab5452b2b7f3daa0985e734943966990e011e5f"
}

rule MalwareBazaar_Mirai_089_3fdc667e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fdc667effb850f4fb5172a138fecee5e7eeb17f8b1061abb4829dee2576fc13"
    family = "Mirai"
    file_name = "f5_mips"
    file_type = "elf"
    first_seen = "2026-11-29 00:55:05"
  condition:
    hash.sha256(0, filesize) == "3fdc667effb850f4fb5172a138fecee5e7eeb17f8b1061abb4829dee2576fc13"
}

rule MalwareBazaar_Prometei_090_23f2c80a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23f2c80a167ba8d42aef53d1c748d97f1f9852df9a1d697e1f2f5b0e52e3689d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:38:04"
  condition:
    hash.sha256(0, filesize) == "23f2c80a167ba8d42aef53d1c748d97f1f9852df9a1d697e1f2f5b0e52e3689d"
}

rule MalwareBazaar_unknown_091_e63d3266
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8"
    family = "unknown"
    file_name = "e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8"
    file_type = "elf"
    first_seen = "2026-11-29 00:34:57"
  condition:
    hash.sha256(0, filesize) == "e63d32662bff5bf2c11c5ebdf9eb05bbcaa773d2960b8851c9522ed37285f5c8"
}

rule MalwareBazaar_Prometei_092_3595ccc8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3595ccc8a7cbaa488a384e7f3fc15442655011a76645173f795e497c9fdae683"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:32:04"
  condition:
    hash.sha256(0, filesize) == "3595ccc8a7cbaa488a384e7f3fc15442655011a76645173f795e497c9fdae683"
}

rule MalwareBazaar_Mirai_093_0eaafa44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0eaafa44d29e19fcfc2fdb14f1b4a37106e42184a361b819b95c2dc400770673"
    family = "Mirai"
    file_name = "Mddos.mpsl"
    file_type = "elf"
    first_seen = "2026-11-29 00:29:03"
  condition:
    hash.sha256(0, filesize) == "0eaafa44d29e19fcfc2fdb14f1b4a37106e42184a361b819b95c2dc400770673"
}

rule MalwareBazaar_Prometei_094_dfa9fb16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dfa9fb169094da2bbe752f7657ce58d3dc171024b98650cdc3230125dc41f8be"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:25:03"
  condition:
    hash.sha256(0, filesize) == "dfa9fb169094da2bbe752f7657ce58d3dc171024b98650cdc3230125dc41f8be"
}

rule MalwareBazaar_Mirai_095_04d8d377
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e"
    family = "Mirai"
    file_name = "honeypot-sample-04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e"
    file_type = "elf"
    first_seen = "2026-11-29 00:15:30"
  condition:
    hash.sha256(0, filesize) == "04d8d377cfb4a1503755a2fac0b1d602b18a9d6bd58e15bc1b34dceb644b3f2e"
}

rule MalwareBazaar_Prometei_096_79d7f30d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79d7f30d9c745d161f5c4db471909bb5eeac1736615ad53331fc960b16c7f96a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:00:13"
  condition:
    hash.sha256(0, filesize) == "79d7f30d9c745d161f5c4db471909bb5eeac1736615ad53331fc960b16c7f96a"
}

rule MalwareBazaar_Prometei_097_49febeca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49febeca3c38877daa974d33a04f88515c18182e625a28a1422fc1300ae4f7cc"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:00:10"
  condition:
    hash.sha256(0, filesize) == "49febeca3c38877daa974d33a04f88515c18182e625a28a1422fc1300ae4f7cc"
}

rule MalwareBazaar_Prometei_098_01733e70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01733e70a58105a4c87c3a269c13dffe201fe3ae9863199655a31f8783b50892"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-29 00:00:07"
  condition:
    hash.sha256(0, filesize) == "01733e70a58105a4c87c3a269c13dffe201fe3ae9863199655a31f8783b50892"
}

rule MalwareBazaar_Prometei_099_88e4677f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88e4677fea11498fbd71c681ce3e5b7f8f25d5f64e2f462d1c9fd60d4ed2b80a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-28 23:56:03"
  condition:
    hash.sha256(0, filesize) == "88e4677fea11498fbd71c681ce3e5b7f8f25d5f64e2f462d1c9fd60d4ed2b80a"
}

rule MalwareBazaar_unknown_100_4c9ea179
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c9ea1794d88f3fcb9695e1134c8b35f82bf7d91e09946f97eff041519ed0d51"
    family = "unknown"
    file_name = "socksd"
    file_type = "elf"
    first_seen = "2026-11-28 23:32:22"
  condition:
    hash.sha256(0, filesize) == "4c9ea1794d88f3fcb9695e1134c8b35f82bf7d91e09946f97eff041519ed0d51"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
