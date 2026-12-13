# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-13

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 662 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 662 |
| Unique family labels | 4 |
| Unique file types | 4 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 53 |
| unknown | 39 |
| Prometei | 7 |
| VisionBot | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 95 |
| sh | 3 |
| html | 1 |
| js | 1 |

## Per-Sample Analysis

### Sample 1: `43af03a3bb65c520`

| Field | Value |
|---|---|
| SHA-256 | `43af03a3bb65c520f01df04d4a2c45d4a34417ed1242d3dac701480e2940bb17` |
| Family label | `unknown` |
| File name | `dlr.m68k` |
| File type | `elf` |
| First seen | `2026-12-13 13:34:33` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `389b115e393f5b5810d633c24eac6fa0` |
| SHA-1 | `dab554381abfb90d1b563e88a7994160a0463a09` |
| SHA-256 | `43af03a3bb65c520f01df04d4a2c45d4a34417ed1242d3dac701480e2940bb17` |
| SHA3-384 | `c07425f4b176aaeaaf3c3431c02912965534e5fd018bcae25fafbf76d2b313a93b5d9ba8baf4e1bbd7aafe674b785e6a` |
| TLSH | `T18CE36D86A4115F2CF88A96F941330F08A911A39970B30B1BF566FCE7FD7219A9F0ED51` |
| SSDEEP | `3072:jVa97yQx6jdhOy+PRYi76ST8rV5l/0r8ZcHy618I92rwoHe:3Qx6Boy+PRF25l/0oZcdJ2rpHe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_43af03a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43af03a3bb65c520f01df04d4a2c45d4a34417ed1242d3dac701480e2940bb17"
    family = "unknown"
    file_name = "dlr.m68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:34:33"
  condition:
    hash.sha256(0, filesize) == "43af03a3bb65c520f01df04d4a2c45d4a34417ed1242d3dac701480e2940bb17"
}
```

### Sample 2: `b5989cf28a1fd6bc`

| Field | Value |
|---|---|
| SHA-256 | `b5989cf28a1fd6bcb6af186497b123b066129f04c678c82509d02bbc31df6977` |
| Family label | `unknown` |
| File name | `dlr.sh4` |
| File type | `elf` |
| First seen | `2026-12-13 13:34:31` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb94189581b11ad175bb983fe691fc1d` |
| SHA-1 | `17ca53eb0495abace3cd896f69580415d92b38bd` |
| SHA-256 | `b5989cf28a1fd6bcb6af186497b123b066129f04c678c82509d02bbc31df6977` |
| SHA3-384 | `b5f232454dd432996961b375f31951f56580943275ca5bf803f9ae2466d5be72305c6bc131651e7cb3b80fb1a6ebc517` |
| TLSH | `T16DD3BE71D0F4E9B0C25407307161A93C5773942865672FF7E689CAAA208BFE8B52D3B7` |
| SSDEEP | `3072:lVNNphRp1SAX2kYxKs9zponcHG5DzwwdyL+ok1RvSD/:lVNNphRzSAqKU4cHG5HYQ6D` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_b5989cf2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5989cf28a1fd6bcb6af186497b123b066129f04c678c82509d02bbc31df6977"
    family = "unknown"
    file_name = "dlr.sh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:34:31"
  condition:
    hash.sha256(0, filesize) == "b5989cf28a1fd6bcb6af186497b123b066129f04c678c82509d02bbc31df6977"
}
```

### Sample 3: `f3ef0a41e3bdc8bd`

| Field | Value |
|---|---|
| SHA-256 | `f3ef0a41e3bdc8bd94cad801a12f8d24992dfb96f3f25f46501aa86fb42e4b80` |
| Family label | `unknown` |
| File name | `ib.sh` |
| File type | `sh` |
| First seen | `2026-12-13 13:32:37` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d2d071e6c4c9c6d7b1819c102dc7df6` |
| SHA-1 | `d7365772ac7ef6c53e2376b15d4fb676afd93fae` |
| SHA-256 | `f3ef0a41e3bdc8bd94cad801a12f8d24992dfb96f3f25f46501aa86fb42e4b80` |
| SHA3-384 | `5a80a4ea34b4fd09b7ca621937aa38e5320d1c8043dd72b1cd4e394a576db9de4b39a55d11e81fc86340bd5e89d85c52` |
| TLSH | `T13021E2E3F4309C33F2CA143C6F0A7525AB8E0A2269709C2E64C5FC287C39A4570C5E55` |
| SSDEEP | `24:vsbzz+P6ewF6LEFJX9Sw/14gYFxxXA/EgzewFIFPq6AoUvp6Jp7YU3Bhk:UfKVL8Sw9AXA8g3oUvp6J9hu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_f3ef0a41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3ef0a41e3bdc8bd94cad801a12f8d24992dfb96f3f25f46501aa86fb42e4b80"
    family = "unknown"
    file_name = "ib.sh"
    file_type = "sh"
    first_seen = "2026-12-13 13:32:37"
  condition:
    hash.sha256(0, filesize) == "f3ef0a41e3bdc8bd94cad801a12f8d24992dfb96f3f25f46501aa86fb42e4b80"
}
```

### Sample 4: `b7d9caa324f6914f`

| Field | Value |
|---|---|
| SHA-256 | `b7d9caa324f6914f598b9b54f2699d13de253e4f26e7c569453c32823c2e9fa6` |
| Family label | `unknown` |
| File name | `2` |
| File type | `elf` |
| First seen | `2026-12-13 13:32:33` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5ad20ac68d73a8e9f704d8c2056df1ca` |
| SHA-1 | `66b7d4cc1826b66a3204179a960f4b79e276819a` |
| SHA-256 | `b7d9caa324f6914f598b9b54f2699d13de253e4f26e7c569453c32823c2e9fa6` |
| SHA3-384 | `b9f7668ba1c9eaf055c518175ba90bcfc53028cb76b0f336ca6bfc102e40a42af39f6f22ac96e7a6190da3606c534b9c` |
| TLSH | `T185A5337E1A03A4CE94C1FD638F9BDBDB5DECFC5D429646C8262AD67E140058EE2A01CD` |
| SSDEEP | `49152:1OkLmDRTjzYe1hroDybF0LoNNUcAcddKiFP9TjKqPbK1:15KRTfB1hrpF0ENddKWNjZTI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_b7d9caa3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7d9caa324f6914f598b9b54f2699d13de253e4f26e7c569453c32823c2e9fa6"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-13 13:32:33"
  condition:
    hash.sha256(0, filesize) == "b7d9caa324f6914f598b9b54f2699d13de253e4f26e7c569453c32823c2e9fa6"
}
```

### Sample 5: `7ca19dd0f0a5008e`

| Field | Value |
|---|---|
| SHA-256 | `7ca19dd0f0a5008e5df63a54278087a70a1611552d006271a1d3f65079ef58a0` |
| Family label | `Mirai` |
| File name | `dlr.mips` |
| File type | `elf` |
| First seen | `2026-12-13 13:32:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5cbb8334a661656f742af366a13b6de` |
| SHA-1 | `99aa7a086efbc252754c04586048bf6a7d66dbe9` |
| SHA-256 | `7ca19dd0f0a5008e5df63a54278087a70a1611552d006271a1d3f65079ef58a0` |
| SHA3-384 | `4f2985b8971b34d824e8d31a0587b341c8ef42a1344c40c9d1df6b31ea650d11b6c5047b73d0e5dc3139cdfe9ed8762b` |
| TLSH | `T10304D70E7E309F7CF7AD873947B78D24624823D626E1C185E1ACE9115E6438E241FFA9` |
| TELFHASH | `t1ab21b11c487423f08b715c881aeeefb7e69170df5b262e37ce11e9b9a96d8024d00c0c` |
| SSDEEP | `3072:EWat387vllu4si6Rmc20/7xxh+bzU6lWvsPvzGRc6tQV/t:1aNovLv+1176lWvs3PX/t` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_7ca19dd0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ca19dd0f0a5008e5df63a54278087a70a1611552d006271a1d3f65079ef58a0"
    family = "Mirai"
    file_name = "dlr.mips"
    file_type = "elf"
    first_seen = "2026-12-13 13:32:21"
  condition:
    hash.sha256(0, filesize) == "7ca19dd0f0a5008e5df63a54278087a70a1611552d006271a1d3f65079ef58a0"
}
```

### Sample 6: `d01777311769d1f5`

| Field | Value |
|---|---|
| SHA-256 | `d01777311769d1f5a4abc9b3111b8e8a25781f3fa747640da75cbcdfa3b503d8` |
| Family label | `Mirai` |
| File name | `dlr.mips` |
| File type | `elf` |
| First seen | `2026-12-13 13:31:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37aa550259e5d08ef830f11cd6ab809e` |
| SHA-1 | `b8d6269a7edd3c3064d4b6b2d28071248c8495bc` |
| SHA-256 | `d01777311769d1f5a4abc9b3111b8e8a25781f3fa747640da75cbcdfa3b503d8` |
| SHA3-384 | `3d77130032f3ecf0600718143998b984e96b068ee64f1c65d2babe9df81d8d4add2526e7ef2a548b639ddc628f875309` |
| TLSH | `T1F223F172868607E8D412CD7F972007563EF043329BA3EE4B6B95E7C24B03E59BB856D0` |
| SSDEEP | `768:iIYQO1ZCGn6yJNy28gqRpmWWAFgawXjEX9FeTfRh4SNuEZZg9jRBSsJZ4+kGvJgC:mCGn64QpmWWZBXjgXaRh4SF62sJRkKVx` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_d0177731
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d01777311769d1f5a4abc9b3111b8e8a25781f3fa747640da75cbcdfa3b503d8"
    family = "Mirai"
    file_name = "dlr.mips"
    file_type = "elf"
    first_seen = "2026-12-13 13:31:36"
  condition:
    hash.sha256(0, filesize) == "d01777311769d1f5a4abc9b3111b8e8a25781f3fa747640da75cbcdfa3b503d8"
}
```

### Sample 7: `6ff2578ffc179e42`

| Field | Value |
|---|---|
| SHA-256 | `6ff2578ffc179e42455d9dac9c6a43a6d153d1e1c6f83d743ea52148d8bb99cd` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-13 13:31:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62d101a58cccff5ee29322a874dda789` |
| SHA-1 | `1a625a523401edf331395ec078835fac56e5422b` |
| SHA-256 | `6ff2578ffc179e42455d9dac9c6a43a6d153d1e1c6f83d743ea52148d8bb99cd` |
| SHA3-384 | `c89141963b1f82938f73d6203f7c434efdaea1a8a893d15cc71259964c844c85503b3edb4ac6492386a034170a8c7d22` |
| TLSH | `T1D7F37C227D7A592BC4C4A47A21F78331F1F2634914BCCA1D7DB20D8DEB696103257BBA` |
| SSDEEP | `3072:+2yEWXA5h2lkYR/KcfUbUAFPidNwYvQM72fycBM72a5:WrOS/lXe8yYvQM72fyQM72a5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_6ff2578f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ff2578ffc179e42455d9dac9c6a43a6d153d1e1c6f83d743ea52148d8bb99cd"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-13 13:31:33"
  condition:
    hash.sha256(0, filesize) == "6ff2578ffc179e42455d9dac9c6a43a6d153d1e1c6f83d743ea52148d8bb99cd"
}
```

### Sample 8: `b5a233b143a7e7fb`

| Field | Value |
|---|---|
| SHA-256 | `b5a233b143a7e7fb2957485201991b60cd85d70a68962b50eb56a50d6375b179` |
| Family label | `unknown` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-13 13:31:31` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bb3719c86f90137c512d15644a04fe87` |
| SHA-1 | `fc9c26d0ceae64b6b7abf32952ba97e0d4a56194` |
| SHA-256 | `b5a233b143a7e7fb2957485201991b60cd85d70a68962b50eb56a50d6375b179` |
| SHA3-384 | `8e8e4663c78121dc2e63e3d4f9919b15c18c205ccbfb89f20ebcea247eafb83abf837d4d147e99d44759710426d26c51` |
| TLSH | `T1BDA5333D07B48C79DA9EA8A0159917390F1A97FC2D109507C5DC8FBE3C4A509FA43ABE` |
| SSDEEP | `49152:3XqRuSmyRFaT6n7epXE7H4sELOTrP6IYdrwLtrb7b5hW:1MOTu7epXgdoOPderktv7bPW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_b5a233b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5a233b143a7e7fb2957485201991b60cd85d70a68962b50eb56a50d6375b179"
    family = "unknown"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-13 13:31:31"
  condition:
    hash.sha256(0, filesize) == "b5a233b143a7e7fb2957485201991b60cd85d70a68962b50eb56a50d6375b179"
}
```

### Sample 9: `bf2b5ee99fd3a3f4`

| Field | Value |
|---|---|
| SHA-256 | `bf2b5ee99fd3a3f418e7892d693573ee31d8a18fa1fd2cf8996a63852f03d93f` |
| Family label | `Mirai` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-13 13:28:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b746d78bd15608ea25ab6c4d0e3c151` |
| SHA-1 | `80fc9bdde99a59c129b22ef195a9f11b47ac0a28` |
| SHA-256 | `bf2b5ee99fd3a3f418e7892d693573ee31d8a18fa1fd2cf8996a63852f03d93f` |
| SHA3-384 | `fc64264af9212e568e79252bfdb84dcfe8172fe8a8ba03ffd9a7839c62cc328fc94e3c3e9f9bf45332f26109208223ec` |
| TLSH | `T14E044B4ABD819F21D9D625BBFE5E528D33131BB8D3EA71128D246F2463CA91B0F3B501` |
| TELFHASH | `t1534153988b884efcbbd1816cc1da323adae531bd67151422d15deb1eae139d1b427807` |
| SSDEEP | `3072:YeTmGiLGHv0lYBT342xWJiWnsWPKlYfSnmxaXQ1IDEW+IrfR+3/M72N4MqM72y:YeSGqGP0lYBj4wWrc7mxaXQ1IDb+IA3X` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_bf2b5ee9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf2b5ee99fd3a3f418e7892d693573ee31d8a18fa1fd2cf8996a63852f03d93f"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-13 13:28:32"
  condition:
    hash.sha256(0, filesize) == "bf2b5ee99fd3a3f418e7892d693573ee31d8a18fa1fd2cf8996a63852f03d93f"
}
```

### Sample 10: `583416725928565d`

| Field | Value |
|---|---|
| SHA-256 | `583416725928565dec22bfe262604d9259dd9e0b31c33ffb8f0623523781d52d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 13:27:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4e71605c48f6cd7fbffd12595cd2d9b` |
| SHA-1 | `cf5419b31f36672fa671cbf634ca9e99d54b5ac6` |
| SHA-256 | `583416725928565dec22bfe262604d9259dd9e0b31c33ffb8f0623523781d52d` |
| SHA3-384 | `b9ae82afe31f7523a3cadb70777af5a837890daabf861997c2246c8ec3f41f7cb57ebcb60a6da1256fb08c62c5161b12` |
| TLSH | `T15C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSM:SDjxB4m5n8XlaPWi+d+a4TjxQP4S` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_010_58341672
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "583416725928565dec22bfe262604d9259dd9e0b31c33ffb8f0623523781d52d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:27:35"
  condition:
    hash.sha256(0, filesize) == "583416725928565dec22bfe262604d9259dd9e0b31c33ffb8f0623523781d52d"
}
```

### Sample 11: `f37f4f332790b92f`

| Field | Value |
|---|---|
| SHA-256 | `f37f4f332790b92ff222cd96d81232a473d9e40cf3fb0880f80a989cb3c4566d` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-13 13:27:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ea4921a14420809f08cb83357694e45` |
| SHA-1 | `893df7477d4175b2beb601d835f83ac955cf2aa1` |
| SHA-256 | `f37f4f332790b92ff222cd96d81232a473d9e40cf3fb0880f80a989cb3c4566d` |
| SHA3-384 | `f404d006d6577080d8f36dfc1558482a108554f42e9c5541780940794f6c41950a5a2e82e8d787ea5837ce534aff800b` |
| TLSH | `T113E33B56B9919F21D5C125BBFE2E528D331317B8D3EE72129D246F64638B82B0F3B901` |
| TELFHASH | `t11fc0121182d50dc4a6b5c45d46f556189190b5df520071d50e894daf6e128b7f505b02` |
| SSDEEP | `3072:IWOxJG4R1toNTgACYxSzltvXnDQde/7aPp8VhD3sM72ATdVM72J:IWQGq1toNTgAgPnDQejaha3sM72ATrM2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_f37f4f33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f37f4f332790b92ff222cd96d81232a473d9e40cf3fb0880f80a989cb3c4566d"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:27:32"
  condition:
    hash.sha256(0, filesize) == "f37f4f332790b92ff222cd96d81232a473d9e40cf3fb0880f80a989cb3c4566d"
}
```

### Sample 12: `6f14a56a8f671cd1`

| Field | Value |
|---|---|
| SHA-256 | `6f14a56a8f671cd123720c6428f93d34b8839a59247150953d8bc566c79c6b18` |
| Family label | `Mirai` |
| File name | `dlr.i686` |
| File type | `elf` |
| First seen | `2026-12-13 13:27:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5efd334489ebdd2abcf4a43dd75f88e6` |
| SHA-1 | `ebbde333a5330e8a0d7dcf0e8b5ce5b54a72bd2c` |
| SHA-256 | `6f14a56a8f671cd123720c6428f93d34b8839a59247150953d8bc566c79c6b18` |
| SHA3-384 | `54a96e2ffba7c5e5d61a402fe403985bcb4d2275b97f350ed0d26efac2509e98a34dc01630b4294d705375f807b5aaee` |
| TLSH | `T12AE32A91F58700F6CC174934709BF73FDA72957A80728AADEF989E32C667A01421739E` |
| TELFHASH | `t1dd313af22abe23ec73c8a602920d6a20dd89a077259035a316b359d460fbd427375c7e` |
| SSDEEP | `3072:nYvNVXvYNJdamiCyTS8cn/jicjlhHzeT9XXfV1R9:n2NVXvYNJdamQOn/jljlc9td` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_6f14a56a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f14a56a8f671cd123720c6428f93d34b8839a59247150953d8bc566c79c6b18"
    family = "Mirai"
    file_name = "dlr.i686"
    file_type = "elf"
    first_seen = "2026-12-13 13:27:22"
  condition:
    hash.sha256(0, filesize) == "6f14a56a8f671cd123720c6428f93d34b8839a59247150953d8bc566c79c6b18"
}
```

### Sample 13: `f5dce23119ffb4ff`

| Field | Value |
|---|---|
| SHA-256 | `f5dce23119ffb4fffcad8433197089a1b83ca404b4b31c91b1125f5128a8649f` |
| Family label | `Mirai` |
| File name | `dlr.i686` |
| File type | `elf` |
| First seen | `2026-12-13 13:26:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `edebe10d0b2885392bc8c31e777efa96` |
| SHA-1 | `9ab4c6fba9c9bab4ff51144a4b62e65042e73a2c` |
| SHA-256 | `f5dce23119ffb4fffcad8433197089a1b83ca404b4b31c91b1125f5128a8649f` |
| SHA3-384 | `b65a2e543f9f1fbb50b4261f71bedf8715fec12beecc25e184a3d8f477a5ac0cd44c7b2de17e073b100c77c8c9319bbe` |
| TLSH | `T1CD2301F2A19ECDF2E86511795EEB75472491C94DF4C633C280E8E65AB44AFBB1C08363` |
| SSDEEP | `768:np3dPj7QVZ9b6nsKQlhesfA0sU7IyrIwc0/to6b7lSx8VhmbIWznbcuyD7UtQRjk:v7KTbBFa5yr68tdvemoIWznouy8tyo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_f5dce231
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5dce23119ffb4fffcad8433197089a1b83ca404b4b31c91b1125f5128a8649f"
    family = "Mirai"
    file_name = "dlr.i686"
    file_type = "elf"
    first_seen = "2026-12-13 13:26:31"
  condition:
    hash.sha256(0, filesize) == "f5dce23119ffb4fffcad8433197089a1b83ca404b4b31c91b1125f5128a8649f"
}
```

### Sample 14: `4d7045008b741b02`

| Field | Value |
|---|---|
| SHA-256 | `4d7045008b741b028a4059cc634dfeac51fcd497514b979fa999bada5a20911e` |
| Family label | `unknown` |
| File name | `l9` |
| File type | `elf` |
| First seen | `2026-12-13 13:25:38` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5513104cd2c5352e8fd939bc50b733a` |
| SHA-1 | `301bd94d166a699b9ccd2fc2740b50463defcd7c` |
| SHA-256 | `4d7045008b741b028a4059cc634dfeac51fcd497514b979fa999bada5a20911e` |
| SHA3-384 | `f44a347c7026174c701093db552bedc3a54219d40f4b708bfd1be29be3c273ca3d4b198939a6f449866bb3e32537dc4a` |
| TLSH | `T1877607527B88EE5FD29431354AA7C23873C57D0181F061369A6AF71D1FBF2A0891BDE8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:jMRIYzDgiszUqvWjB086XJYgMpIblEmY+/+HHEt5En:klsKjBp3WnY+/+nEjEn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_4d704500
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d7045008b741b028a4059cc634dfeac51fcd497514b979fa999bada5a20911e"
    family = "unknown"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:38"
  condition:
    hash.sha256(0, filesize) == "4d7045008b741b028a4059cc634dfeac51fcd497514b979fa999bada5a20911e"
}
```

### Sample 15: `5c4f9a6c5a06ebaa`

| Field | Value |
|---|---|
| SHA-256 | `5c4f9a6c5a06ebaa4b461585e2af4f8e117bd38e3304b97070d1012e664e325a` |
| Family label | `unknown` |
| File name | `13` |
| File type | `elf` |
| First seen | `2026-12-13 13:25:34` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `959907cbb5fad568a0d39d0593d29abc` |
| SHA-1 | `47652fda1d7f999066a4bdfc550e4611ddd76d19` |
| SHA-256 | `5c4f9a6c5a06ebaa4b461585e2af4f8e117bd38e3304b97070d1012e664e325a` |
| SHA3-384 | `2d374491bf0c4ea4ea9b986bf152990eb0a872aaa35133a59d6faf45dc942bf55db70207f9c4108c59a5fe564c9f56a4` |
| TLSH | `T1B666F7C1ED91D28AC63D6D31EFD6EFD8D22B2E315C885A4AC9C8F73E1DB214484B55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:shKsmplb2+4OxW4OX6gab5q1VIb7H2eZo30EcmjvgMHKNYgIZV+HHDt5E+:shKsmplb2hOk4C69uIb7gHHQnDjE+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_5c4f9a6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c4f9a6c5a06ebaa4b461585e2af4f8e117bd38e3304b97070d1012e664e325a"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:34"
  condition:
    hash.sha256(0, filesize) == "5c4f9a6c5a06ebaa4b461585e2af4f8e117bd38e3304b97070d1012e664e325a"
}
```

### Sample 16: `ed9cb923969061bd`

| Field | Value |
|---|---|
| SHA-256 | `ed9cb923969061bd132e046ac6de284c7d233e53ea428e3db9a24cb9b0471f60` |
| Family label | `unknown` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-13 13:25:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51614fedc9c7967fbbbf96bcf1417da7` |
| SHA-1 | `e5b0ba160063389881fb61cdadb6624d3b4edd1b` |
| SHA-256 | `ed9cb923969061bd132e046ac6de284c7d233e53ea428e3db9a24cb9b0471f60` |
| SHA3-384 | `699d6d4b23f2fa2b640475388c262c46b266d7d69f98ab679822120fe99a5e02aee6a4d54d3991297b2222afabb155d6` |
| TLSH | `T1D1661887B8C25942C4E83677BCBE81C433631EB99B8652666D05FE383EBE1D90E35714` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:izJk6rryMAFr6jdHYGCm/9HoVo4EkXI3CfYPe1+FRAXlEg5ER:izJv+RrC/uu9Te1+qER` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_ed9cb923
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed9cb923969061bd132e046ac6de284c7d233e53ea428e3db9a24cb9b0471f60"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:29"
  condition:
    hash.sha256(0, filesize) == "ed9cb923969061bd132e046ac6de284c7d233e53ea428e3db9a24cb9b0471f60"
}
```

### Sample 17: `a729fbaa35443664`

| Field | Value |
|---|---|
| SHA-256 | `a729fbaa354436640287442610ba80acded8bb393611bc70f097dc506b9c3d43` |
| Family label | `unknown` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-13 13:25:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `980bcbcda52f43ba1c71bb247bb947da` |
| SHA-1 | `0a0edea2d8f8f1c0084bb1f23f2af3bd27ce14cc` |
| SHA-256 | `a729fbaa354436640287442610ba80acded8bb393611bc70f097dc506b9c3d43` |
| SHA3-384 | `cc24c4566f8bc1d04e1a9064573698c2cde63ca74a0ebe43ab0de1dc43f596611e815c4aa05ffddac3e17738f4454e27` |
| TLSH | `T173566B56FC5D7462D5C876742F7642893238BC489F81C3232614BB7DAEF27688F632A1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:rVxyWXfUTdu0bl2JjpCoikMFhvo0tkF84gsMxxk0MtmE35Eh:rfyWXfUJVlSNCoikM3w0tYCvM9Eh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_a729fbaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a729fbaa354436640287442610ba80acded8bb393611bc70f097dc506b9c3d43"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:25"
  condition:
    hash.sha256(0, filesize) == "a729fbaa354436640287442610ba80acded8bb393611bc70f097dc506b9c3d43"
}
```

### Sample 18: `8ea764149e42161c`

| Field | Value |
|---|---|
| SHA-256 | `8ea764149e42161ce099022d98efa77875d31a4ada98aeacc7dd986334d29a2c` |
| Family label | `unknown` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-13 13:24:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5101a32af75939d9f49f67c35b646fc7` |
| SHA-1 | `f76707b7c5e1c6aee92ff73da9e530771f8b1eb4` |
| SHA-256 | `8ea764149e42161ce099022d98efa77875d31a4ada98aeacc7dd986334d29a2c` |
| SHA3-384 | `58505e54b4fc38c1ba293bf2c80f2104f866a44d777710ecacf2738368de9cfb04440fbe616ec651f477c192f995414e` |
| TLSH | `T14A853308F089B5836A57E349FC7E405968DB86839D99424D903B0FBEFCC4F7586A907B` |
| SSDEEP | `24576:HNNBy47fahrjntMInFMJc+3wL3RBT9zweS1KuLqbVSJkOvKl6f4xZ+nYMQfBe8iD:BZ7fjYQjg1BTcKiumW69MfBe8l8miWJE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_8ea76414
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ea764149e42161ce099022d98efa77875d31a4ada98aeacc7dd986334d29a2c"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-13 13:24:33"
  condition:
    hash.sha256(0, filesize) == "8ea764149e42161ce099022d98efa77875d31a4ada98aeacc7dd986334d29a2c"
}
```

### Sample 19: `cbd7e23d1e4e8894`

| Field | Value |
|---|---|
| SHA-256 | `cbd7e23d1e4e8894f2b711f858b8af51e14cd953f62445d5e1c27068aff645dc` |
| Family label | `unknown` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-13 13:24:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ca8d75be260e74e37c1d45d4f56656bf` |
| SHA-1 | `7399e26f14dd921f3124ae57a98a903fc492ff3b` |
| SHA-256 | `cbd7e23d1e4e8894f2b711f858b8af51e14cd953f62445d5e1c27068aff645dc` |
| SHA3-384 | `13faa13d5ddd190d5491fa46f3eafe0883e0d2d9f5c7867e5327f710d12355d44bb05dcb006563d8fdb81769544cd057` |
| TLSH | `T1F38533313367BF7FE0F2B974CDD2257846E41021D2CF23D2629BEAEE85A524A5C70985` |
| SSDEEP | `49152:vGTv5okRCmu7PrJFL85578Bcudqn5dtY0Po2:uTv5okct7P05w2udkZo2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_cbd7e23d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbd7e23d1e4e8894f2b711f858b8af51e14cd953f62445d5e1c27068aff645dc"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-13 13:24:31"
  condition:
    hash.sha256(0, filesize) == "cbd7e23d1e4e8894f2b711f858b8af51e14cd953f62445d5e1c27068aff645dc"
}
```

### Sample 20: `7eff4a30bcaf8bec`

| Field | Value |
|---|---|
| SHA-256 | `7eff4a30bcaf8becd2f8dd10d418eb5a22e13f43602fe61c6449f0a9233d22d8` |
| Family label | `Mirai` |
| File name | `nabarm` |
| File type | `elf` |
| First seen | `2026-12-13 13:23:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `378407a89eb307b661356873cf5c1ea3` |
| SHA-1 | `251302bb4d8b2a26b760adde6b8b0d49d42b409f` |
| SHA-256 | `7eff4a30bcaf8becd2f8dd10d418eb5a22e13f43602fe61c6449f0a9233d22d8` |
| SHA3-384 | `ee79fbee52b94d5c42ef54f84f011b8e268243d00133774938f46a8f8d97bcb01a55849ff554a676de46fb63de603b07` |
| TLSH | `T148F35B45BD419A22C6C615B7FB1E428D3B2713B8D3DA71039E286F24778B86B0F3B546` |
| TELFHASH | `t1b5713115db082aacb7c2c0e4d2fa5136f6b4369a170530969b5deb5faa82dc33529c13` |
| SSDEEP | `3072:IP14Ia9asxXGgVzbTbaZ6CARPalMqpZwyUrRf0pC22Y/zBeF3v02WhyeMOhGL:IPOIEasxXGgVzbTGZkCMxV0oS/zBqc2/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_7eff4a30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7eff4a30bcaf8becd2f8dd10d418eb5a22e13f43602fe61c6449f0a9233d22d8"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:23:28"
  condition:
    hash.sha256(0, filesize) == "7eff4a30bcaf8becd2f8dd10d418eb5a22e13f43602fe61c6449f0a9233d22d8"
}
```

### Sample 21: `41c59c18dc53996b`

| Field | Value |
|---|---|
| SHA-256 | `41c59c18dc53996bebbcc529b8c48c70daa13a7ccf65926360dac9782f2cbd08` |
| Family label | `unknown` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-13 13:22:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1888850baed17d5316086278442f9b9` |
| SHA-1 | `cae132c55188890f2b66870968bafb8618ca8c02` |
| SHA-256 | `41c59c18dc53996bebbcc529b8c48c70daa13a7ccf65926360dac9782f2cbd08` |
| SHA3-384 | `e9a96689fa03a4c555d137443e8abe5264ff5b64244ff3e0c6269eb2140eed44dd6bc70d9d9df83ebd4905487a03c7bc` |
| TLSH | `T1DA660897B9D24942C4E83637BCBE81C432631EBA9B8752566D05FE383EBE1D90E34714` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:YT5mQ/Xb7lOBeyu+nHeyHWz87L3a9YZg9MeD8Sl94WOAMlEg5Ec:45mmCnHsg7LEZ74WO5Ec` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_41c59c18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41c59c18dc53996bebbcc529b8c48c70daa13a7ccf65926360dac9782f2cbd08"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-13 13:22:22"
  condition:
    hash.sha256(0, filesize) == "41c59c18dc53996bebbcc529b8c48c70daa13a7ccf65926360dac9782f2cbd08"
}
```

### Sample 22: `da97e217d8b770ed`

| Field | Value |
|---|---|
| SHA-256 | `da97e217d8b770edb3ba5423d904ef302dcf587a1b5fd54539ba28243fa9285c` |
| Family label | `unknown` |
| File name | `14` |
| File type | `elf` |
| First seen | `2026-12-13 13:21:36` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `731adc73343fd4611effebe863503f98` |
| SHA-1 | `f3263592192ef89971611f68f5b2f270206a2bff` |
| SHA-256 | `da97e217d8b770edb3ba5423d904ef302dcf587a1b5fd54539ba28243fa9285c` |
| SHA3-384 | `ef5aebc33ed17caa1753da4cb1530bd37978f7bf4fc5440a0ee306141850e74d221a3c541e9f96dafdd0a39720fa6065` |
| TLSH | `T107566C09FE14CB61C3A407B689F802892371AD02AFD74717A234F73CBCBA6D4DD56A95` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:QABZxZN/2inhyxzArQbPjvKx5OS/cZCpHwS8p1E2qPNfqogEg5Ex:33xuinhyxzAqjvKxcFKFEEx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_da97e217
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da97e217d8b770edb3ba5423d904ef302dcf587a1b5fd54539ba28243fa9285c"
    family = "unknown"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-13 13:21:36"
  condition:
    hash.sha256(0, filesize) == "da97e217d8b770edb3ba5423d904ef302dcf587a1b5fd54539ba28243fa9285c"
}
```

### Sample 23: `9ed97118bb7491b3`

| Field | Value |
|---|---|
| SHA-256 | `9ed97118bb7491b38ef2eeed551f1848485a7fdda7c2d069d9027f5749e84b93` |
| Family label | `Mirai` |
| File name | `zerspc` |
| File type | `elf` |
| First seen | `2026-12-13 13:21:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4d540984449a0322ecbc430b3631fb0` |
| SHA-1 | `7df38d038bd5f38ac380076d9716235a6b2f5e52` |
| SHA-256 | `9ed97118bb7491b38ef2eeed551f1848485a7fdda7c2d069d9027f5749e84b93` |
| SHA3-384 | `79c6bac06420f96e6dc0ace1b2c9d4c5f642ee2bc6e04d0f2e65cdd7ce8ce9d5217fd97d9b52984cbe0f2a75ef493eaf` |
| TLSH | `T1E2F37D227D7A1D2BC4D864BA22E34331F1F16799147CCA1D7DE10E8DEF14A503267BAA` |
| SSDEEP | `3072:/Llf8J+j+OAkaVf2U1N+fBmM72fmt/M72S8:RbAkc8fBmM72fm9M72S8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_9ed97118
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ed97118bb7491b38ef2eeed551f1848485a7fdda7c2d069d9027f5749e84b93"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-13 13:21:33"
  condition:
    hash.sha256(0, filesize) == "9ed97118bb7491b38ef2eeed551f1848485a7fdda7c2d069d9027f5749e84b93"
}
```

### Sample 24: `0a9b8c43f182ef95`

| Field | Value |
|---|---|
| SHA-256 | `0a9b8c43f182ef9557d298c23eb8ab88ee85617353ab701534c1961b829682d9` |
| Family label | `unknown` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-13 13:21:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8caf39347560e234ae1b3f09f4e39f13` |
| SHA-1 | `8b25ea57e31635e98ce03aac954edbc0f9482f71` |
| SHA-256 | `0a9b8c43f182ef9557d298c23eb8ab88ee85617353ab701534c1961b829682d9` |
| SHA3-384 | `c9fa1e340960f035755aa51408c692415ed3bffd72f887a802c2928a94ccf4330d19cfc9cd1ad7d52aa4dcbaa05eeeea` |
| TLSH | `T1128533E6B9D4242D7813C574D73A600200F68D7F9C2AA6529C8D94932C91FC76FF6A3E` |
| TELFHASH | `t1689002e61a4430b256482058130353f4805af07d29a0d4f4129a44e04506ef28e03c05` |
| SSDEEP | `49152:df9pA/tcW0m85X25D7SWraNvw210remLNu:dfPotL0m8A5vrgI2iemLNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_0a9b8c43
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a9b8c43f182ef9557d298c23eb8ab88ee85617353ab701534c1961b829682d9"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-13 13:21:31"
  condition:
    hash.sha256(0, filesize) == "0a9b8c43f182ef9557d298c23eb8ab88ee85617353ab701534c1961b829682d9"
}
```

### Sample 25: `551e0661de535678`

| Field | Value |
|---|---|
| SHA-256 | `551e0661de5356785cf3d21e5a32848c660d1f61b1fd37492a412b0048abd63c` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-13 13:20:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f1fa77544179f04fc0f5471f6f8da4f7` |
| SHA-1 | `057d546b1c802ac53020bd687e0fa296328de5c2` |
| SHA-256 | `551e0661de5356785cf3d21e5a32848c660d1f61b1fd37492a412b0048abd63c` |
| SHA3-384 | `21b4d259a1c2656ed0a92e062f945635b5fb1de914db8a01ea1bb38c0f4f94ae688c547267e1a9ca6ba169d112e44bd5` |
| TLSH | `T13DF37CD6F001CD3EFC0BD337815B4A09F671A37061531B32A1A7B9A3A93A1A95C6FE45` |
| SSDEEP | `3072:9AOVGCjdfF+aiYiCHKdLq9FPVyjkWikWe7F5P02m5M72NWEM72zF:9AmZdfF+/YiCHiufsi/e7F5M2KM72NWk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_551e0661
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551e0661de5356785cf3d21e5a32848c660d1f61b1fd37492a412b0048abd63c"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:20:36"
  condition:
    hash.sha256(0, filesize) == "551e0661de5356785cf3d21e5a32848c660d1f61b1fd37492a412b0048abd63c"
}
```

### Sample 26: `b22863dab96a7f0c`

| Field | Value |
|---|---|
| SHA-256 | `b22863dab96a7f0c76694ab5a256d244ef87fefb4acc9f127f404f177197608c` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-13 13:20:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddc73f87522f0281225a3bdc681aafd0` |
| SHA-1 | `d3f7b79920a4335617fea014f9b59ba6715958ee` |
| SHA-256 | `b22863dab96a7f0c76694ab5a256d244ef87fefb4acc9f127f404f177197608c` |
| SHA3-384 | `664dbaba80cc1808c11eb261014806c8890a878c25d19aeeb57e012abe65ee217d1641894ff8dda5d77ae187b55d6684` |
| TLSH | `T1E1F38DD6F001CD3EFC0EA33785674B09F230A37565531B76B166B9A7A83A1A44C2FE49` |
| SSDEEP | `3072:44+NPzScL9f1uqCYis/fMdOXSOOflDEGCxte7V5o02zuM72NtEM72Dl:L+EU9f1uvYis/fMOBq3CXe7V5D2KM72A` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_b22863da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b22863dab96a7f0c76694ab5a256d244ef87fefb4acc9f127f404f177197608c"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:20:33"
  condition:
    hash.sha256(0, filesize) == "b22863dab96a7f0c76694ab5a256d244ef87fefb4acc9f127f404f177197608c"
}
```

### Sample 27: `71b77f53e1b745a2`

| Field | Value |
|---|---|
| SHA-256 | `71b77f53e1b745a286a88dab1318245a3da4a3823149e0f8d9b8ceac46c80de4` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 13:20:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce76515062849b206ad559ac6d389733` |
| SHA-1 | `367ec0f1b4f0749dd9d8dbdefd818469ddbc5125` |
| SHA-256 | `71b77f53e1b745a286a88dab1318245a3da4a3823149e0f8d9b8ceac46c80de4` |
| SHA3-384 | `7cd0a566738ff1b64b7f1ca60fe49cac69445783320f3f51e9fcec69aa2b079a10bda9c2ee18dbc48f29448f0f56dcf0` |
| TLSH | `T1C5556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSw:SDjxB4m5n8XlaPWi+d+a4TjxQP4i` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_027_71b77f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71b77f53e1b745a286a88dab1318245a3da4a3823149e0f8d9b8ceac46c80de4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:20:31"
  condition:
    hash.sha256(0, filesize) == "71b77f53e1b745a286a88dab1318245a3da4a3823149e0f8d9b8ceac46c80de4"
}
```

### Sample 28: `8fa3bd938f27df39`

| Field | Value |
|---|---|
| SHA-256 | `8fa3bd938f27df39ab34cd895a901b260e1100d06dcd65c73680070dc0e00f8b` |
| Family label | `unknown` |
| File name | `11` |
| File type | `elf` |
| First seen | `2026-12-13 13:19:32` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1ecba009f79db73ccda2fca98c57f07` |
| SHA-1 | `f328b3b98a3c9c4bae86129f7072defb1baa1f96` |
| SHA-256 | `8fa3bd938f27df39ab34cd895a901b260e1100d06dcd65c73680070dc0e00f8b` |
| SHA3-384 | `ce388780701c7bc69b6c524572cd8a3c00105d9072f17b07a33574bdd6e9481f15d4d22c937e421e50f15c8901439226` |
| TLSH | `T161666B81FB08A125E94B0B3248A30F60B3516D46D2F4C9AF5309F76F55B2AF6694FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:w9rC0otbDAzEBGzpfQwPYU+iHNEIz5n5cA3PuG3LCHHEt5E5:jZ6EBGzp/jxPBynEjE5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_8fa3bd93
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8fa3bd938f27df39ab34cd895a901b260e1100d06dcd65c73680070dc0e00f8b"
    family = "unknown"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-13 13:19:32"
  condition:
    hash.sha256(0, filesize) == "8fa3bd938f27df39ab34cd895a901b260e1100d06dcd65c73680070dc0e00f8b"
}
```

### Sample 29: `646c436ebffa8925`

| Field | Value |
|---|---|
| SHA-256 | `646c436ebffa8925b6a349287c3215c26361aafabe57ab75b7eb68f35d075dc9` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-13 13:19:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a2bc343a979537d0e391a4b819c75b7` |
| SHA-1 | `0887c0afed5ce8bed6c67a42a27ff819bd1a90ab` |
| SHA-256 | `646c436ebffa8925b6a349287c3215c26361aafabe57ab75b7eb68f35d075dc9` |
| SHA3-384 | `a24bdc41b08cd6733fc4980f2ce67dcb3d5d5db85f748dda8402821c5ae2b6ccbc558b6ad2c77b0ca8b0b22812072693` |
| TLSH | `T1F1664B42FA182FE5C924893349F34E5127666D546B318B93EB04F3BEACB63450F16F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:z4GtRye+wPNtC3BL3YRdmKlNoY/JT1OI0ID1iuEJUWnHRCCT1CUZaE35Ea:s5wPNtC3BL3idmKzoY/JT1Oz0WEa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_646c436e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "646c436ebffa8925b6a349287c3215c26361aafabe57ab75b7eb68f35d075dc9"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-13 13:19:24"
  condition:
    hash.sha256(0, filesize) == "646c436ebffa8925b6a349287c3215c26361aafabe57ab75b7eb68f35d075dc9"
}
```

### Sample 30: `fc7c25178233b3f8`

| Field | Value |
|---|---|
| SHA-256 | `fc7c25178233b3f873d6ea367633ef006019d7bfa09e8478fcf9de43d68021e8` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-13 13:18:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c606a9c819a0f4684a4a7c246a5301e` |
| SHA-1 | `1c1ff7d4b88bc68ae92924e5a581dc1d81b67a01` |
| SHA-256 | `fc7c25178233b3f873d6ea367633ef006019d7bfa09e8478fcf9de43d68021e8` |
| SHA3-384 | `2c95f010ccec35d5f27cb08d1ace3b51617e031852c8409d315de7652d0def8034d798d486cfa268887a1186df686708` |
| TLSH | `T1EF95330165C3F18EFA67772A6F349501EE472840B921CC89ED4E98BD1CE0B53D6ABB47` |
| SSDEEP | `49152:KM5w0AbtQooIUCN1/YNFnGikduxQLAcuuW53aUhA:Kuw0AbGNg1/Y7a4o/W5K4A` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_fc7c2517
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc7c25178233b3f873d6ea367633ef006019d7bfa09e8478fcf9de43d68021e8"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-13 13:18:33"
  condition:
    hash.sha256(0, filesize) == "fc7c25178233b3f873d6ea367633ef006019d7bfa09e8478fcf9de43d68021e8"
}
```

### Sample 31: `169af9db497291ef`

| Field | Value |
|---|---|
| SHA-256 | `169af9db497291efdbe4587cd95bd59b0d3a4d82accf71e6b03fc960be630bd0` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 13:18:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5537544786c26af374aaa873da5193b0` |
| SHA-1 | `141d57c749f739969195f7fef19d29a91ab800dd` |
| SHA-256 | `169af9db497291efdbe4587cd95bd59b0d3a4d82accf71e6b03fc960be630bd0` |
| SHA3-384 | `d0afdda16624070d8830f89aab6c983fcfc0545c68138a598e0e10b7587531c580f2a64fade66283177aada06a54d1c6` |
| TLSH | `T1E5556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSm:SDjxB4m5n8XlaPWi+d+a4TjxQP48` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_031_169af9db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "169af9db497291efdbe4587cd95bd59b0d3a4d82accf71e6b03fc960be630bd0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:18:31"
  condition:
    hash.sha256(0, filesize) == "169af9db497291efdbe4587cd95bd59b0d3a4d82accf71e6b03fc960be630bd0"
}
```

### Sample 32: `948219a8cdace438`

| Field | Value |
|---|---|
| SHA-256 | `948219a8cdace438cb9145870ec81eca2b14779e91853d0e926de994f75a6927` |
| Family label | `Mirai` |
| File name | `dlr.arm7` |
| File type | `elf` |
| First seen | `2026-12-13 13:18:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `20135ab18dfcf64b5f34de4822afd79d` |
| SHA-1 | `18285fe1725b73db42a130bab6f96a2d40a6de4c` |
| SHA-256 | `948219a8cdace438cb9145870ec81eca2b14779e91853d0e926de994f75a6927` |
| SHA3-384 | `124186d886b44e612bab5acc84825dd2ae8e0f2f75ee6a98b6ee63fd35c82c980d3f1cbb84e7db1fea54109a7121c421` |
| TLSH | `T1F0244C46A9408E13C1D527BAFAAF018A333297A8D3DBB2078D185FB437C7A5E4D77605` |
| TELFHASH | `t10d41baa10e2b55391b14caac84d83365596ca312d242ef32ff1c886c613449be8adf0f` |
| SSDEEP | `6144:bvppHD2toLmpMguHcU0VUHalw7WFuH0lsfCORN+9TTssVOCwPTSQiIWIM/9aau:zppHD2toLmpMguHc1VUHalw7WFuH0lsZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_032_948219a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "948219a8cdace438cb9145870ec81eca2b14779e91853d0e926de994f75a6927"
    family = "Mirai"
    file_name = "dlr.arm7"
    file_type = "elf"
    first_seen = "2026-12-13 13:18:25"
  condition:
    hash.sha256(0, filesize) == "948219a8cdace438cb9145870ec81eca2b14779e91853d0e926de994f75a6927"
}
```

### Sample 33: `1b5ed98a34c06f70`

| Field | Value |
|---|---|
| SHA-256 | `1b5ed98a34c06f70e260d374d6f813937acac261f9ac5900ad7869a44bbb046b` |
| Family label | `Mirai` |
| File name | `dlr.arm7` |
| File type | `elf` |
| First seen | `2026-12-13 13:17:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `decae5ef4e3d7cc407f7f778fdba28de` |
| SHA-1 | `a986d276aef0d75380e036d6908bb33d97ce5e16` |
| SHA-256 | `1b5ed98a34c06f70e260d374d6f813937acac261f9ac5900ad7869a44bbb046b` |
| SHA3-384 | `cf223863a20bad688714fe93cac2eaa863def5227dbc7c960a43855e15528e5c8c8c705006483fcdeb65593b63bae3a9` |
| TLSH | `T148630276D91B88E3EC612530E28D745952123FF490FBF532CA39CF1A629E0C61BD05AB` |
| SSDEEP | `1536:a06x8jZ8IDpRNkx0fYRGtq/ssY3lIPv0QlSrXHsjLyJvNLZInihi3VY:i8F8ID2GQMtqiUlUHsjLyR9ZIRY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_1b5ed98a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b5ed98a34c06f70e260d374d6f813937acac261f9ac5900ad7869a44bbb046b"
    family = "Mirai"
    file_name = "dlr.arm7"
    file_type = "elf"
    first_seen = "2026-12-13 13:17:31"
  condition:
    hash.sha256(0, filesize) == "1b5ed98a34c06f70e260d374d6f813937acac261f9ac5900ad7869a44bbb046b"
}
```

### Sample 34: `3f36cf559353258f`

| Field | Value |
|---|---|
| SHA-256 | `3f36cf559353258ff00d9d9f222eed70a3da4a9cf7e8745f0c58d21ff038765d` |
| Family label | `Mirai` |
| File name | `zermips` |
| File type | `elf` |
| First seen | `2026-12-13 13:16:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61f70dcc20ff10b07961203176449fe8` |
| SHA-1 | `6f505a257d5e7263fd2d193bdc96fb1a997c8c95` |
| SHA-256 | `3f36cf559353258ff00d9d9f222eed70a3da4a9cf7e8745f0c58d21ff038765d` |
| SHA3-384 | `98b27b0b4c5c53fa6c12bdffdf918c39282c3fe2a74347154a287579f51d854746d89a6eea66d55490086e83225d9d28` |
| TLSH | `T167140A1E3E219F7EF779873047B78A35975823D226E1D681D1ACE9015E2034E642FFA8` |
| TELFHASH | `t1d931595c497423e057750c9a5aeeff73d19130ee4a626d3b8e11ec6ea6bcc825e04c1c` |
| SSDEEP | `3072:xvGd40XCJ+oD6AE16ZHxzJWi8MjG+OC9eNFv0RsDKB43auLEliaM720adnM72EI:xvGsJ+zAEIBxzJWihG+OC9e7cRsDKB48` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_3f36cf55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f36cf559353258ff00d9d9f222eed70a3da4a9cf7e8745f0c58d21ff038765d"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-13 13:16:31"
  condition:
    hash.sha256(0, filesize) == "3f36cf559353258ff00d9d9f222eed70a3da4a9cf7e8745f0c58d21ff038765d"
}
```

### Sample 35: `063275f357333a2e`

| Field | Value |
|---|---|
| SHA-256 | `063275f357333a2e463eddc9e86de635b4ef3f8c92c4f0707a3700b4849da407` |
| Family label | `unknown` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-13 13:16:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e08f69700adac2095737c7994bc4e54` |
| SHA-1 | `684173bd302eaa57090e9f64491131b6fa2dadab` |
| SHA-256 | `063275f357333a2e463eddc9e86de635b4ef3f8c92c4f0707a3700b4849da407` |
| SHA3-384 | `da934d2b5df54f7affdb1a33bab1f0c7fd64a803ab401595838267e9cf83a0086771e68fead359982f65f98c0fde00d1` |
| TLSH | `T149660797B9D28942C4E83637BCBE81C433631EB99B8652566D05FE383EBE1D90E35314` |
| TELFHASH | `t192d05ea5df5d23cd6bd0658108cc13798ec03efc13a0bb998e8d225a0a154cb30d9428` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:MI65eXvlJSv2M8xRMaSZ9wshMYqoQqsywpKGrLV46O8xZlEg5EI:z65edsTqim6Mpvf46O8xREI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_063275f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "063275f357333a2e463eddc9e86de635b4ef3f8c92c4f0707a3700b4849da407"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-13 13:16:24"
  condition:
    hash.sha256(0, filesize) == "063275f357333a2e463eddc9e86de635b4ef3f8c92c4f0707a3700b4849da407"
}
```

### Sample 36: `6ae6612424c1cf73`

| Field | Value |
|---|---|
| SHA-256 | `6ae6612424c1cf73275ed0d5339fb9c32a0ac3758e7fca201b75afe370e6baed` |
| Family label | `unknown` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-13 13:15:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f9ac03d654f274c705261166ea6b66e1` |
| SHA-1 | `7882907f6129360d1c7df10ccf9a4dc01f9d2e2d` |
| SHA-256 | `6ae6612424c1cf73275ed0d5339fb9c32a0ac3758e7fca201b75afe370e6baed` |
| SHA3-384 | `c8c53e9b3e4d6966146c0239d06b6013a4c9298d4df73b23ebd7f7de66a19312db77bb22d70e652c97a55eee75d8288b` |
| TLSH | `T16F853385066B2478B9DF3803250DEC850E68CFD85E5B215D07EBEADECA6372FA10785D` |
| SSDEEP | `49152:Zn4byTSacHmL51XePg4UxxFjS04eDgoomj60+oVNnlE:Zn4bTacHMjihUXFOooqMoVNlE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_6ae66124
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ae6612424c1cf73275ed0d5339fb9c32a0ac3758e7fca201b75afe370e6baed"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-13 13:15:36"
  condition:
    hash.sha256(0, filesize) == "6ae6612424c1cf73275ed0d5339fb9c32a0ac3758e7fca201b75afe370e6baed"
}
```

### Sample 37: `45d492018fd351f7`

| Field | Value |
|---|---|
| SHA-256 | `45d492018fd351f7c87fa93ab05d179031e88ec396ca26891617b97250fcbfd8` |
| Family label | `unknown` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-13 13:15:33` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `50ad83ee211ff4a539bb52a2f248358c` |
| SHA-1 | `65fc450c826fac6adfdb03d8d82fdd1888be157d` |
| SHA-256 | `45d492018fd351f7c87fa93ab05d179031e88ec396ca26891617b97250fcbfd8` |
| SHA3-384 | `c397145e99d0fe6f85e7ff2ebe67dedfa058cb845c4026d89e5b805e44eb27f2f68de3b03048c8c4e3dbd63f6e40dabc` |
| TLSH | `T126565B09FD14CB61C2A403B68DF802991370AD066FCB4B17A239F77CBCB66C4EE56695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Gz9WmThf1WdiDoOKXFciIb2pZBZLkqwS8p1EqzbDEg5E+:uWsWdiDoOKFIb8UdE+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_45d49201
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45d492018fd351f7c87fa93ab05d179031e88ec396ca26891617b97250fcbfd8"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-13 13:15:33"
  condition:
    hash.sha256(0, filesize) == "45d492018fd351f7c87fa93ab05d179031e88ec396ca26891617b97250fcbfd8"
}
```

### Sample 38: `41085de701b1ce0c`

| Field | Value |
|---|---|
| SHA-256 | `41085de701b1ce0c991f9e26e0ec7d658b6af964e6ebd0640319f07de050d5b0` |
| Family label | `Mirai` |
| File name | `nklspc` |
| File type | `elf` |
| First seen | `2026-12-13 13:14:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47b1787b22a3724ca9b533b3df38ee39` |
| SHA-1 | `85417101b393921ee3a8a004db5cfa681f925124` |
| SHA-256 | `41085de701b1ce0c991f9e26e0ec7d658b6af964e6ebd0640319f07de050d5b0` |
| SHA3-384 | `df2162a25f7ecdc4971c33eff457a985ccb3182c679a1ca72657402687d5ca6d76ec6796dfd260bf815320b0de641210` |
| TLSH | `T1BAF37D227D7A1D2BC4D874BA22F78331F1F1638914BCCA1D7DE10E8EEB646503157AA9` |
| SSDEEP | `3072:O3AIePIm+AoTQNHoGgN+IvM72fMt1M727s:MA/oTz8IvM72fM/M727s` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_41085de7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41085de701b1ce0c991f9e26e0ec7d658b6af964e6ebd0640319f07de050d5b0"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-13 13:14:32"
  condition:
    hash.sha256(0, filesize) == "41085de701b1ce0c991f9e26e0ec7d658b6af964e6ebd0640319f07de050d5b0"
}
```

### Sample 39: `c88eaed33b51f256`

| Field | Value |
|---|---|
| SHA-256 | `c88eaed33b51f256fe953b8b901a431ff2fb1c63c55e129a0cd27cbfd6fe3665` |
| Family label | `unknown` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-13 13:14:30` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9428c560cac6ce08e9391d56f1223864` |
| SHA-1 | `133db2b428a7543011e5fe82dd8bc5c07a68cf4a` |
| SHA-256 | `c88eaed33b51f256fe953b8b901a431ff2fb1c63c55e129a0cd27cbfd6fe3665` |
| SHA3-384 | `74f858f01c7457dc5c160ea6a6af22fdd204b4e93f94880ac5f5d8a0ade3e5c5e86b0e88c3b1338eedc84c7d555239e4` |
| TLSH | `T17B9533E953E43E2E8C92D0E92B0CA9DC7C3C9A0E4985D55F280625C37DE7EA4DD9C11E` |
| TELFHASH | `t14eb002486b5140d3d541f37dc5c5d3a4d2050336dd55226914bb620f68e6e779476413` |
| SSDEEP | `49152:rAXASIZROCkyeqEZGeEF7YHRj37yP06oyB:UXAHZRdkyjGGeEt2FmP06n` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_c88eaed3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c88eaed33b51f256fe953b8b901a431ff2fb1c63c55e129a0cd27cbfd6fe3665"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-13 13:14:30"
  condition:
    hash.sha256(0, filesize) == "c88eaed33b51f256fe953b8b901a431ff2fb1c63c55e129a0cd27cbfd6fe3665"
}
```

### Sample 40: `d2b1ef99760e74cf`

| Field | Value |
|---|---|
| SHA-256 | `d2b1ef99760e74cfd2b58110bd1ce31c086e3b5094154e90e7c2076efc32ad28` |
| Family label | `unknown` |
| File name | `b.sh` |
| File type | `sh` |
| First seen | `2026-12-13 13:13:39` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4c09df0271890079b34b886107ab409` |
| SHA-1 | `cd9580d59ef7c3231e0574a17a6349f821985fdc` |
| SHA-256 | `d2b1ef99760e74cfd2b58110bd1ce31c086e3b5094154e90e7c2076efc32ad28` |
| SHA3-384 | `8ac753581482dd80520a5948f099aa1fc874e88500a940d09c6107dd52856c2c9ef98a11be88babf87a2440601bec205` |
| TLSH | `T195A1E7E2BC09E931322AD0356ECD9646E783293F4D6A3D0174DE9814B73D918707D63D` |
| SSDEEP | `96:MHWzKDUFsMK1LyShnPkdczg/4Qh/TwLRdvN:MHWzKosZQcarh/M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_d2b1ef99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2b1ef99760e74cfd2b58110bd1ce31c086e3b5094154e90e7c2076efc32ad28"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-13 13:13:39"
  condition:
    hash.sha256(0, filesize) == "d2b1ef99760e74cfd2b58110bd1ce31c086e3b5094154e90e7c2076efc32ad28"
}
```

### Sample 41: `9902698480c56fda`

| Field | Value |
|---|---|
| SHA-256 | `9902698480c56fda76b0e3d48a5329aaa81cdeb37e85240a7551ec9207c011c3` |
| Family label | `unknown` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-13 13:13:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07531a48659dd790e082692fb31f336b` |
| SHA-1 | `f7f893c7548a9fe1f4114f7c60ebdddaa8432376` |
| SHA-256 | `9902698480c56fda76b0e3d48a5329aaa81cdeb37e85240a7551ec9207c011c3` |
| SHA3-384 | `35afc9ef55cf62d54055a99e9cb601bdda5a688a65beaa4fee16d1105a8a929be9cbd3b6031399230212f8ed1416b071` |
| TLSH | `T185663942FA482F95C924493385F34E6127626D546B319B83EB04F3BFACB63460F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:t/gLJn3itiK4noyRNoa+6812WEVxrvCramDFApnHRW0w1JKVCBxE35EB:ZgLJn3IiK4oId+6812WEVCUc3KV/EB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_99026984
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9902698480c56fda76b0e3d48a5329aaa81cdeb37e85240a7551ec9207c011c3"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-13 13:13:26"
  condition:
    hash.sha256(0, filesize) == "9902698480c56fda76b0e3d48a5329aaa81cdeb37e85240a7551ec9207c011c3"
}
```

### Sample 42: `a24fc85365303d3f`

| Field | Value |
|---|---|
| SHA-256 | `a24fc85365303d3f3f7a2460349d9910379ae81daec0835280f013b788ae35ff` |
| Family label | `unknown` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-13 13:12:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a1106f5787baa894134d8447ce956a8` |
| SHA-1 | `c94219e12ae8f7591c93e14689b7681015993be6` |
| SHA-256 | `a24fc85365303d3f3f7a2460349d9910379ae81daec0835280f013b788ae35ff` |
| SHA3-384 | `9cf27f6fe404494accaaf511c3f74a522036d0a7577f8f235dfbe76c3b3cd0f12ce4229d03ea8968c223902782472e7b` |
| TLSH | `T18E9533BA7F09474381334BAEA3B775F7D053DB613368819E67B87A0BA900B5872354C9` |
| SSDEEP | `49152:olawniZfrfJkGZcvDgUOVysYqZi6i6VRZR4:olHiZf9kGZcvDKZi6i6XL4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_a24fc853
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a24fc85365303d3f3f7a2460349d9910379ae81daec0835280f013b788ae35ff"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:42"
  condition:
    hash.sha256(0, filesize) == "a24fc85365303d3f3f7a2460349d9910379ae81daec0835280f013b788ae35ff"
}
```

### Sample 43: `78475c4f15427f8e`

| Field | Value |
|---|---|
| SHA-256 | `78475c4f15427f8ec436ef1057e7cd7b1a581c95807589c15bade8f8fb0ed98f` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-13 13:12:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c42f10eb6e3e8a317f71a9d07abc3bf4` |
| SHA-1 | `31bd5a6e97576270236722ae52a327b0d69d7116` |
| SHA-256 | `78475c4f15427f8ec436ef1057e7cd7b1a581c95807589c15bade8f8fb0ed98f` |
| SHA3-384 | `9cd88fe9307a08098d8e6d24f3670113ff992b0c7ae2db0b9fefe9c9963f051f0cf925e12f2ec0f3522c892e9d3fb732` |
| TLSH | `T1EEF34B45BD419A22C6C615B7FB1E438D3B2717B8D3DA72039E292F24778A42B0F3B546` |
| TELFHASH | `t17a711125db582afc77c6c0e4c1ea5535fae831a9170434968759fb6feb92dc23028813` |
| SSDEEP | `3072:7SWtGvjAVVhZPpfm40QTK+qrR/kV6GYEvKh69LkNhytM2hR:7SFL2FxO4ANmeEvKopkN4tvz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_78475c4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78475c4f15427f8ec436ef1057e7cd7b1a581c95807589c15bade8f8fb0ed98f"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:39"
  condition:
    hash.sha256(0, filesize) == "78475c4f15427f8ec436ef1057e7cd7b1a581c95807589c15bade8f8fb0ed98f"
}
```

### Sample 44: `afc7b37f7476f71a`

| Field | Value |
|---|---|
| SHA-256 | `afc7b37f7476f71a5c10537d6aa0ba015623888bcc8a0a6a7c67332c2a212e92` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-13 13:12:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba3226971d6945eb0184f234c7a8de7b` |
| SHA-1 | `324c9f6d891ebd1ceeab8aa65ae5452db9d779ea` |
| SHA-256 | `afc7b37f7476f71a5c10537d6aa0ba015623888bcc8a0a6a7c67332c2a212e92` |
| SHA3-384 | `861bf19835682490b7bb3727bd033f44685f862dc2172e7e29086997575e875b30c8d6662c8f9b45df454f02ff692bfa` |
| TLSH | `T155E38D0577184947E1A71EB0373F2BE5E7EE9A9011F0E685385DFB4E8636E320189ACD` |
| SSDEEP | `3072:Fx9y8/blPnQ9gd/2ekIIVPgZPdkoa5bM72kZdTM72y6+:Fx9vZQ96pkIIVIZPdkoObM72kZZM72yh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_afc7b37f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afc7b37f7476f71a5c10537d6aa0ba015623888bcc8a0a6a7c67332c2a212e92"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:36"
  condition:
    hash.sha256(0, filesize) == "afc7b37f7476f71a5c10537d6aa0ba015623888bcc8a0a6a7c67332c2a212e92"
}
```

### Sample 45: `11cca82608dcdfd0`

| Field | Value |
|---|---|
| SHA-256 | `11cca82608dcdfd034e14fdb12cc2421d7a0d7f9a2a1c037307d413d7a7b15d3` |
| Family label | `Mirai` |
| File name | `spc` |
| File type | `elf` |
| First seen | `2026-12-13 13:12:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96ee5cd5f5be2ccb4ea2cf196cf5fb9b` |
| SHA-1 | `5fbe590783d31c08667024b8b6ee722d90b69f3c` |
| SHA-256 | `11cca82608dcdfd034e14fdb12cc2421d7a0d7f9a2a1c037307d413d7a7b15d3` |
| SHA3-384 | `585e07425356e99f0e0c5efc1d0adfcedc05a189081f0ed98db7438b011acddc13c124f177aaf2f074d4dbe0f1e492c1` |
| TLSH | `T18FF37C217D7A592BC5C4A47A22F78331F1F2238914B8CA1D7DB10D8DEF696103257BBA` |
| SSDEEP | `3072:5MvXYFYgS6F5X7S9fgjFA1vLlNw6xjM72fychM7216:mMPX7G++5y6xjM72fygM7216` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_11cca826
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11cca82608dcdfd034e14fdb12cc2421d7a0d7f9a2a1c037307d413d7a7b15d3"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:34"
  condition:
    hash.sha256(0, filesize) == "11cca82608dcdfd034e14fdb12cc2421d7a0d7f9a2a1c037307d413d7a7b15d3"
}
```

### Sample 46: `3e8a1ca37d5f37f5`

| Field | Value |
|---|---|
| SHA-256 | `3e8a1ca37d5f37f535f41ae65b8e46beb953a0b18fb0caaf732d1998bae579c6` |
| Family label | `Mirai` |
| File name | `nklm68k` |
| File type | `elf` |
| First seen | `2026-12-13 13:12:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `916d710cc251546612c9cfc552067c4e` |
| SHA-1 | `952024c4b23234f02a1e9f8ec216293678bf25ae` |
| SHA-256 | `3e8a1ca37d5f37f535f41ae65b8e46beb953a0b18fb0caaf732d1998bae579c6` |
| SHA3-384 | `14b1610115cce41c1266e2ad1f4fe0fb713126e009728b125913f19cecdc4a45d6651bbe470ef75bc3ef304b3c616928` |
| TLSH | `T161E38EDAB000CE3DFC0FD73B427B8609F661636065435A3661ABF9A3983A1D84D6FE45` |
| SSDEEP | `3072:X2LpPzUfPGE+YiDZd6F873pTYGyK402N+hHWyAoM72IohM722Il:X2LdzUfPG1YiDn6k3TyI2N+h2ydM72IO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_3e8a1ca3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e8a1ca37d5f37f535f41ae65b8e46beb953a0b18fb0caaf732d1998bae579c6"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:32"
  condition:
    hash.sha256(0, filesize) == "3e8a1ca37d5f37f535f41ae65b8e46beb953a0b18fb0caaf732d1998bae579c6"
}
```

### Sample 47: `04557b2ec5cf19c5`

| Field | Value |
|---|---|
| SHA-256 | `04557b2ec5cf19c5c56ce5bed2837f64ba77d6e0f2d6b146a4d86586725fa509` |
| Family label | `Mirai` |
| File name | `jklsh4` |
| File type | `elf` |
| First seen | `2026-12-13 13:11:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f0360620e65b9bc432eaa2c74124842` |
| SHA-1 | `b77bbad1403120951c5cb294c38ea32a5d8fc473` |
| SHA-256 | `04557b2ec5cf19c5c56ce5bed2837f64ba77d6e0f2d6b146a4d86586725fa509` |
| SHA3-384 | `0c1969fe171771e176b516dfb4a206dcb2b7aa89a1e4b2723121b33f083d20652173ebc725a636c27d704b8659bfa991` |
| TLSH | `T191E3C033DA750D99E0291670B0B4DF395F23A27081476FB658B8C66E9183DC8B58E7F8` |
| SSDEEP | `3072:43E6OF5Yfqc6p0fsEj8tehUdpAgXZAesFu2fM72YNMVM72dx:wE6YYfqFp30KehkpAoIk2fM72YN4M72d` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_04557b2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04557b2ec5cf19c5c56ce5bed2837f64ba77d6e0f2d6b146a4d86586725fa509"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:37"
  condition:
    hash.sha256(0, filesize) == "04557b2ec5cf19c5c56ce5bed2837f64ba77d6e0f2d6b146a4d86586725fa509"
}
```

### Sample 48: `39adf622b0f104b9`

| Field | Value |
|---|---|
| SHA-256 | `39adf622b0f104b99c11d5533518becf084c1a4147b5cf26212167f8d9d876d5` |
| Family label | `unknown` |
| File name | `agent-linux-amd64` |
| File type | `elf` |
| First seen | `2026-12-13 13:11:35` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `28661f748ce7edaece9996ebde07ecb5` |
| SHA-1 | `5552ef719086fc3fe6da9907a7c9339e539b85bf` |
| SHA-256 | `39adf622b0f104b99c11d5533518becf084c1a4147b5cf26212167f8d9d876d5` |
| SHA3-384 | `48faa77817195430e92e371ba2c86938ba83d40606b416337dca8e638f0e96dadef871e13949d12f3ca8c7b4c43879ba` |
| TLSH | `T1A2665A07FC9515E8C1AED6348A66A213BF717C8A0B3163D31B50F6283F76BD0A97A354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:85sLVbiIBgnoTPCSm6nRT3yUPwK4iYYTCDtM8SaXWZpQvNQEumpALWvZGMY9scaW:850iIqbSm6BTCTmZSCbLw9FufI5Ef` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_39adf622
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39adf622b0f104b99c11d5533518becf084c1a4147b5cf26212167f8d9d876d5"
    family = "unknown"
    file_name = "agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:35"
  condition:
    hash.sha256(0, filesize) == "39adf622b0f104b99c11d5533518becf084c1a4147b5cf26212167f8d9d876d5"
}
```

### Sample 49: `cf63cbb23d98c9ad`

| Field | Value |
|---|---|
| SHA-256 | `cf63cbb23d98c9ad931da27f0f5286bd54093f5751d8961773b54d068e32e2d7` |
| Family label | `Mirai` |
| File name | `nklmpsl` |
| File type | `elf` |
| First seen | `2026-12-13 13:11:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `711ac015f2bdad15c29992880fc69f8a` |
| SHA-1 | `9b80459abc88627ccdcf997071ac8a7331415b23` |
| SHA-256 | `cf63cbb23d98c9ad931da27f0f5286bd54093f5751d8961773b54d068e32e2d7` |
| SHA3-384 | `bc896c9f4911ca0a7eb46cdda02c08f1018844d529cfce11b89f97f431ab1b8405279525d07170fc6c128b9b2c50b176` |
| TLSH | `T11E14380ABF214FFBD8AFCD3742B90B06248D551622A83B753674D918F65B60F2DE3864` |
| SSDEEP | `3072:Td1YC+S0y+jtPtaxZOu4AUhYZi6fBDwUgAS+mM72QiddM72g:L+S0BjtExYupY4w/L+mM72QinM72g` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_cf63cbb2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf63cbb23d98c9ad931da27f0f5286bd54093f5751d8961773b54d068e32e2d7"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:31"
  condition:
    hash.sha256(0, filesize) == "cf63cbb23d98c9ad931da27f0f5286bd54093f5751d8961773b54d068e32e2d7"
}
```

### Sample 50: `86979a17304af48e`

| Field | Value |
|---|---|
| SHA-256 | `86979a17304af48e305cbec4ae7d2d38d2dc8319e5fe5ed2ba48327b44444a0f` |
| Family label | `unknown` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-13 13:11:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9a0b848b28864fcfe751459219e69d3` |
| SHA-1 | `8b66b201b17e530324e7d9fdc13809bf83cd84d3` |
| SHA-256 | `86979a17304af48e305cbec4ae7d2d38d2dc8319e5fe5ed2ba48327b44444a0f` |
| SHA3-384 | `4f438bb1ea65c33718618bf1fe1bae4f8d97a0aa0472d301fd6e6f7e2fbbf16a724f61e285b099b31266143c38472841` |
| TLSH | `T1C9660797B9D24982C4E43637BCBE81C433631EB99B8B52566D05EE383EBE5D90E34314` |
| TELFHASH | `t161d05e598f4d27ccebd054e0445c02294ac47efc1350bf899e9e268a0a165cb309b454` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:MhfO46d8kjr74oTzl+hGsz7CWrXhsHdufAYJmyGbWdiUW2X1Jf920ruSlEg5EC:+f48eNxC7Cm+iubWd3EC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_86979a17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86979a17304af48e305cbec4ae7d2d38d2dc8319e5fe5ed2ba48327b44444a0f"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:26"
  condition:
    hash.sha256(0, filesize) == "86979a17304af48e305cbec4ae7d2d38d2dc8319e5fe5ed2ba48327b44444a0f"
}
```

### Sample 51: `96cc2bd9510971f0`

| Field | Value |
|---|---|
| SHA-256 | `96cc2bd9510971f030f72e5b9eca6641e8e61b91bca3166cb9cb6a25f4ec8062` |
| Family label | `unknown` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-13 13:10:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `707fef438cf64bcd7fcba9485168e9cb` |
| SHA-1 | `de376897f4848879c8d4dedd0b8f1db1d953e125` |
| SHA-256 | `96cc2bd9510971f030f72e5b9eca6641e8e61b91bca3166cb9cb6a25f4ec8062` |
| SHA3-384 | `10a4c75a915642bb7117d43dd6b0a08d35be7831fa9d52ca6ef6050badc8b6f580a8806a73604eb872fff09add40be6f` |
| TLSH | `T1DB85331C2FDFA18CF5194D77B410A9960FA6EEECEDC783855C892D6F931C8192370662` |
| TELFHASH | `t1e6900219045d00dcb640c00253a11746090492af5760b0e3da910cd425340d29402445` |
| SSDEEP | `49152:/azD1qzF+urc2hMDNKnHc0Sle6ChvVwoNkJ/ZCxiaAR:oQzFHhMDIn80U0KoqJ/wCR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_96cc2bd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96cc2bd9510971f030f72e5b9eca6641e8e61b91bca3166cb9cb6a25f4ec8062"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-13 13:10:35"
  condition:
    hash.sha256(0, filesize) == "96cc2bd9510971f030f72e5b9eca6641e8e61b91bca3166cb9cb6a25f4ec8062"
}
```

### Sample 52: `573490da5808bcff`

| Field | Value |
|---|---|
| SHA-256 | `573490da5808bcffcf61d37b9f82e784a9627d2d028687b66d1cddef502d90c1` |
| Family label | `unknown` |
| File name | `l11` |
| File type | `elf` |
| First seen | `2026-12-13 13:10:33` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a7483e495baea86249388baaa30de67` |
| SHA-1 | `3a6e5d6239bf65cfb260b3df164ec3964aeb6985` |
| SHA-256 | `573490da5808bcffcf61d37b9f82e784a9627d2d028687b66d1cddef502d90c1` |
| SHA3-384 | `a2062bc30b94e4c384f957104503fb3e640b55862d4a6c79db1e90771ce19e8ccb484e87999b8ce6e56fcd4180854207` |
| TLSH | `T1FF665B81FB48A126DA5B0A3248A30F70B3A16D42C1F4C96B8309F76F55B15FB694FED4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:AVan9PmoaeM0WQJvI3k2l9UHPZPXnEjEB:78vyWQWUcKnfB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_573490da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "573490da5808bcffcf61d37b9f82e784a9627d2d028687b66d1cddef502d90c1"
    family = "unknown"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-13 13:10:33"
  condition:
    hash.sha256(0, filesize) == "573490da5808bcffcf61d37b9f82e784a9627d2d028687b66d1cddef502d90c1"
}
```

### Sample 53: `bd666189786d87c5`

| Field | Value |
|---|---|
| SHA-256 | `bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-13 13:09:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `910768fcfd992848a479a9e53c558394` |
| SHA-1 | `310f1deffa8ea8a59789e2254a3913aa1c1fba78` |
| SHA-256 | `bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5` |
| SHA3-384 | `a599c9f026af6c1e43123066a4a308a473d56196621fd0495808c3d868ce2e2a00e756d81565f2ad34222adcf9457ae8` |
| TLSH | `T16AF35B45BD419A22C6D219B7FF1E428D3B2713B8D3DA71039D286F24778786B0F3A546` |
| TELFHASH | `t1dd711115df481afc6bd684e4c2ba553beaa4369e5700318b865deb1f9a83dc23039813` |
| SSDEEP | `3072:jCCKdIaUasxXGgVziMYHFszp6Mv0QT9bF10ic2ugRtXphsYICPUdESthylMoh2B:jCJItasxXGgVziMYlsz780f/tZhICPhq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_bd666189
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:09:31"
  condition:
    hash.sha256(0, filesize) == "bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5"
}
```

### Sample 54: `8f2376dc5f533967`

| Field | Value |
|---|---|
| SHA-256 | `8f2376dc5f533967ecc33be56b01c4bf05b41329415c2da2008a1ea7c3a0a4de` |
| Family label | `unknown` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-13 13:08:32` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a344ba9fda56b64389fb9b9bb1e7bd39` |
| SHA-1 | `29572cc3decf9bbae9c9d2f4b7a30efd510254b3` |
| SHA-256 | `8f2376dc5f533967ecc33be56b01c4bf05b41329415c2da2008a1ea7c3a0a4de` |
| SHA3-384 | `59f9fb7a6706e808e7f8cc19c95fe7d180fa25522a6337f48d28c5fde3cf4bdba6432cf8bcd60e9a239fef5dac2bc6a1` |
| TLSH | `T1E366F7C1ED91D28AC63D6D31EFE6EFD8D2672E315D885A4AC9C8F73E1CB214484B54A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:P5Hewlc1gRte9r0Fb8g7yT/C0EjrbodJ30EcmJvgDK7NC3346AxzbjhHHDt5EQ:P5Hewlc1gPe9IFbHHrK8xWjhnDjEQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_8f2376dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f2376dc5f533967ecc33be56b01c4bf05b41329415c2da2008a1ea7c3a0a4de"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-13 13:08:32"
  condition:
    hash.sha256(0, filesize) == "8f2376dc5f533967ecc33be56b01c4bf05b41329415c2da2008a1ea7c3a0a4de"
}
```

### Sample 55: `06b2e82a5725fb21`

| Field | Value |
|---|---|
| SHA-256 | `06b2e82a5725fb21cc2d8f409751c3f882e94595dc8d38b480faae5e268bad95` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-13 13:08:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f44949b66f1362614212c55f360de1a` |
| SHA-1 | `d526786edf78027c41e70118927635c4401aea6f` |
| SHA-256 | `06b2e82a5725fb21cc2d8f409751c3f882e94595dc8d38b480faae5e268bad95` |
| SHA3-384 | `d7c235ad41ba11dda4d76a12a004baa484deae1780b097c678c1d79df7c09da944aaf017dda923382ff7d9aebf2c630f` |
| TLSH | `T1D3F35B45B9419A22C6C619BBFB1E428D3B2713B8C3DA72079D286F2477C746B0E3B547` |
| TELFHASH | `t143715329bf880bacb7c185a492d7503ee7f4319d2b103a569659a70f6e13dc1b61cc17` |
| SSDEEP | `3072:6vByqnAmsAasxXGgVzQjb7mxD6uc6XRlKdn9FYjuASDYR97tZKuzhT3dlhgp:6v4vwasxXGgVzQH/53FP/MR97+uzV3Hm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_06b2e82a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06b2e82a5725fb21cc2d8f409751c3f882e94595dc8d38b480faae5e268bad95"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:08:29"
  condition:
    hash.sha256(0, filesize) == "06b2e82a5725fb21cc2d8f409751c3f882e94595dc8d38b480faae5e268bad95"
}
```

### Sample 56: `8425f71f75f4e5ef`

| Field | Value |
|---|---|
| SHA-256 | `8425f71f75f4e5ef1b4677895c6d89dded2ad5e9f71d20985564577ecf69ec24` |
| Family label | `unknown` |
| File name | `8425f71f75f4e5ef.html` |
| File type | `html` |
| First seen | `2026-12-13 13:06:40` |
| Reporter | `SamuelScheit` |
| Tags | `exploit-loader, html` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `452f2bcb9d7c210e4f426aa99ccab991` |
| SHA-1 | `f15f924e7b85c4528fa3d8f09f820afb70bb86c1` |
| SHA-256 | `8425f71f75f4e5ef1b4677895c6d89dded2ad5e9f71d20985564577ecf69ec24` |
| SHA3-384 | `034dfeed33d9676108617359500c8764e388272d4b44cb90c52ac8a2683f04899b86acbbae9ca77da66ff2b5a8e504dd` |
| TLSH | `T1EA22D7CAEB2D387F026130681C3E3188A33CD5BB2D5D8DF7BD49DA39619095D4363A65` |
| SSDEEP | `192:J+faf8/P6cFYDlrdAkBTvx7k5MEt7iAYFjp4vAQo9/Z/iIwPP:JYaAy7rdAkBLx7YM99leI8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `html`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_8425f71f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8425f71f75f4e5ef1b4677895c6d89dded2ad5e9f71d20985564577ecf69ec24"
    family = "unknown"
    file_name = "8425f71f75f4e5ef.html"
    file_type = "html"
    first_seen = "2026-12-13 13:06:40"
  condition:
    hash.sha256(0, filesize) == "8425f71f75f4e5ef1b4677895c6d89dded2ad5e9f71d20985564577ecf69ec24"
}
```

### Sample 57: `178c437aa7b7a9d5`

| Field | Value |
|---|---|
| SHA-256 | `178c437aa7b7a9d5bbf57040a98b29dd22a851ea010e3dab65ee59efdd750bf2` |
| Family label | `unknown` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-13 13:06:37` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40c6b233ab9e90d3ca0059bf8b8c9221` |
| SHA-1 | `90e69b9f50b706bdfea77cff700018e232ecf55c` |
| SHA-256 | `178c437aa7b7a9d5bbf57040a98b29dd22a851ea010e3dab65ee59efdd750bf2` |
| SHA3-384 | `309f01658a9717659aa5cdeed0f7eae44bfc2dd2c31410f0da8ba61e9a19d6d220f7054e438619de731c5477243e6119` |
| TLSH | `T16276FA08AD843BEAC46C4B7494EEC95622B46D104AF1463621A0FFE9FC776797F4788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:WN3/7P+X4KEfqHjdI7veYRK3BjGFBaffPUmktNTajJC3BoJ1ztFEg5Et:kqHgXRKCaffPUm7EmEt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_178c437a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "178c437aa7b7a9d5bbf57040a98b29dd22a851ea010e3dab65ee59efdd750bf2"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-13 13:06:37"
  condition:
    hash.sha256(0, filesize) == "178c437aa7b7a9d5bbf57040a98b29dd22a851ea010e3dab65ee59efdd750bf2"
}
```

### Sample 58: `37ea60af43bf2113`

| Field | Value |
|---|---|
| SHA-256 | `37ea60af43bf2113e229363e98364310fad151b587a7736382cbbbde023f12f5` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-13 13:06:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3afa19dd6bd84051a0cb0cea73afb705` |
| SHA-1 | `c1c8fed66105a5301726853ea01c2dede977bb94` |
| SHA-256 | `37ea60af43bf2113e229363e98364310fad151b587a7736382cbbbde023f12f5` |
| SHA3-384 | `cb4d6c41d5d110e6db0f720a73e2f3b84b5cb27ce4c8e6a66d7b2e4578cbd756256ddf728ebef657a14c39e58febd2aa` |
| TLSH | `T1BFF39D06B71C4947E1A71EB13A3F27D5E7EE9AD010F0A246695DFB4E8272E320185ECD` |
| SSDEEP | `3072:dQ433uxniLhHQAV2z3ZBOsdWXvNeSwCPM72XtM3M723u:dlOiLpQ/z3ZBO+WXvNeS7PM72XtOM72e` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_37ea60af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37ea60af43bf2113e229363e98364310fad151b587a7736382cbbbde023f12f5"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:06:34"
  condition:
    hash.sha256(0, filesize) == "37ea60af43bf2113e229363e98364310fad151b587a7736382cbbbde023f12f5"
}
```

### Sample 59: `8ac45a9403c81392`

| Field | Value |
|---|---|
| SHA-256 | `8ac45a9403c8139266c597b88a7c8e1a05bbef8fb064436376385857ec44f7a1` |
| Family label | `unknown` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-13 13:06:31` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4aa4eb035d327f6dc5bface78970f7d` |
| SHA-1 | `836dabd7af5562ec96a393411748d974ce9b8802` |
| SHA-256 | `8ac45a9403c8139266c597b88a7c8e1a05bbef8fb064436376385857ec44f7a1` |
| SHA3-384 | `969b064f9e3cb2936fa213be96678712696e536a3fc5659b7b17d35106121cfc0d7aad8bd0f0f57e8eeb3b92ae071bad` |
| TLSH | `T1CA7617137B6CEB0EC62821345DB2CA9427691C9641D79527B386F709E9F20BC896FCF1` |
| TELFHASH | `t10e9002510495590c79a408745d3cf30166f09817903c0419be945e85001c41c321c479` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:LUM6ah0GO3hMxjztF+e0AiZdPDkV5O03kQo5lej8RB8ludgHHEt5EZ:6eIU/QD8luqnEjEZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_8ac45a94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ac45a9403c8139266c597b88a7c8e1a05bbef8fb064436376385857ec44f7a1"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-13 13:06:31"
  condition:
    hash.sha256(0, filesize) == "8ac45a9403c8139266c597b88a7c8e1a05bbef8fb064436376385857ec44f7a1"
}
```

### Sample 60: `134b1a284d55911f`

| Field | Value |
|---|---|
| SHA-256 | `134b1a284d55911f1e2692100e5462b3d78fcc12a4cbeec6db46943135e393bd` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-13 13:05:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8f88cc6c7197925001bbee2c6a7e5bc2` |
| SHA-1 | `bb154dd2b83a7e16f4a5a4e8b1c00abe35497e30` |
| SHA-256 | `134b1a284d55911f1e2692100e5462b3d78fcc12a4cbeec6db46943135e393bd` |
| SHA3-384 | `fe0af858e196de38a1ed5e458bb6850d890f46f17301cbdb6787044857551a97dba3b98cd363cafd01e636842acda004` |
| TLSH | `T1D2044B4ABC819F21D9D625BBFE5E528D33531BB8D3EA71128D246F2463CA91B0F3B501` |
| TELFHASH | `t138413156cb645ebcfbc1819886ce202ed7e131fd36113406da4e6b6f5e236d2b426d03` |
| SSDEEP | `3072:rqnAT79h4PP/hbn4NHWxiWnsW5PlPi+ImP+aIz4wrPz/SIZyYs3MM72NyMoM72B:rqAHz4PP/hT4pWFNhN2aIz4wrr/SIK3z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_134b1a28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "134b1a284d55911f1e2692100e5462b3d78fcc12a4cbeec6db46943135e393bd"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-13 13:05:32"
  condition:
    hash.sha256(0, filesize) == "134b1a284d55911f1e2692100e5462b3d78fcc12a4cbeec6db46943135e393bd"
}
```

### Sample 61: `27378e62245eb390`

| Field | Value |
|---|---|
| SHA-256 | `27378e62245eb390324b23f2403b4d8dab33749fd95f5915d4993092d5ca16b5` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 13:04:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b5e34e154fcf116e3106470e6a65b9a` |
| SHA-1 | `4fd1775cfd5a0a99806eef29cdf0f55ca73e9cb1` |
| SHA-256 | `27378e62245eb390324b23f2403b4d8dab33749fd95f5915d4993092d5ca16b5` |
| SHA3-384 | `c2e13e4ad69189bb6fab1eaed12dd2f55cd05cad32b3412cbeaa38a05999ecd458e266de3574dd31c7470c8b3db8c40e` |
| TLSH | `T166556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSy:SDjxB4m5n8XlaPWi+d+a4TjxQP4E` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_061_27378e62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27378e62245eb390324b23f2403b4d8dab33749fd95f5915d4993092d5ca16b5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:04:38"
  condition:
    hash.sha256(0, filesize) == "27378e62245eb390324b23f2403b4d8dab33749fd95f5915d4993092d5ca16b5"
}
```

### Sample 62: `d5d37e3de5810b4a`

| Field | Value |
|---|---|
| SHA-256 | `d5d37e3de5810b4a2d3127eb5d67d2b4d1acce91b89de3591cd683037f01e6c5` |
| Family label | `Mirai` |
| File name | `nklarm6` |
| File type | `elf` |
| First seen | `2026-12-13 13:04:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a09860967099eb0f7f5684f4e2d6d4d3` |
| SHA-1 | `ea1ad4ed32fab6e3a845052f85727c9ea9961596` |
| SHA-256 | `d5d37e3de5810b4a2d3127eb5d67d2b4d1acce91b89de3591cd683037f01e6c5` |
| SHA3-384 | `0e58388685398193165e4155dca93aee440ce8e8207573491a6514806efee110e464fefa1d7e9e39987b3a4eeea9c262` |
| TLSH | `T17BF33C56BD919B21D5C125BBFE2E528D331317B8D3EE72129D246F60678B82B0F3B901` |
| TELFHASH | `t12141644afb681e997bc080a8d2de912987e831ed3f143853ad5d6a4e1d92cd1b025c1b` |
| SSDEEP | `3072:zDlLLSbl4FVwxAs/xSzltvv/DVde/7aPp8VhD3/M72AddtM72l:zDJSB4FVwxA3H/Dnejaha3/M72AdLM7G` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_d5d37e3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5d37e3de5810b4a2d3127eb5d67d2b4d1acce91b89de3591cd683037f01e6c5"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:04:35"
  condition:
    hash.sha256(0, filesize) == "d5d37e3de5810b4a2d3127eb5d67d2b4d1acce91b89de3591cd683037f01e6c5"
}
```

### Sample 63: `e8ae03ef93d0e45b`

| Field | Value |
|---|---|
| SHA-256 | `e8ae03ef93d0e45b937e80c919d22c28daffeff92e950370f0824628a0b78043` |
| Family label | `Mirai` |
| File name | `splsh4` |
| File type | `elf` |
| First seen | `2026-12-13 13:02:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c8175ca3c401b20caf164cd420db7d3c` |
| SHA-1 | `1faee75d3d9ee31ac44b0d2070067266e2c23caf` |
| SHA-256 | `e8ae03ef93d0e45b937e80c919d22c28daffeff92e950370f0824628a0b78043` |
| SHA3-384 | `7b708d5a0b30b561cab29b32715d4a67d39c5b6f7b71ae996b3c308abcc11b22f3ee903d535bf2eb92f5a663e9a50026` |
| TLSH | `T134D3CF22DA751E58D01D7670B076CF781F2356B041476EB658F9CA6BA083EC8B54A3FC` |
| SSDEEP | `3072:CXzVTPJO08cre0oh92N+KFmIFxyJOmgGMrzJM726TdkM72tt:+zVk08sehMsKF3Fxb+Mr9M726TmM72t` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_e8ae03ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8ae03ef93d0e45b937e80c919d22c28daffeff92e950370f0824628a0b78043"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:02:33"
  condition:
    hash.sha256(0, filesize) == "e8ae03ef93d0e45b937e80c919d22c28daffeff92e950370f0824628a0b78043"
}
```

### Sample 64: `06ca459602885f72`

| Field | Value |
|---|---|
| SHA-256 | `06ca459602885f7268678a377f48016631b7616bdb71b8c3ebe2839dace6edab` |
| Family label | `Mirai` |
| File name | `dlr.x86_64` |
| File type | `elf` |
| First seen | `2026-12-13 13:02:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62a6ed4c7eb7c8b38b91e912dc38a704` |
| SHA-1 | `ad2cc7544e8ea4987e214d11e7dadb45a7a78b0e` |
| SHA-256 | `06ca459602885f7268678a377f48016631b7616bdb71b8c3ebe2839dace6edab` |
| SHA3-384 | `0e59d3cacca76246969f31962605076957a0467fc30975c3a2e30bfb1b133baeb5b462e93c9008884dee96512fcb3848` |
| TLSH | `T14ED34A47B68244FDC049D23426AF2A76D865F97D133AB2E773C0BF163C0DE604A2B665` |
| TELFHASH | `t1b4213a381cd23aac62dfd71ab37af56df8b201800dd275759e3bbad1d8837c40955026` |
| SSDEEP | `3072:3o81TsrAoTryHxMFEg5n8zO+3o/fzVrQ7WyOB:Y8FsrAoTryHxMFEg5n4O7TIWLB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_06ca4596
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06ca459602885f7268678a377f48016631b7616bdb71b8c3ebe2839dace6edab"
    family = "Mirai"
    file_name = "dlr.x86_64"
    file_type = "elf"
    first_seen = "2026-12-13 13:02:27"
  condition:
    hash.sha256(0, filesize) == "06ca459602885f7268678a377f48016631b7616bdb71b8c3ebe2839dace6edab"
}
```

### Sample 65: `07e66a3954a5d282`

| Field | Value |
|---|---|
| SHA-256 | `07e66a3954a5d28282c85835be9843c0932ab26dee9e28c9cdff93fa69add3bd` |
| Family label | `unknown` |
| File name | `RFQ-087990-MT07980-11-2026-PR-06879-Order.JS` |
| File type | `js` |
| First seen | `2026-12-13 13:02:24` |
| Reporter | `Shark0x01` |
| Tags | `js, xworm` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `442c330dc79d60c85c762882cdc3643d` |
| SHA-1 | `f3735af36d4638482a9b61ebc9ac769c128b256e` |
| SHA-256 | `07e66a3954a5d28282c85835be9843c0932ab26dee9e28c9cdff93fa69add3bd` |
| SHA3-384 | `d562879c6c71fabbf14b38445d0fc41fac0a45ac8e85a180d1b45dae34a9942ac2b3f6c30c68a16765bdeb2342e8f8e9` |
| TLSH | `T1A71681435FCBF472E62DA71CD5369A205B0A6C5325C6EF3D30A8524CF261A17739CAE2` |
| SSDEEP | `98304:ZIKlUrOepf4Whx/6Y+KURnDQ3Rew+KsIRnNFEGjsrJn5x7S:ZIK2bpf4WhxRrunDQh9+KfRklJS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_07e66a39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07e66a3954a5d28282c85835be9843c0932ab26dee9e28c9cdff93fa69add3bd"
    family = "unknown"
    file_name = "RFQ-087990-MT07980-11-2026-PR-06879-Order.JS"
    file_type = "js"
    first_seen = "2026-12-13 13:02:24"
  condition:
    hash.sha256(0, filesize) == "07e66a3954a5d28282c85835be9843c0932ab26dee9e28c9cdff93fa69add3bd"
}
```

### Sample 66: `65a92aba870f2b2a`

| Field | Value |
|---|---|
| SHA-256 | `65a92aba870f2b2a4f2fb6e13ee9ed0c8b8558a56da62759132a4d7b032c7112` |
| Family label | `Mirai` |
| File name | `dlr.x86_64` |
| File type | `elf` |
| First seen | `2026-12-13 13:01:45` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d14997519a6328c3b9d6e88e5371d76` |
| SHA-1 | `db2832f595aa1b05b36fa3f6a0638f4e57007005` |
| SHA-256 | `65a92aba870f2b2a4f2fb6e13ee9ed0c8b8558a56da62759132a4d7b032c7112` |
| SHA3-384 | `c4ae20bd9f48a3127e385c86d190a5bfc9dae741b96988c52cb5fea5df350c190b85c2ff3df47ff636c8c3363113c231` |
| TLSH | `T14C23F19321ABF23AD4FF0AF9542C168CA51328096F923776548CB6FB58D0CD51F61F62` |
| SSDEEP | `768:XXX3q/s5fhXfnNoctd6s6rsFQ6wi/dWdDGDt7PnYCYwlGJ8VETAsj6x02s:X3q/s5fhXfNoJaPZ/dWdCDpPWqZDs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_65a92aba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65a92aba870f2b2a4f2fb6e13ee9ed0c8b8558a56da62759132a4d7b032c7112"
    family = "Mirai"
    file_name = "dlr.x86_64"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:45"
  condition:
    hash.sha256(0, filesize) == "65a92aba870f2b2a4f2fb6e13ee9ed0c8b8558a56da62759132a4d7b032c7112"
}
```

### Sample 67: `1a7de44b98b90f8e`

| Field | Value |
|---|---|
| SHA-256 | `1a7de44b98b90f8e4ebb90a7a139b0df0388ee45451c8bf610f33fa9f8316057` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 13:01:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bccab7b2285ede27d79385d85af6d9f1` |
| SHA-1 | `bd3a19bf605a26dc3874ffa6eeb659238a42b9ef` |
| SHA-256 | `1a7de44b98b90f8e4ebb90a7a139b0df0388ee45451c8bf610f33fa9f8316057` |
| SHA3-384 | `d1ec21f4fcb644075b0b2db63ba703e64b27df8119dfb42aa65d3a15c2bb0d73650c29de91f6695ab9913a1264dd00c0` |
| TLSH | `T1D8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSe:SDjxB4m5n8XlaPWi+d+a4TjxQP4Q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_067_1a7de44b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a7de44b98b90f8e4ebb90a7a139b0df0388ee45451c8bf610f33fa9f8316057"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:43"
  condition:
    hash.sha256(0, filesize) == "1a7de44b98b90f8e4ebb90a7a139b0df0388ee45451c8bf610f33fa9f8316057"
}
```

### Sample 68: `68e36870d28fdc07`

| Field | Value |
|---|---|
| SHA-256 | `68e36870d28fdc07b19e3792471561dc135fa85d63b880d8b055738c8f289132` |
| Family label | `Mirai` |
| File name | `dlr.arm6` |
| File type | `elf` |
| First seen | `2026-12-13 13:01:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7e24fea9ffcf6e2ce3099e67368a72f3` |
| SHA-1 | `955949a6538f7ee663e83cce0ec97d74121978af` |
| SHA-256 | `68e36870d28fdc07b19e3792471561dc135fa85d63b880d8b055738c8f289132` |
| SHA3-384 | `73d36690e2aa3d400affd884b655cddcc2e3fa2bd59798b988b286525597a7c39d033ab165c76bdbfdac4931c89dbd94` |
| TLSH | `T16AE32B86B8809A21C6C523BBFA2F008E331657A8E2DFB253CD145F6477CA85F0E77655` |
| TELFHASH | `t11a51ef52faa90efcb5e0c1908dea112f49fd36dd6b2112334a5d6e9bad435c1703ac23` |
| SSDEEP | `3072:YB65I0zWfCWKx7UL3/5LYwoLmpMguHcUWVUHalw7WDuH0ksfCWhEZL1j9OdXphH5:M0z1WKxSoLmpMguHcUWVUHalw7WDuH0t` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_68e36870
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68e36870d28fdc07b19e3792471561dc135fa85d63b880d8b055738c8f289132"
    family = "Mirai"
    file_name = "dlr.arm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:42"
  condition:
    hash.sha256(0, filesize) == "68e36870d28fdc07b19e3792471561dc135fa85d63b880d8b055738c8f289132"
}
```

### Sample 69: `d54838e6cbd3b238`

| Field | Value |
|---|---|
| SHA-256 | `d54838e6cbd3b23824abcf074f850039827b2ffa1a1a8c034da55e2c3dd7dc19` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-13 13:01:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d3d410dc290474a4573500d08e9dc38c` |
| SHA-1 | `82f16a2b72e258180de9b4eaf29bb88a43b748b4` |
| SHA-256 | `d54838e6cbd3b23824abcf074f850039827b2ffa1a1a8c034da55e2c3dd7dc19` |
| SHA3-384 | `6d9eca7c4b01b4f9a804361e8df6d4a673e46929c3397aef393c7aab5149772c1b1b3bfb3b292a4d112575e99316c059` |
| TLSH | `T16CF39D06B71C4947E1A71EB13A3F27D5E7EE9AD010F0A246695DFB4E8272E320185ECD` |
| SSDEEP | `3072:dQ433uPniLhHQAV2z3ZBgsdWXvNeSwCPM72XtM3M723B:dlQiLpQ/z3ZBg+WXvNeS7PM72XtOM72R` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_d54838e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d54838e6cbd3b23824abcf074f850039827b2ffa1a1a8c034da55e2c3dd7dc19"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:40"
  condition:
    hash.sha256(0, filesize) == "d54838e6cbd3b23824abcf074f850039827b2ffa1a1a8c034da55e2c3dd7dc19"
}
```

### Sample 70: `beef4bac03535e0d`

| Field | Value |
|---|---|
| SHA-256 | `beef4bac03535e0d8a47310a9fe3aaabe6d4726855978af886ff1b04832b2fa9` |
| Family label | `VisionBot` |
| File name | `9` |
| File type | `elf` |
| First seen | `2026-12-13 13:01:01` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c337a508030a171703894bd96077dcf5` |
| SHA-1 | `ae77addbb4295c306f308d82037f829ff3b3ed47` |
| SHA-256 | `beef4bac03535e0d8a47310a9fe3aaabe6d4726855978af886ff1b04832b2fa9` |
| SHA3-384 | `f1cf599b3463d257104804f2269e0d1b736df8893d5c44efdd0260d1a457d868d38a68577cada20f8a6dc43f83c6ff7f` |
| TLSH | `T1FF760752BF88DE5FE29432368AA6C33873D57D0181A064329752F71D1FBE2A4C91BDD8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:9DzQgETZ9zSTyRaOQD6UxYvMdRblWDuGaHHEt5EN:6SVBvMD2nEjEN` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_070_beef4bac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "beef4bac03535e0d8a47310a9fe3aaabe6d4726855978af886ff1b04832b2fa9"
    family = "VisionBot"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:01"
  condition:
    hash.sha256(0, filesize) == "beef4bac03535e0d8a47310a9fe3aaabe6d4726855978af886ff1b04832b2fa9"
}
```

### Sample 71: `8b6d905206af1c54`

| Field | Value |
|---|---|
| SHA-256 | `8b6d905206af1c5487202a1dc9f3cb11c7899657799577838befc838f6b0f331` |
| Family label | `unknown` |
| File name | `10` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:58` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b06afb12d85bdc7921f009416d72f84d` |
| SHA-1 | `791fb644c790b8f01c315e48877a313b4739b0e1` |
| SHA-256 | `8b6d905206af1c5487202a1dc9f3cb11c7899657799577838befc838f6b0f331` |
| SHA3-384 | `9f2e5642f22ff1913fba1983c3c325897b9182f25c045cc805f7659eb475d2e96ab90211c2c38465dfaa4a12e36aca5c` |
| TLSH | `T1F3760955AEC32B6BC1DC037441ED625A62543F454AA2472323B4EBEC3E7773CAF5A848` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:MUCtzGDENocu6JXgjpRaVTf8NxYl5dYbDW3iEg5E7:MzdO4oR6JXfrSeIE7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_8b6d9052
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b6d905206af1c5487202a1dc9f3cb11c7899657799577838befc838f6b0f331"
    family = "unknown"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:58"
  condition:
    hash.sha256(0, filesize) == "8b6d905206af1c5487202a1dc9f3cb11c7899657799577838befc838f6b0f331"
}
```

### Sample 72: `75feff91f1d24936`

| Field | Value |
|---|---|
| SHA-256 | `75feff91f1d2493660f66cd8351471389ecf6eca406757875e7c73f93e02c18b` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:55` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `442958384f4a39434c665495433add27` |
| SHA-1 | `d5a695376d06f4b75dd84400c3b79fd9f31b0aea` |
| SHA-256 | `75feff91f1d2493660f66cd8351471389ecf6eca406757875e7c73f93e02c18b` |
| SHA3-384 | `442f7f546105f7557c24722241d9dcc2dcdf412dd05fa227aae4aac1c811db3983e2b64c7c18b3dd23646c49e9c7b39e` |
| TLSH | `T1B1F39D06B71C4947E1A71EB13A3F27D5E7EE9AD010F0A246695DFB4E8272E320185ECD` |
| SSDEEP | `3072:dQ433usniLhHQAV2z3ZBjsdWXvNeSwCPM72XtM3M723N:dlniLpQ/z3ZBj+WXvNeS7PM72XtOM72d` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_75feff91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75feff91f1d2493660f66cd8351471389ecf6eca406757875e7c73f93e02c18b"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:55"
  condition:
    hash.sha256(0, filesize) == "75feff91f1d2493660f66cd8351471389ecf6eca406757875e7c73f93e02c18b"
}
```

### Sample 73: `eeb8bd56d259a4cf`

| Field | Value |
|---|---|
| SHA-256 | `eeb8bd56d259a4cf28d1d9729413906c84047c7fccfce0a3b52748936df7dc59` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:51` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6da5ebe7470939dbe9697db4a4c924f` |
| SHA-1 | `1ac48461aea60838c6a9f9181c111d6c9a3a2666` |
| SHA-256 | `eeb8bd56d259a4cf28d1d9729413906c84047c7fccfce0a3b52748936df7dc59` |
| SHA3-384 | `7d6b6ddfa2da050aa90e50bed34f09559bb958630ae56e7cab667e15073e273fc89bca41cca7be2ddc61aa8eee9fbce2` |
| TLSH | `T173556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSQ:SDjxB4m5n8XlaPWi+d+a4TjxQP4a` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_073_eeb8bd56
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eeb8bd56d259a4cf28d1d9729413906c84047c7fccfce0a3b52748936df7dc59"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:51"
  condition:
    hash.sha256(0, filesize) == "eeb8bd56d259a4cf28d1d9729413906c84047c7fccfce0a3b52748936df7dc59"
}
```

### Sample 74: `d31eb9520680a163`

| Field | Value |
|---|---|
| SHA-256 | `d31eb9520680a16372662a4a88aa82ee236ef341123cf242343e136c73ef652c` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:49` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d8ce31485862366f13947093499b965` |
| SHA-1 | `f0dbbbba89c472bb52f5afcb7112199f621a5975` |
| SHA-256 | `d31eb9520680a16372662a4a88aa82ee236ef341123cf242343e136c73ef652c` |
| SHA3-384 | `bf14e01563cad4ef0d7c447dc1685239e6f301826dcad64c9e4391e8f40068a3ef8d62dbc4f01b913fbd15152ea9209a` |
| TLSH | `T12FF34C45B9419A22C6C619B7FF1E428D3B2713B8C3DA71039D296F24778B86B0E3B547` |
| TELFHASH | `t1f3d080659f0489fdf511969081f73b5cd274f0a9690330e505ec7e0a5f32d937751d40` |
| SSDEEP | `3072:lj0PHbIoHasxXGgVzlMCnf/61dsgX/PKdn9FB7REEYgC1Kh6aVhTBdHh1T:ljkHb5asxXGgVzlnn2C3FXWgC1ZaVVBt` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_d31eb952
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d31eb9520680a16372662a4a88aa82ee236ef341123cf242343e136c73ef652c"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:49"
  condition:
    hash.sha256(0, filesize) == "d31eb9520680a16372662a4a88aa82ee236ef341123cf242343e136c73ef652c"
}
```

### Sample 75: `b6ec22262bbc86c4`

| Field | Value |
|---|---|
| SHA-256 | `b6ec22262bbc86c4f629bbc4907f08f6879de7804bde6fb497ebd440a7751108` |
| Family label | `Mirai` |
| File name | `jklx86` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:46` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a58a993f1c7df6928defcdb15cfea9d4` |
| SHA-1 | `f162faf1fb02fe1552f1933df364f1f95dcbe901` |
| SHA-256 | `b6ec22262bbc86c4f629bbc4907f08f6879de7804bde6fb497ebd440a7751108` |
| SHA3-384 | `e943e31d2f2b5a69307daaa2953bd6be495666cf91c3e662502103ec30ca7fa513b1a8ed2a5d1b08038c1ceaecf1c267` |
| TLSH | `T10FE38F8AE683D1FAE81A09713427F37297356177002AEA47E3F0EE36ED61B01951677C` |
| TELFHASH | `t1394137bbfdb119e877d09804d39f2721ee2ee9277920257d06f2178035f651261b6c39` |
| SSDEEP | `3072:ECz02K7Yhn4Ps5Iw9p07mFtrVqkMqHM72zFlM728:EXBYhjjp07mPAkM72zFlM728` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_b6ec2226
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6ec22262bbc86c4f629bbc4907f08f6879de7804bde6fb497ebd440a7751108"
    family = "Mirai"
    file_name = "jklx86"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:46"
  condition:
    hash.sha256(0, filesize) == "b6ec22262bbc86c4f629bbc4907f08f6879de7804bde6fb497ebd440a7751108"
}
```

### Sample 76: `364e2ae934a0297b`

| Field | Value |
|---|---|
| SHA-256 | `364e2ae934a0297b8d0fe478731fa1f9192e13c66c7a8d7fe51920e39294f91a` |
| Family label | `Mirai` |
| File name | `zersh4` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc78078aab4994914124217b2c1eb2b3` |
| SHA-1 | `cf17cba05742ff341082cf99dc1ff6ca638f8c56` |
| SHA-256 | `364e2ae934a0297b8d0fe478731fa1f9192e13c66c7a8d7fe51920e39294f91a` |
| SHA3-384 | `4fa4655c63c0f1f20f146073476e3a0e93371403637091b1515bf49d610d12270eedc882ab0cf2af205ac5416a9c3677` |
| TLSH | `T1D7D3C062DAB45D28E02D2B71B075CF799F23B16040977FF658E4C66A6083DC8718A7F4` |
| SSDEEP | `3072:jHDZO8Ikcwi0zrgtv5ksYhMnTXM99hA0sAjM721tdtM72Eo:bDZOaHikUu5hKTKDFsAjM721tLM72E` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_364e2ae9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "364e2ae934a0297b8d0fe478731fa1f9192e13c66c7a8d7fe51920e39294f91a"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:43"
  condition:
    hash.sha256(0, filesize) == "364e2ae934a0297b8d0fe478731fa1f9192e13c66c7a8d7fe51920e39294f91a"
}
```

### Sample 77: `38ba11af8b697687`

| Field | Value |
|---|---|
| SHA-256 | `38ba11af8b69768726565fbd3f80f2a628ae143272c4479a58457eac176506d1` |
| Family label | `Mirai` |
| File name | `nabarm6` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:41` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0097cd9c339917fcbd89038731e9345b` |
| SHA-1 | `9af3ac0bf80f27e2e49448af0b154e18ffb0bd7e` |
| SHA-256 | `38ba11af8b69768726565fbd3f80f2a628ae143272c4479a58457eac176506d1` |
| SHA3-384 | `243d33e3c4d8c2dbc64746a200390851f4f4d6c6ba506665594376f646b2d1a6c508ac54e9b85088cc01dcd6e269506c` |
| TLSH | `T1BEF33C56BC919B26D5C116BBFE1E528D331317B8D3EE72129D246F24638B86B0F3B901` |
| TELFHASH | `t1dc4185158b681decb7c280d8d299503aebf931ee33013556ee1db59b4606ce33125c27` |
| SSDEEP | `3072:RI5ReKRjxdlpmOKg7jOC8DStv1bP8FHB8uCak9tQ75Ugp32M72NVMZM72KR:RIDekxdlpmOKg7j1dP8NB4amq2m32M7a` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_38ba11af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38ba11af8b69768726565fbd3f80f2a628ae143272c4479a58457eac176506d1"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:41"
  condition:
    hash.sha256(0, filesize) == "38ba11af8b69768726565fbd3f80f2a628ae143272c4479a58457eac176506d1"
}
```

### Sample 78: `68d79770e4bd8910`

| Field | Value |
|---|---|
| SHA-256 | `68d79770e4bd8910f9801f21759f0d56557a2012f056a4e9435731d8c746c948` |
| Family label | `Mirai` |
| File name | `dlr.arm6` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7741c3feef73cb3083c390297f91f33` |
| SHA-1 | `7a0ffe6d7659c7ecf13b1ec4c476175d324ca607` |
| SHA-256 | `68d79770e4bd8910f9801f21759f0d56557a2012f056a4e9435731d8c746c948` |
| SHA3-384 | `6b6db5dbe57e610d3e2104589e700ec1f7f32043f4e11ddd2e05240cf78c5833738d0e6281ef6b4d1f3d968f21c9918e` |
| TLSH | `T1872301A44097A59397B12A72B92B48CC9FB8C73EB2BF704E1904E384F0574E652DD3C1` |
| SSDEEP | `768:0VupaC9ZgDNM6h4mYhg0ff0Hfx2cIYU0HMMvwJFRHtKq3vDmKQ9q3UELAm:0VuoCMNM6h4mwgs8lM2EtKovDbZLR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_68d79770
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68d79770e4bd8910f9801f21759f0d56557a2012f056a4e9435731d8c746c948"
    family = "Mirai"
    file_name = "dlr.arm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:36"
  condition:
    hash.sha256(0, filesize) == "68d79770e4bd8910f9801f21759f0d56557a2012f056a4e9435731d8c746c948"
}
```

### Sample 79: `899796644d661334`

| Field | Value |
|---|---|
| SHA-256 | `899796644d661334cc2e613df72ebf33989bd0a10fe0e27a7f94b0692f6475d5` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2026-12-13 13:00:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e97eb061ca89c896da0ee26e7e31d5df` |
| SHA-1 | `b222f7e907847067695142dbb8b78aa516f233c1` |
| SHA-256 | `899796644d661334cc2e613df72ebf33989bd0a10fe0e27a7f94b0692f6475d5` |
| SHA3-384 | `891698a04f2f8189a049150d3fbd604445d8f25552a615de707d5c50b5d1bcaa8f6aa8207ed1af104455132422c5c48c` |
| TLSH | `T1F9E39F8AE683D1FAE81A09713427F37357316176002AEA47E7F0EE36ED61B01951677C` |
| TELFHASH | `t1474156abfeb11afc3bd08804d39a6a21ee3ea527351025fd1af2129035f65122179d39` |
| SSDEEP | `3072:kL9peMKi5i1zeonB8kIw95B7mldrl6kQqHM72zF+M728:kDR5i1zetQ5B7mfAQM72zF+M728` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_89979664
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "899796644d661334cc2e613df72ebf33989bd0a10fe0e27a7f94b0692f6475d5"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:34"
  condition:
    hash.sha256(0, filesize) == "899796644d661334cc2e613df72ebf33989bd0a10fe0e27a7f94b0692f6475d5"
}
```

### Sample 80: `cae8be3796f928cc`

| Field | Value |
|---|---|
| SHA-256 | `cae8be3796f928cc6d78c383daea8ac941cff798f85364b2dab91e23145cdf96` |
| Family label | `unknown` |
| File name | `favico.ico` |
| File type | `sh` |
| First seen | `2026-12-13 12:59:44` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13aa5607da00e02eec38cdceb91fa781` |
| SHA-1 | `2d1f33bd9bdd9a663b4cc2ab3b3a8083ef055f88` |
| SHA-256 | `cae8be3796f928cc6d78c383daea8ac941cff798f85364b2dab91e23145cdf96` |
| SHA3-384 | `15890b8f029e69cb26592cbb60409a550bdca0c4ec9a0bc37b761f347c46ff51c665b7ae40160c425a7a45543098dc86` |
| TLSH | `T1060370B2B6609930B58DCC7CE6740C116486B41BD4193A14705EB8F89FFD2A8EDB8BF5` |
| SSDEEP | `768:efc9J3pNd9y464571VnJ64EnIgiK2N1nS8wj:ok5Nd9y464p1VnJ64EnIP1SX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_cae8be37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cae8be3796f928cc6d78c383daea8ac941cff798f85364b2dab91e23145cdf96"
    family = "unknown"
    file_name = "favico.ico"
    file_type = "sh"
    first_seen = "2026-12-13 12:59:44"
  condition:
    hash.sha256(0, filesize) == "cae8be3796f928cc6d78c383daea8ac941cff798f85364b2dab91e23145cdf96"
}
```

### Sample 81: `002e2fe252b9cc71`

| Field | Value |
|---|---|
| SHA-256 | `002e2fe252b9cc71c937c5c3c0f1f794b95e86da3890a46c955a38ee9d517584` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-13 12:59:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ebff18001e48758d3935d6ae514d9f55` |
| SHA-1 | `bb0bfaddfbbc2a81c832305ebf2a6f0804610354` |
| SHA-256 | `002e2fe252b9cc71c937c5c3c0f1f794b95e86da3890a46c955a38ee9d517584` |
| SHA3-384 | `89494bb975698e1a2c49b61258f9816c69afb9a3444c90449eff16976cb5440899c580567a58cbad6a3e51dd6737f188` |
| TLSH | `T101F33C56BC919B26D5C126BBFE1E528D331317B8D3DF72128D246F64638B86B0E3B901` |
| TELFHASH | `t1a6c0c0000481caf1c3c001ccd4f22234db20f1af038021c24d884fd30422de1f802712` |
| SSDEEP | `3072:L5fcYUO2p48bbC5fCjHYZTg2ctth4UeRaU88patozGc632M72NYM+M72qN:L50YWe8bbC5f0HY+P4UeIUla6m32M72T` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_002e2fe2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "002e2fe252b9cc71c937c5c3c0f1f794b95e86da3890a46c955a38ee9d517584"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:39"
  condition:
    hash.sha256(0, filesize) == "002e2fe252b9cc71c937c5c3c0f1f794b95e86da3890a46c955a38ee9d517584"
}
```

### Sample 82: `a7990461c24a9877`

| Field | Value |
|---|---|
| SHA-256 | `a7990461c24a9877c37ba1a4c30508e16028f1e67f8d7a043ad6f292f62f0e77` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-13 12:59:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `93eb9135dfc2abb0b0058dd4b7642afa` |
| SHA-1 | `20f4441179a60d4cc27edc71433052d17d73e105` |
| SHA-256 | `a7990461c24a9877c37ba1a4c30508e16028f1e67f8d7a043ad6f292f62f0e77` |
| SHA3-384 | `85fc84cf75ddeabb9a3e04a7e756fec42fad38e1bef4ddbc852631d85b0f666727de273c3d11fb937f309edafa34f8a5` |
| TLSH | `T139D38ECAE787E1FAF80A05B13167F3765631723B0126DA97D3F4AD32EC21A02951676C` |
| TELFHASH | `t15c4139f9afa50de8b7d09412c3ce6b16ea2dd177202025bb06f337a432f61116179c39` |
| SSDEEP | `3072:MDTVIDjmn7AB+5JXRZvGkMB6FqUM72mMpM72X:aIDjmUwRUQM72mMpM72X` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_a7990461
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7990461c24a9877c37ba1a4c30508e16028f1e67f8d7a043ad6f292f62f0e77"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:37"
  condition:
    hash.sha256(0, filesize) == "a7990461c24a9877c37ba1a4c30508e16028f1e67f8d7a043ad6f292f62f0e77"
}
```

### Sample 83: `159d143d0336d123`

| Field | Value |
|---|---|
| SHA-256 | `159d143d0336d12309f86411309044a33d430d0e4267b8ead985d5f98c5f4787` |
| Family label | `unknown` |
| File name | `8` |
| File type | `elf` |
| First seen | `2026-12-13 12:59:34` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `983a3d6e9fce6c1faa6b37ce0b1bda6e` |
| SHA-1 | `98a9959f95f6931e618da7e7530628e220d4e57f` |
| SHA-256 | `159d143d0336d12309f86411309044a33d430d0e4267b8ead985d5f98c5f4787` |
| SHA3-384 | `c742e07af334d06d35e2c809b9d4625021bd8208a95136b3619f5fc5c7b2d5e544ca3795a25fc2513f76390013d7ebc1` |
| TLSH | `T1ED76F714ACC52BE6C06C4F7494EACA5622B46E144AF1463621A4FFEDBC762397F47C8C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:8PJhftt9xCu54lF4KiLMcCzCjOnxqzlZecsbt2C7bVFEg5Ed:FlFwBC+TUbNEd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_159d143d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "159d143d0336d12309f86411309044a33d430d0e4267b8ead985d5f98c5f4787"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:34"
  condition:
    hash.sha256(0, filesize) == "159d143d0336d12309f86411309044a33d430d0e4267b8ead985d5f98c5f4787"
}
```

### Sample 84: `d7490d3c054b09df`

| Field | Value |
|---|---|
| SHA-256 | `d7490d3c054b09dffa962b7ec04df6bdc85e96eb37d7d8f24b8dab27e9ef1bab` |
| Family label | `Mirai` |
| File name | `dlr.arm5` |
| File type | `elf` |
| First seen | `2026-12-13 12:59:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7987c02f1555ba47765a58c060670cfb` |
| SHA-1 | `495f38858f9573e1d875b8f1fbc46b153f552161` |
| SHA-256 | `d7490d3c054b09dffa962b7ec04df6bdc85e96eb37d7d8f24b8dab27e9ef1bab` |
| SHA3-384 | `35cfcaec6ef4263da458d56e7ec76eb5745ddd1845769abf09a803de1b09fa672d6e3d68e9b8116ffb728eaa523b6bef` |
| TLSH | `T189D32946AC919A3AC6D023BBFA6F118D331153E8D2DB7207DC281B687ACA51F1E37745` |
| TELFHASH | `t18fe06144ec769e2cdcd759b4ec9c0365a501622351174f20df20dae0c83f414e30ce4a` |
| SSDEEP | `3072:GA4WyZescozD5FfMjz+87z50my8N9ijfNLPbnt5ObnKW:SW0zco/MV0woDdmJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_d7490d3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7490d3c054b09dffa962b7ec04df6bdc85e96eb37d7d8f24b8dab27e9ef1bab"
    family = "Mirai"
    file_name = "dlr.arm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:22"
  condition:
    hash.sha256(0, filesize) == "d7490d3c054b09dffa962b7ec04df6bdc85e96eb37d7d8f24b8dab27e9ef1bab"
}
```

### Sample 85: `9a1c46d2c9c850bb`

| Field | Value |
|---|---|
| SHA-256 | `9a1c46d2c9c850bb628183d4615d39ea0f5c9615d1cf5ba2a8517d45b716078f` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-13 12:58:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9254e6522577fa067e170180d0ab40de` |
| SHA-1 | `358ace6df8e58a2e3cc62c282a5ebb1e28cfd27b` |
| SHA-256 | `9a1c46d2c9c850bb628183d4615d39ea0f5c9615d1cf5ba2a8517d45b716078f` |
| SHA3-384 | `6e5648e7377213718d118fcc29bafb1e35e5e3edd0353399f4804fbd10dd4003f5b9039e4638c7228ff0cb98836bf923` |
| TLSH | `T127F37DDAF000CD7EFC0B9337525B4B09F260637066931736A16BB9A3A83A1A54C6FF45` |
| SSDEEP | `3072:D81Nuw2fqGhBYirOmGdnC1HhBr0OC0te795Hk265M72NG0M72rx:D8bZ2fqGrYirOmmnw5Cce795E2uM72NF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_9a1c46d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a1c46d2c9c850bb628183d4615d39ea0f5c9615d1cf5ba2a8517d45b716078f"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:42"
  condition:
    hash.sha256(0, filesize) == "9a1c46d2c9c850bb628183d4615d39ea0f5c9615d1cf5ba2a8517d45b716078f"
}
```

### Sample 86: `2da94a04bbb8d69a`

| Field | Value |
|---|---|
| SHA-256 | `2da94a04bbb8d69abd55024bbc8c35724f10bd420b4e4931d8758423e39721ab` |
| Family label | `Mirai` |
| File name | `jklarm` |
| File type | `elf` |
| First seen | `2026-12-13 12:58:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4cacbf2b2f6e844aa4c0f433b35fb8b2` |
| SHA-1 | `a7f40d8df604af40a2c9c6bb576edf6e47ae573b` |
| SHA-256 | `2da94a04bbb8d69abd55024bbc8c35724f10bd420b4e4931d8758423e39721ab` |
| SHA3-384 | `8bad510a5c4d3d22a2379c0a75362c137447639775773433ad73678ba18c5db08634d8a3e784f684871522cf3dbcc4ce` |
| TLSH | `T169F34B45B9419A22C6C615B7FF1E428D3B2713B8D3DA31039E296F24778B86B0F3B546` |
| TELFHASH | `t120d022231788c2ec32820820c0e6cb7c3fa0e032060650dad88cac09c340ea3e232606` |
| SSDEEP | `3072:Lbjhbs7mVasxXGgVzzf7uomdmVP/lU6ZZwyUrRf08/28YPDBJlBpK5hyeM+hW2:Lbts7wasxXGgVzzfSom0FUBV0kQPDBLL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_2da94a04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2da94a04bbb8d69abd55024bbc8c35724f10bd420b4e4931d8758423e39721ab"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:39"
  condition:
    hash.sha256(0, filesize) == "2da94a04bbb8d69abd55024bbc8c35724f10bd420b4e4931d8758423e39721ab"
}
```

### Sample 87: `1588e4fb241d67f2`

| Field | Value |
|---|---|
| SHA-256 | `1588e4fb241d67f2c9a217913fd8347454d9e244d498370c9e2a22944e1aba63` |
| Family label | `Mirai` |
| File name | `dlr.arm5` |
| File type | `elf` |
| First seen | `2026-12-13 12:58:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a907e17bf641e834653ec8723fecb999` |
| SHA-1 | `1fc7cd57214a53be6f8196be8e4ddff90a9c43b5` |
| SHA-256 | `1588e4fb241d67f2c9a217913fd8347454d9e244d498370c9e2a22944e1aba63` |
| SHA3-384 | `296f658cd6798929f6596bd7f6e8312043ce0cd4a33c3912da503dfd00f4106edc1404ff7cea733ace85914dbec21ad3` |
| TLSH | `T1EB03E191B62BCC795F609D3DCE8449511BE60C14C2FB314712929B84FB8A68F4DBD2CB` |
| SSDEEP | `768:K6NY7g63g8KfdFKjmJ2Pb13ig0Yuu42s1TOJJ3/lIM/vpOy0zsoZXs3Uozlx:fY93g8KCCSN0BTc9lvOy0zQz/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_1588e4fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1588e4fb241d67f2c9a217913fd8347454d9e244d498370c9e2a22944e1aba63"
    family = "Mirai"
    file_name = "dlr.arm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:36"
  condition:
    hash.sha256(0, filesize) == "1588e4fb241d67f2c9a217913fd8347454d9e244d498370c9e2a22944e1aba63"
}
```

### Sample 88: `4c1eb9e832a58c7e`

| Field | Value |
|---|---|
| SHA-256 | `4c1eb9e832a58c7e6885e085f7cbf9e5f21dfa4aa059892fe3d2210c292fdf22` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-13 12:58:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1495611f0e314d2a738d36ee09b5be6b` |
| SHA-1 | `ba37759e8e3ebd8e3a47167103d8732de95b093d` |
| SHA-256 | `4c1eb9e832a58c7e6885e085f7cbf9e5f21dfa4aa059892fe3d2210c292fdf22` |
| SHA3-384 | `d3314bfab572df2c94ac8c504ef966163c9ac51ecaa7ac3066efc5dda3428a569121d99315e0601890a8612ed6a969ba` |
| TLSH | `T11DE37DDAF400CD3EFC0BD73742678A09F22167606553163AA167F9A3993B1E94C6FE42` |
| SSDEEP | `3072:z//10o/f+L3/YiBLV5HOdBWU2dvLI/6Gn02FYKxmyc8M72IxSZM72KrGhE:zHz/f+LvYiB55uBWm6P2FYKsyFM72IxR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_4c1eb9e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c1eb9e832a58c7e6885e085f7cbf9e5f21dfa4aa059892fe3d2210c292fdf22"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:34"
  condition:
    hash.sha256(0, filesize) == "4c1eb9e832a58c7e6885e085f7cbf9e5f21dfa4aa059892fe3d2210c292fdf22"
}
```

### Sample 89: `3de203c47ca6d09c`

| Field | Value |
|---|---|
| SHA-256 | `3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c` |
| Family label | `unknown` |
| File name | `3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c` |
| File type | `elf` |
| First seen | `2026-12-13 12:58:07` |
| Reporter | `boyke` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aac685a0c36a7acce0c6a8158a317d88` |
| SHA-1 | `0c743ae6cace02db7fe8e3e12097098fa1c2c5af` |
| SHA-256 | `3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c` |
| SHA3-384 | `c75fc501dd2f86815708f04a8b3c9647e589d6d2f37cac89c5a85e3e3f821aa5dbc019d3ee7690b9f70fe6a49bc28117` |
| TLSH | `T1A121CA8E6F704FF9F165C93887375A3577AE520807D08109E1ACE6506EC030E889F7EA` |
| SSDEEP | `24:3u4dsgpGRD8AmyT/z2HdllPDMqtWB4u37I8pa8+Ddz3N9l5zBkEp7ilAGnEMrTAt:exgpDQ2H7m1ErD/9LuEp8nn25` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_3de203c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c"
    family = "unknown"
    file_name = "3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:07"
  condition:
    hash.sha256(0, filesize) == "3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c"
}
```

### Sample 90: `61e7851bd3bc857e`

| Field | Value |
|---|---|
| SHA-256 | `61e7851bd3bc857e02d49723676f7c288bcb953f1925f51b6c5a32d5b4c6792a` |
| Family label | `Mirai` |
| File name | `splmips` |
| File type | `elf` |
| First seen | `2026-12-13 12:57:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8e67e631c562aa29140c6e910eab860` |
| SHA-1 | `8297992321268777a66e910a849ece9c4edc4163` |
| SHA-256 | `61e7851bd3bc857e02d49723676f7c288bcb953f1925f51b6c5a32d5b4c6792a` |
| SHA3-384 | `46225eac8830978dd9b17f0a8ebb4f855e3eade172b721f9d180ca1eccdeebf5197d1125d8c648e7f6455b4a0b59584b` |
| TLSH | `T1EC14F80E7E218F7DF769C3344BB78B25979823D626E1D681D1ACE9005E2434D642FFA8` |
| TELFHASH | `t11c318e5c497413e097351c9a5aedffb3d5a130df5b222d278e11a8aea77dc829e00c1c` |
| SSDEEP | `6144:yNwvShpuMWgYsBRROWuVCyo1u3TbHml0DIXM729ftM72eV:yNwvShoMW8uVCyo1u3TbHmeUXjOV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_61e7851b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61e7851bd3bc857e02d49723676f7c288bcb953f1925f51b6c5a32d5b4c6792a"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:40"
  condition:
    hash.sha256(0, filesize) == "61e7851bd3bc857e02d49723676f7c288bcb953f1925f51b6c5a32d5b4c6792a"
}
```

### Sample 91: `d4560ce96959b6ec`

| Field | Value |
|---|---|
| SHA-256 | `d4560ce96959b6ec41bcf5de19c6fa8a712de2e2197bbdb6796208143e4f2be1` |
| Family label | `Mirai` |
| File name | `splarm7` |
| File type | `elf` |
| First seen | `2026-12-13 12:57:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c51146e857ee83c9cf42e87fd67c4850` |
| SHA-1 | `9b4c3026f7026004b0e53fb173a3bb943a9bc8b9` |
| SHA-256 | `d4560ce96959b6ec41bcf5de19c6fa8a712de2e2197bbdb6796208143e4f2be1` |
| SHA3-384 | `8b82753d5caa00205135b6671defce60faecd779e63a7e67e5bcae5f84a2ae733e5284cc56e279916d4833ed1344d1f8` |
| TLSH | `T14A045B4ABD819F11D9D625BBFE5E528D33531BB8E3EA71128D246F2063CA91B0F3B501` |
| TELFHASH | `t1c0415224db284ebcb7d281ac96de212e8bf634fe7f012413c61e565f5d631c27425813` |
| SSDEEP | `3072:rCQFZ9tXUmh2EQWFl6EHqThGcLC3mPaUTYwrEE5Ii+UP3+M72NeM/M72Z:rCyZ9RUmh2EQWFl6P22PaUTYwrh5Ic36` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_d4560ce9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4560ce96959b6ec41bcf5de19c6fa8a712de2e2197bbdb6796208143e4f2be1"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:38"
  condition:
    hash.sha256(0, filesize) == "d4560ce96959b6ec41bcf5de19c6fa8a712de2e2197bbdb6796208143e4f2be1"
}
```

### Sample 92: `5217b206b4e101a6`

| Field | Value |
|---|---|
| SHA-256 | `5217b206b4e101a67b8b1e4840a93d43f73a54be35b6297b0d00ff7b138fb376` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-13 12:57:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a0787b47e15be63b7bcd000f1d26da26` |
| SHA-1 | `fdd4aad26906317b72356a179c04518b763b68f0` |
| SHA-256 | `5217b206b4e101a67b8b1e4840a93d43f73a54be35b6297b0d00ff7b138fb376` |
| SHA3-384 | `dc2c7f6ebddcb91a1e887ac2cf1b31b82d04703ca0c611f9be33d360c4565217ebbbb33abe80074c4c1792521b154390` |
| TLSH | `T14C044B4ABD819F11D9D625BBFE5E528D33131BB8D3EA71128D246F2463CA91B0F3B901` |
| TELFHASH | `t11341415acb5009fdb7d282a8c79e202f97e932bd27141147e94d7b1b9e239d1b426807` |
| SSDEEP | `3072:iawJLuFWMIXvoGxrz4CAWviWnsW5Ml3OpTGm0azm3wcYZGFIZyY73sM72NkMMM7F:iauLu4JvoGxv4lWf23e30azm3wc+GFIA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_5217b206
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5217b206b4e101a67b8b1e4840a93d43f73a54be35b6297b0d00ff7b138fb376"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:35"
  condition:
    hash.sha256(0, filesize) == "5217b206b4e101a67b8b1e4840a93d43f73a54be35b6297b0d00ff7b138fb376"
}
```

### Sample 93: `e2cb3a8de6f1f468`

| Field | Value |
|---|---|
| SHA-256 | `e2cb3a8de6f1f46829be8dd0f3a57dc14b70e4b5f0dc72c9231cc20ae67d690b` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-13 12:57:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ecdb416d741d7b272c961b9fe1a0a0f0` |
| SHA-1 | `fd13842802da29ad44d1d299ffb0f1a3ebc088d0` |
| SHA-256 | `e2cb3a8de6f1f46829be8dd0f3a57dc14b70e4b5f0dc72c9231cc20ae67d690b` |
| SHA3-384 | `83ab432a65e29b510370199deb4c980e91be1c338ee5640cfc7da0e922f651036a13d5436d5988dc2bf4a7db4f1ce5df` |
| TLSH | `T106556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSI:SDjxB4m5n8XlaPWi+d+a4TjxQP4y` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_093_e2cb3a8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2cb3a8de6f1f46829be8dd0f3a57dc14b70e4b5f0dc72c9231cc20ae67d690b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:32"
  condition:
    hash.sha256(0, filesize) == "e2cb3a8de6f1f46829be8dd0f3a57dc14b70e4b5f0dc72c9231cc20ae67d690b"
}
```

### Sample 94: `302b8c18a4388316`

| Field | Value |
|---|---|
| SHA-256 | `302b8c18a4388316aeb1a0fb52c61661b293a6e123ea6f119fbb1c543a302502` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-13 12:56:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68d4f08f483cda8a428fe797756adf9c` |
| SHA-1 | `2751e3aefc7ce65b809634e285ce32fc1b139bbe` |
| SHA-256 | `302b8c18a4388316aeb1a0fb52c61661b293a6e123ea6f119fbb1c543a302502` |
| SHA3-384 | `18bb134ed7581c9212d550ca02c97faef47e806537a0e90c6fb10b32cd97e4c62493ad3a6263eedf05fd7b123441cbf6` |
| TLSH | `T175E38F8AE683D1FAE81A09713427F37297316177002AEA47E7F0EE36ED61B01951677C` |
| TELFHASH | `t1394137bbfdb119e877d09804d39f2721ee2ee9277920257d06f2178035f651261b6c39` |
| SSDEEP | `3072:ECz02K7jhn4Ps5Iw9pT7mFtrVqkMqHM72zFlM728:EXBjhjjpT7mPAkM72zFlM728` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_302b8c18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "302b8c18a4388316aeb1a0fb52c61661b293a6e123ea6f119fbb1c543a302502"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:36"
  condition:
    hash.sha256(0, filesize) == "302b8c18a4388316aeb1a0fb52c61661b293a6e123ea6f119fbb1c543a302502"
}
```

### Sample 95: `5df373b25a593179`

| Field | Value |
|---|---|
| SHA-256 | `5df373b25a5931795043408458c00d9b7c70116e7f252ec1723a0194c8cc4138` |
| Family label | `Mirai` |
| File name | `nklarm5` |
| File type | `elf` |
| First seen | `2026-12-13 12:56:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `837060b2d7b292d9dd2fd84ad33c33b3` |
| SHA-1 | `c8a3ada2fe49312d865c94938db1849740356c3a` |
| SHA-256 | `5df373b25a5931795043408458c00d9b7c70116e7f252ec1723a0194c8cc4138` |
| SHA3-384 | `ff4c70dd76fd1d5440f2449442f59037f083f8f8745557e30ad5a4d7ed9cce3d74a0529fcacc1fb373c238e78f572558` |
| TLSH | `T152E34B45B9419A22C6C619B7FB1E438D3B2713B8C3DA72079D186F24778B82B0F7A546` |
| TELFHASH | `t121d0123a9940adbc7110d53440eb2664d268a4ef5a1424aa09989f4adba2d077111745` |
| SSDEEP | `3072:Di/g70h9WrqB4sAVXQoi247W971sY7jmvBWLdbhTjdghh:Di4707cqSsBt817jm54dbVjub` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_5df373b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5df373b25a5931795043408458c00d9b7c70116e7f252ec1723a0194c8cc4138"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:33"
  condition:
    hash.sha256(0, filesize) == "5df373b25a5931795043408458c00d9b7c70116e7f252ec1723a0194c8cc4138"
}
```

### Sample 96: `df3be78aab905149`

| Field | Value |
|---|---|
| SHA-256 | `df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5` |
| Family label | `unknown` |
| File name | `df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5` |
| File type | `elf` |
| First seen | `2026-12-13 12:56:29` |
| Reporter | `boyke` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b815793fff5786d7c9762590d1db4a0` |
| SHA-1 | `875ba99d7c217e589bc5cbab8c326589c9200443` |
| SHA-256 | `df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5` |
| SHA3-384 | `2f3055a940a1ea419fa470dfea55d74a536ef84d12a7d32baa8d06cd7482adfa09eb8f34a97761345c323218f6fd8ee4` |
| TLSH | `T1F7D04C95D7D3BD57CC60027785134FA512A088954611C7036671145C1C672451D56199` |
| SSDEEP | `6:BtkHlgLycYX4ll0tfQXlaMFuilKl0NN1Zz:BrLyzX4llMQvy0N7z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_df3be78a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5"
    family = "unknown"
    file_name = "df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:29"
  condition:
    hash.sha256(0, filesize) == "df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5"
}
```

### Sample 97: `0a1d8e742dbe65aa`

| Field | Value |
|---|---|
| SHA-256 | `0a1d8e742dbe65aa67eb0d9f4151f9950b822d20c5a6f1433511cdf586872805` |
| Family label | `Mirai` |
| File name | `dlr.mpsl` |
| File type | `elf` |
| First seen | `2026-12-13 12:56:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d73569aed90fc2450e4a8cdbddf1dc1d` |
| SHA-1 | `49e8c547d4ac46bccae4d6a75715bb381b1989cf` |
| SHA-256 | `0a1d8e742dbe65aa67eb0d9f4151f9950b822d20c5a6f1433511cdf586872805` |
| SHA3-384 | `fd95a5e415462a3c5d52992b8b6ff54acaa660e0201369d1eb358887d2d6d6c8ed6c0fe3eafdf3be1e70f96e64393deb` |
| TLSH | `T14004E64A7B310FF7E89FCD3785EA1706149D181A22A97F72BA34D818B64B24F15D39B0` |
| SSDEEP | `1536:4JSGslhvaXsWDVNcd6uKlqlX8wi7f1aQIlJ29a5L0Ocj1gNNIkjiRZcpsXeyt1El:4J8lhvaXsiV6RKlqlX67lQdZliRt8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_0a1d8e74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a1d8e742dbe65aa67eb0d9f4151f9950b822d20c5a6f1433511cdf586872805"
    family = "Mirai"
    file_name = "dlr.mpsl"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:21"
  condition:
    hash.sha256(0, filesize) == "0a1d8e742dbe65aa67eb0d9f4151f9950b822d20c5a6f1433511cdf586872805"
}
```

### Sample 98: `9de09290755abe2e`

| Field | Value |
|---|---|
| SHA-256 | `9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771` |
| Family label | `unknown` |
| File name | `9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771` |
| File type | `elf` |
| First seen | `2026-12-13 12:56:01` |
| Reporter | `boyke` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `383eaea897bcfc1697223f8901e050cb` |
| SHA-1 | `b520c25b330f295be6c6d0d040f7fd0dc0532635` |
| SHA-256 | `9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771` |
| SHA3-384 | `805b4c143621d9d8bd3ea11903ead2ef427e01310292c6686043f0f5d54b1c6a559c679f6bbd00952fbfe8aa64341753` |
| TLSH | `T119E01266D380F821C0FC903840078B0A7329C880749233138B202D0BBC222BC2C07842` |
| SSDEEP | `6:Btk/t+lwL/48tbIOktbIFMiIl0NqkxHUCZve3UCH:BAL/4QvktEW0fx0CZvekCH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_9de09290
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771"
    family = "unknown"
    file_name = "9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:01"
  condition:
    hash.sha256(0, filesize) == "9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771"
}
```

### Sample 99: `ce02ee37761fa800`

| Field | Value |
|---|---|
| SHA-256 | `ce02ee37761fa8004197e64e2583628e753bbc016d4cb4d577c5d1c06d57f811` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-13 12:55:41` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `15aa5044086a5f890c8e77015d868547` |
| SHA-1 | `735747678cb72d475615f91aa0dc73210f23869d` |
| SHA-256 | `ce02ee37761fa8004197e64e2583628e753bbc016d4cb4d577c5d1c06d57f811` |
| SHA3-384 | `050801710a3e35cb6cedc6120fbbc5dcd1c15b60fdb187b4347db7bb28e01a8fde06f2eb766cb7c0325c63729ff6f016` |
| TLSH | `T141F34B4ABC809F21D5D625BBFE5E528D33131BB8D3EA71129D246F64638B92B0F3B501` |
| TELFHASH | `t103416594fb5c5afcfbe08268d2ee222e7bb131791b053811d159a65dca52cc37426c03` |
| SSDEEP | `3072:rQbd7dXmKNo96beupDGUROlTyBKta20xYrK05iZPC3HM72A0dgM72j:rQ1d2KNo96be3Fy4ta20xYrL5f3HM72a` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_ce02ee37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce02ee37761fa8004197e64e2583628e753bbc016d4cb4d577c5d1c06d57f811"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-13 12:55:41"
  condition:
    hash.sha256(0, filesize) == "ce02ee37761fa8004197e64e2583628e753bbc016d4cb4d577c5d1c06d57f811"
}
```

### Sample 100: `02e913344427aaeb`

| Field | Value |
|---|---|
| SHA-256 | `02e913344427aaeb2735694570cee50962c238a41538229d4799e372b046a735` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-13 12:55:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce2d7315e45e310b3ba3fa42513fdbd9` |
| SHA-1 | `56a993502ed39ae022284e4c623991cba04825e8` |
| SHA-256 | `02e913344427aaeb2735694570cee50962c238a41538229d4799e372b046a735` |
| SHA3-384 | `9d46b7d8027e2b1003be5fd939fb287fdd34e17b5f0a09f415578524b3726f3b81065c1a03703ac095c3a70138f22061` |
| TLSH | `T154F34B45B9419A22C6D615B7FB1E438D3B2717B8D3DA32039E282F24778B46B0F3B546` |
| TELFHASH | `t128713411df182bac7bd180d0c2ae5576f6b0359a53143597cb6ceb4f9a83dc77429823` |
| SSDEEP | `3072:3+6r4V7H7n2CJYYs3mZIQieAkyeSPf+YzSY4G2tbzhyfMEhx:3+g41DxYYbWUmVzSYebz4fBj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_100_02e91334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02e913344427aaeb2735694570cee50962c238a41538229d4799e372b046a735"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:55:39"
  condition:
    hash.sha256(0, filesize) == "02e913344427aaeb2735694570cee50962c238a41538229d4799e372b046a735"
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
 * Generated: 2026-12-13T13:35:18.950347+00:00
 */

rule MalwareBazaar_unknown_001_43af03a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43af03a3bb65c520f01df04d4a2c45d4a34417ed1242d3dac701480e2940bb17"
    family = "unknown"
    file_name = "dlr.m68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:34:33"
  condition:
    hash.sha256(0, filesize) == "43af03a3bb65c520f01df04d4a2c45d4a34417ed1242d3dac701480e2940bb17"
}

rule MalwareBazaar_unknown_002_b5989cf2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5989cf28a1fd6bcb6af186497b123b066129f04c678c82509d02bbc31df6977"
    family = "unknown"
    file_name = "dlr.sh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:34:31"
  condition:
    hash.sha256(0, filesize) == "b5989cf28a1fd6bcb6af186497b123b066129f04c678c82509d02bbc31df6977"
}

rule MalwareBazaar_unknown_003_f3ef0a41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3ef0a41e3bdc8bd94cad801a12f8d24992dfb96f3f25f46501aa86fb42e4b80"
    family = "unknown"
    file_name = "ib.sh"
    file_type = "sh"
    first_seen = "2026-12-13 13:32:37"
  condition:
    hash.sha256(0, filesize) == "f3ef0a41e3bdc8bd94cad801a12f8d24992dfb96f3f25f46501aa86fb42e4b80"
}

rule MalwareBazaar_unknown_004_b7d9caa3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7d9caa324f6914f598b9b54f2699d13de253e4f26e7c569453c32823c2e9fa6"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-13 13:32:33"
  condition:
    hash.sha256(0, filesize) == "b7d9caa324f6914f598b9b54f2699d13de253e4f26e7c569453c32823c2e9fa6"
}

rule MalwareBazaar_Mirai_005_7ca19dd0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ca19dd0f0a5008e5df63a54278087a70a1611552d006271a1d3f65079ef58a0"
    family = "Mirai"
    file_name = "dlr.mips"
    file_type = "elf"
    first_seen = "2026-12-13 13:32:21"
  condition:
    hash.sha256(0, filesize) == "7ca19dd0f0a5008e5df63a54278087a70a1611552d006271a1d3f65079ef58a0"
}

rule MalwareBazaar_Mirai_006_d0177731
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d01777311769d1f5a4abc9b3111b8e8a25781f3fa747640da75cbcdfa3b503d8"
    family = "Mirai"
    file_name = "dlr.mips"
    file_type = "elf"
    first_seen = "2026-12-13 13:31:36"
  condition:
    hash.sha256(0, filesize) == "d01777311769d1f5a4abc9b3111b8e8a25781f3fa747640da75cbcdfa3b503d8"
}

rule MalwareBazaar_Mirai_007_6ff2578f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ff2578ffc179e42455d9dac9c6a43a6d153d1e1c6f83d743ea52148d8bb99cd"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-13 13:31:33"
  condition:
    hash.sha256(0, filesize) == "6ff2578ffc179e42455d9dac9c6a43a6d153d1e1c6f83d743ea52148d8bb99cd"
}

rule MalwareBazaar_unknown_008_b5a233b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5a233b143a7e7fb2957485201991b60cd85d70a68962b50eb56a50d6375b179"
    family = "unknown"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-13 13:31:31"
  condition:
    hash.sha256(0, filesize) == "b5a233b143a7e7fb2957485201991b60cd85d70a68962b50eb56a50d6375b179"
}

rule MalwareBazaar_Mirai_009_bf2b5ee9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf2b5ee99fd3a3f418e7892d693573ee31d8a18fa1fd2cf8996a63852f03d93f"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-13 13:28:32"
  condition:
    hash.sha256(0, filesize) == "bf2b5ee99fd3a3f418e7892d693573ee31d8a18fa1fd2cf8996a63852f03d93f"
}

rule MalwareBazaar_Prometei_010_58341672
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "583416725928565dec22bfe262604d9259dd9e0b31c33ffb8f0623523781d52d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:27:35"
  condition:
    hash.sha256(0, filesize) == "583416725928565dec22bfe262604d9259dd9e0b31c33ffb8f0623523781d52d"
}

rule MalwareBazaar_Mirai_011_f37f4f33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f37f4f332790b92ff222cd96d81232a473d9e40cf3fb0880f80a989cb3c4566d"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:27:32"
  condition:
    hash.sha256(0, filesize) == "f37f4f332790b92ff222cd96d81232a473d9e40cf3fb0880f80a989cb3c4566d"
}

rule MalwareBazaar_Mirai_012_6f14a56a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f14a56a8f671cd123720c6428f93d34b8839a59247150953d8bc566c79c6b18"
    family = "Mirai"
    file_name = "dlr.i686"
    file_type = "elf"
    first_seen = "2026-12-13 13:27:22"
  condition:
    hash.sha256(0, filesize) == "6f14a56a8f671cd123720c6428f93d34b8839a59247150953d8bc566c79c6b18"
}

rule MalwareBazaar_Mirai_013_f5dce231
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5dce23119ffb4fffcad8433197089a1b83ca404b4b31c91b1125f5128a8649f"
    family = "Mirai"
    file_name = "dlr.i686"
    file_type = "elf"
    first_seen = "2026-12-13 13:26:31"
  condition:
    hash.sha256(0, filesize) == "f5dce23119ffb4fffcad8433197089a1b83ca404b4b31c91b1125f5128a8649f"
}

rule MalwareBazaar_unknown_014_4d704500
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d7045008b741b028a4059cc634dfeac51fcd497514b979fa999bada5a20911e"
    family = "unknown"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:38"
  condition:
    hash.sha256(0, filesize) == "4d7045008b741b028a4059cc634dfeac51fcd497514b979fa999bada5a20911e"
}

rule MalwareBazaar_unknown_015_5c4f9a6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c4f9a6c5a06ebaa4b461585e2af4f8e117bd38e3304b97070d1012e664e325a"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:34"
  condition:
    hash.sha256(0, filesize) == "5c4f9a6c5a06ebaa4b461585e2af4f8e117bd38e3304b97070d1012e664e325a"
}

rule MalwareBazaar_unknown_016_ed9cb923
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed9cb923969061bd132e046ac6de284c7d233e53ea428e3db9a24cb9b0471f60"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:29"
  condition:
    hash.sha256(0, filesize) == "ed9cb923969061bd132e046ac6de284c7d233e53ea428e3db9a24cb9b0471f60"
}

rule MalwareBazaar_unknown_017_a729fbaa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a729fbaa354436640287442610ba80acded8bb393611bc70f097dc506b9c3d43"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-13 13:25:25"
  condition:
    hash.sha256(0, filesize) == "a729fbaa354436640287442610ba80acded8bb393611bc70f097dc506b9c3d43"
}

rule MalwareBazaar_unknown_018_8ea76414
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ea764149e42161ce099022d98efa77875d31a4ada98aeacc7dd986334d29a2c"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-13 13:24:33"
  condition:
    hash.sha256(0, filesize) == "8ea764149e42161ce099022d98efa77875d31a4ada98aeacc7dd986334d29a2c"
}

rule MalwareBazaar_unknown_019_cbd7e23d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbd7e23d1e4e8894f2b711f858b8af51e14cd953f62445d5e1c27068aff645dc"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-13 13:24:31"
  condition:
    hash.sha256(0, filesize) == "cbd7e23d1e4e8894f2b711f858b8af51e14cd953f62445d5e1c27068aff645dc"
}

rule MalwareBazaar_Mirai_020_7eff4a30
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7eff4a30bcaf8becd2f8dd10d418eb5a22e13f43602fe61c6449f0a9233d22d8"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:23:28"
  condition:
    hash.sha256(0, filesize) == "7eff4a30bcaf8becd2f8dd10d418eb5a22e13f43602fe61c6449f0a9233d22d8"
}

rule MalwareBazaar_unknown_021_41c59c18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41c59c18dc53996bebbcc529b8c48c70daa13a7ccf65926360dac9782f2cbd08"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-13 13:22:22"
  condition:
    hash.sha256(0, filesize) == "41c59c18dc53996bebbcc529b8c48c70daa13a7ccf65926360dac9782f2cbd08"
}

rule MalwareBazaar_unknown_022_da97e217
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da97e217d8b770edb3ba5423d904ef302dcf587a1b5fd54539ba28243fa9285c"
    family = "unknown"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-13 13:21:36"
  condition:
    hash.sha256(0, filesize) == "da97e217d8b770edb3ba5423d904ef302dcf587a1b5fd54539ba28243fa9285c"
}

rule MalwareBazaar_Mirai_023_9ed97118
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ed97118bb7491b38ef2eeed551f1848485a7fdda7c2d069d9027f5749e84b93"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-13 13:21:33"
  condition:
    hash.sha256(0, filesize) == "9ed97118bb7491b38ef2eeed551f1848485a7fdda7c2d069d9027f5749e84b93"
}

rule MalwareBazaar_unknown_024_0a9b8c43
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a9b8c43f182ef9557d298c23eb8ab88ee85617353ab701534c1961b829682d9"
    family = "unknown"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-13 13:21:31"
  condition:
    hash.sha256(0, filesize) == "0a9b8c43f182ef9557d298c23eb8ab88ee85617353ab701534c1961b829682d9"
}

rule MalwareBazaar_Mirai_025_551e0661
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551e0661de5356785cf3d21e5a32848c660d1f61b1fd37492a412b0048abd63c"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:20:36"
  condition:
    hash.sha256(0, filesize) == "551e0661de5356785cf3d21e5a32848c660d1f61b1fd37492a412b0048abd63c"
}

rule MalwareBazaar_Mirai_026_b22863da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b22863dab96a7f0c76694ab5a256d244ef87fefb4acc9f127f404f177197608c"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:20:33"
  condition:
    hash.sha256(0, filesize) == "b22863dab96a7f0c76694ab5a256d244ef87fefb4acc9f127f404f177197608c"
}

rule MalwareBazaar_Prometei_027_71b77f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71b77f53e1b745a286a88dab1318245a3da4a3823149e0f8d9b8ceac46c80de4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:20:31"
  condition:
    hash.sha256(0, filesize) == "71b77f53e1b745a286a88dab1318245a3da4a3823149e0f8d9b8ceac46c80de4"
}

rule MalwareBazaar_unknown_028_8fa3bd93
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8fa3bd938f27df39ab34cd895a901b260e1100d06dcd65c73680070dc0e00f8b"
    family = "unknown"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-13 13:19:32"
  condition:
    hash.sha256(0, filesize) == "8fa3bd938f27df39ab34cd895a901b260e1100d06dcd65c73680070dc0e00f8b"
}

rule MalwareBazaar_unknown_029_646c436e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "646c436ebffa8925b6a349287c3215c26361aafabe57ab75b7eb68f35d075dc9"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-13 13:19:24"
  condition:
    hash.sha256(0, filesize) == "646c436ebffa8925b6a349287c3215c26361aafabe57ab75b7eb68f35d075dc9"
}

rule MalwareBazaar_unknown_030_fc7c2517
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc7c25178233b3f873d6ea367633ef006019d7bfa09e8478fcf9de43d68021e8"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-13 13:18:33"
  condition:
    hash.sha256(0, filesize) == "fc7c25178233b3f873d6ea367633ef006019d7bfa09e8478fcf9de43d68021e8"
}

rule MalwareBazaar_Prometei_031_169af9db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "169af9db497291efdbe4587cd95bd59b0d3a4d82accf71e6b03fc960be630bd0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:18:31"
  condition:
    hash.sha256(0, filesize) == "169af9db497291efdbe4587cd95bd59b0d3a4d82accf71e6b03fc960be630bd0"
}

rule MalwareBazaar_Mirai_032_948219a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "948219a8cdace438cb9145870ec81eca2b14779e91853d0e926de994f75a6927"
    family = "Mirai"
    file_name = "dlr.arm7"
    file_type = "elf"
    first_seen = "2026-12-13 13:18:25"
  condition:
    hash.sha256(0, filesize) == "948219a8cdace438cb9145870ec81eca2b14779e91853d0e926de994f75a6927"
}

rule MalwareBazaar_Mirai_033_1b5ed98a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b5ed98a34c06f70e260d374d6f813937acac261f9ac5900ad7869a44bbb046b"
    family = "Mirai"
    file_name = "dlr.arm7"
    file_type = "elf"
    first_seen = "2026-12-13 13:17:31"
  condition:
    hash.sha256(0, filesize) == "1b5ed98a34c06f70e260d374d6f813937acac261f9ac5900ad7869a44bbb046b"
}

rule MalwareBazaar_Mirai_034_3f36cf55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f36cf559353258ff00d9d9f222eed70a3da4a9cf7e8745f0c58d21ff038765d"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-13 13:16:31"
  condition:
    hash.sha256(0, filesize) == "3f36cf559353258ff00d9d9f222eed70a3da4a9cf7e8745f0c58d21ff038765d"
}

rule MalwareBazaar_unknown_035_063275f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "063275f357333a2e463eddc9e86de635b4ef3f8c92c4f0707a3700b4849da407"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-13 13:16:24"
  condition:
    hash.sha256(0, filesize) == "063275f357333a2e463eddc9e86de635b4ef3f8c92c4f0707a3700b4849da407"
}

rule MalwareBazaar_unknown_036_6ae66124
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ae6612424c1cf73275ed0d5339fb9c32a0ac3758e7fca201b75afe370e6baed"
    family = "unknown"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-13 13:15:36"
  condition:
    hash.sha256(0, filesize) == "6ae6612424c1cf73275ed0d5339fb9c32a0ac3758e7fca201b75afe370e6baed"
}

rule MalwareBazaar_unknown_037_45d49201
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45d492018fd351f7c87fa93ab05d179031e88ec396ca26891617b97250fcbfd8"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-13 13:15:33"
  condition:
    hash.sha256(0, filesize) == "45d492018fd351f7c87fa93ab05d179031e88ec396ca26891617b97250fcbfd8"
}

rule MalwareBazaar_Mirai_038_41085de7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41085de701b1ce0c991f9e26e0ec7d658b6af964e6ebd0640319f07de050d5b0"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-13 13:14:32"
  condition:
    hash.sha256(0, filesize) == "41085de701b1ce0c991f9e26e0ec7d658b6af964e6ebd0640319f07de050d5b0"
}

rule MalwareBazaar_unknown_039_c88eaed3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c88eaed33b51f256fe953b8b901a431ff2fb1c63c55e129a0cd27cbfd6fe3665"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-13 13:14:30"
  condition:
    hash.sha256(0, filesize) == "c88eaed33b51f256fe953b8b901a431ff2fb1c63c55e129a0cd27cbfd6fe3665"
}

rule MalwareBazaar_unknown_040_d2b1ef99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2b1ef99760e74cfd2b58110bd1ce31c086e3b5094154e90e7c2076efc32ad28"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-13 13:13:39"
  condition:
    hash.sha256(0, filesize) == "d2b1ef99760e74cfd2b58110bd1ce31c086e3b5094154e90e7c2076efc32ad28"
}

rule MalwareBazaar_unknown_041_99026984
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9902698480c56fda76b0e3d48a5329aaa81cdeb37e85240a7551ec9207c011c3"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-13 13:13:26"
  condition:
    hash.sha256(0, filesize) == "9902698480c56fda76b0e3d48a5329aaa81cdeb37e85240a7551ec9207c011c3"
}

rule MalwareBazaar_unknown_042_a24fc853
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a24fc85365303d3f3f7a2460349d9910379ae81daec0835280f013b788ae35ff"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:42"
  condition:
    hash.sha256(0, filesize) == "a24fc85365303d3f3f7a2460349d9910379ae81daec0835280f013b788ae35ff"
}

rule MalwareBazaar_Mirai_043_78475c4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78475c4f15427f8ec436ef1057e7cd7b1a581c95807589c15bade8f8fb0ed98f"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:39"
  condition:
    hash.sha256(0, filesize) == "78475c4f15427f8ec436ef1057e7cd7b1a581c95807589c15bade8f8fb0ed98f"
}

rule MalwareBazaar_Mirai_044_afc7b37f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afc7b37f7476f71a5c10537d6aa0ba015623888bcc8a0a6a7c67332c2a212e92"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:36"
  condition:
    hash.sha256(0, filesize) == "afc7b37f7476f71a5c10537d6aa0ba015623888bcc8a0a6a7c67332c2a212e92"
}

rule MalwareBazaar_Mirai_045_11cca826
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11cca82608dcdfd034e14fdb12cc2421d7a0d7f9a2a1c037307d413d7a7b15d3"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:34"
  condition:
    hash.sha256(0, filesize) == "11cca82608dcdfd034e14fdb12cc2421d7a0d7f9a2a1c037307d413d7a7b15d3"
}

rule MalwareBazaar_Mirai_046_3e8a1ca3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e8a1ca37d5f37f535f41ae65b8e46beb953a0b18fb0caaf732d1998bae579c6"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-13 13:12:32"
  condition:
    hash.sha256(0, filesize) == "3e8a1ca37d5f37f535f41ae65b8e46beb953a0b18fb0caaf732d1998bae579c6"
}

rule MalwareBazaar_Mirai_047_04557b2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04557b2ec5cf19c5c56ce5bed2837f64ba77d6e0f2d6b146a4d86586725fa509"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:37"
  condition:
    hash.sha256(0, filesize) == "04557b2ec5cf19c5c56ce5bed2837f64ba77d6e0f2d6b146a4d86586725fa509"
}

rule MalwareBazaar_unknown_048_39adf622
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39adf622b0f104b99c11d5533518becf084c1a4147b5cf26212167f8d9d876d5"
    family = "unknown"
    file_name = "agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:35"
  condition:
    hash.sha256(0, filesize) == "39adf622b0f104b99c11d5533518becf084c1a4147b5cf26212167f8d9d876d5"
}

rule MalwareBazaar_Mirai_049_cf63cbb2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf63cbb23d98c9ad931da27f0f5286bd54093f5751d8961773b54d068e32e2d7"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:31"
  condition:
    hash.sha256(0, filesize) == "cf63cbb23d98c9ad931da27f0f5286bd54093f5751d8961773b54d068e32e2d7"
}

rule MalwareBazaar_unknown_050_86979a17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86979a17304af48e305cbec4ae7d2d38d2dc8319e5fe5ed2ba48327b44444a0f"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-13 13:11:26"
  condition:
    hash.sha256(0, filesize) == "86979a17304af48e305cbec4ae7d2d38d2dc8319e5fe5ed2ba48327b44444a0f"
}

rule MalwareBazaar_unknown_051_96cc2bd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96cc2bd9510971f030f72e5b9eca6641e8e61b91bca3166cb9cb6a25f4ec8062"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-13 13:10:35"
  condition:
    hash.sha256(0, filesize) == "96cc2bd9510971f030f72e5b9eca6641e8e61b91bca3166cb9cb6a25f4ec8062"
}

rule MalwareBazaar_unknown_052_573490da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "573490da5808bcffcf61d37b9f82e784a9627d2d028687b66d1cddef502d90c1"
    family = "unknown"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-13 13:10:33"
  condition:
    hash.sha256(0, filesize) == "573490da5808bcffcf61d37b9f82e784a9627d2d028687b66d1cddef502d90c1"
}

rule MalwareBazaar_Mirai_053_bd666189
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:09:31"
  condition:
    hash.sha256(0, filesize) == "bd666189786d87c5b874a9459ce0328827c22fd4fed1ff71af17374b805b1bd5"
}

rule MalwareBazaar_unknown_054_8f2376dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f2376dc5f533967ecc33be56b01c4bf05b41329415c2da2008a1ea7c3a0a4de"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-13 13:08:32"
  condition:
    hash.sha256(0, filesize) == "8f2376dc5f533967ecc33be56b01c4bf05b41329415c2da2008a1ea7c3a0a4de"
}

rule MalwareBazaar_Mirai_055_06b2e82a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06b2e82a5725fb21cc2d8f409751c3f882e94595dc8d38b480faae5e268bad95"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:08:29"
  condition:
    hash.sha256(0, filesize) == "06b2e82a5725fb21cc2d8f409751c3f882e94595dc8d38b480faae5e268bad95"
}

rule MalwareBazaar_unknown_056_8425f71f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8425f71f75f4e5ef1b4677895c6d89dded2ad5e9f71d20985564577ecf69ec24"
    family = "unknown"
    file_name = "8425f71f75f4e5ef.html"
    file_type = "html"
    first_seen = "2026-12-13 13:06:40"
  condition:
    hash.sha256(0, filesize) == "8425f71f75f4e5ef1b4677895c6d89dded2ad5e9f71d20985564577ecf69ec24"
}

rule MalwareBazaar_unknown_057_178c437a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "178c437aa7b7a9d5bbf57040a98b29dd22a851ea010e3dab65ee59efdd750bf2"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-13 13:06:37"
  condition:
    hash.sha256(0, filesize) == "178c437aa7b7a9d5bbf57040a98b29dd22a851ea010e3dab65ee59efdd750bf2"
}

rule MalwareBazaar_Mirai_058_37ea60af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37ea60af43bf2113e229363e98364310fad151b587a7736382cbbbde023f12f5"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:06:34"
  condition:
    hash.sha256(0, filesize) == "37ea60af43bf2113e229363e98364310fad151b587a7736382cbbbde023f12f5"
}

rule MalwareBazaar_unknown_059_8ac45a94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ac45a9403c8139266c597b88a7c8e1a05bbef8fb064436376385857ec44f7a1"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-13 13:06:31"
  condition:
    hash.sha256(0, filesize) == "8ac45a9403c8139266c597b88a7c8e1a05bbef8fb064436376385857ec44f7a1"
}

rule MalwareBazaar_Mirai_060_134b1a28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "134b1a284d55911f1e2692100e5462b3d78fcc12a4cbeec6db46943135e393bd"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-13 13:05:32"
  condition:
    hash.sha256(0, filesize) == "134b1a284d55911f1e2692100e5462b3d78fcc12a4cbeec6db46943135e393bd"
}

rule MalwareBazaar_Prometei_061_27378e62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27378e62245eb390324b23f2403b4d8dab33749fd95f5915d4993092d5ca16b5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:04:38"
  condition:
    hash.sha256(0, filesize) == "27378e62245eb390324b23f2403b4d8dab33749fd95f5915d4993092d5ca16b5"
}

rule MalwareBazaar_Mirai_062_d5d37e3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5d37e3de5810b4a2d3127eb5d67d2b4d1acce91b89de3591cd683037f01e6c5"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:04:35"
  condition:
    hash.sha256(0, filesize) == "d5d37e3de5810b4a2d3127eb5d67d2b4d1acce91b89de3591cd683037f01e6c5"
}

rule MalwareBazaar_Mirai_063_e8ae03ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8ae03ef93d0e45b937e80c919d22c28daffeff92e950370f0824628a0b78043"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:02:33"
  condition:
    hash.sha256(0, filesize) == "e8ae03ef93d0e45b937e80c919d22c28daffeff92e950370f0824628a0b78043"
}

rule MalwareBazaar_Mirai_064_06ca4596
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06ca459602885f7268678a377f48016631b7616bdb71b8c3ebe2839dace6edab"
    family = "Mirai"
    file_name = "dlr.x86_64"
    file_type = "elf"
    first_seen = "2026-12-13 13:02:27"
  condition:
    hash.sha256(0, filesize) == "06ca459602885f7268678a377f48016631b7616bdb71b8c3ebe2839dace6edab"
}

rule MalwareBazaar_unknown_065_07e66a39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07e66a3954a5d28282c85835be9843c0932ab26dee9e28c9cdff93fa69add3bd"
    family = "unknown"
    file_name = "RFQ-087990-MT07980-11-2026-PR-06879-Order.JS"
    file_type = "js"
    first_seen = "2026-12-13 13:02:24"
  condition:
    hash.sha256(0, filesize) == "07e66a3954a5d28282c85835be9843c0932ab26dee9e28c9cdff93fa69add3bd"
}

rule MalwareBazaar_Mirai_066_65a92aba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65a92aba870f2b2a4f2fb6e13ee9ed0c8b8558a56da62759132a4d7b032c7112"
    family = "Mirai"
    file_name = "dlr.x86_64"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:45"
  condition:
    hash.sha256(0, filesize) == "65a92aba870f2b2a4f2fb6e13ee9ed0c8b8558a56da62759132a4d7b032c7112"
}

rule MalwareBazaar_Prometei_067_1a7de44b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a7de44b98b90f8e4ebb90a7a139b0df0388ee45451c8bf610f33fa9f8316057"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:43"
  condition:
    hash.sha256(0, filesize) == "1a7de44b98b90f8e4ebb90a7a139b0df0388ee45451c8bf610f33fa9f8316057"
}

rule MalwareBazaar_Mirai_068_68e36870
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68e36870d28fdc07b19e3792471561dc135fa85d63b880d8b055738c8f289132"
    family = "Mirai"
    file_name = "dlr.arm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:42"
  condition:
    hash.sha256(0, filesize) == "68e36870d28fdc07b19e3792471561dc135fa85d63b880d8b055738c8f289132"
}

rule MalwareBazaar_Mirai_069_d54838e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d54838e6cbd3b23824abcf074f850039827b2ffa1a1a8c034da55e2c3dd7dc19"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:40"
  condition:
    hash.sha256(0, filesize) == "d54838e6cbd3b23824abcf074f850039827b2ffa1a1a8c034da55e2c3dd7dc19"
}

rule MalwareBazaar_VisionBot_070_beef4bac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "beef4bac03535e0d8a47310a9fe3aaabe6d4726855978af886ff1b04832b2fa9"
    family = "VisionBot"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-13 13:01:01"
  condition:
    hash.sha256(0, filesize) == "beef4bac03535e0d8a47310a9fe3aaabe6d4726855978af886ff1b04832b2fa9"
}

rule MalwareBazaar_unknown_071_8b6d9052
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b6d905206af1c5487202a1dc9f3cb11c7899657799577838befc838f6b0f331"
    family = "unknown"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:58"
  condition:
    hash.sha256(0, filesize) == "8b6d905206af1c5487202a1dc9f3cb11c7899657799577838befc838f6b0f331"
}

rule MalwareBazaar_Mirai_072_75feff91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75feff91f1d2493660f66cd8351471389ecf6eca406757875e7c73f93e02c18b"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:55"
  condition:
    hash.sha256(0, filesize) == "75feff91f1d2493660f66cd8351471389ecf6eca406757875e7c73f93e02c18b"
}

rule MalwareBazaar_Prometei_073_eeb8bd56
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eeb8bd56d259a4cf28d1d9729413906c84047c7fccfce0a3b52748936df7dc59"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:51"
  condition:
    hash.sha256(0, filesize) == "eeb8bd56d259a4cf28d1d9729413906c84047c7fccfce0a3b52748936df7dc59"
}

rule MalwareBazaar_Mirai_074_d31eb952
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d31eb9520680a16372662a4a88aa82ee236ef341123cf242343e136c73ef652c"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:49"
  condition:
    hash.sha256(0, filesize) == "d31eb9520680a16372662a4a88aa82ee236ef341123cf242343e136c73ef652c"
}

rule MalwareBazaar_Mirai_075_b6ec2226
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6ec22262bbc86c4f629bbc4907f08f6879de7804bde6fb497ebd440a7751108"
    family = "Mirai"
    file_name = "jklx86"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:46"
  condition:
    hash.sha256(0, filesize) == "b6ec22262bbc86c4f629bbc4907f08f6879de7804bde6fb497ebd440a7751108"
}

rule MalwareBazaar_Mirai_076_364e2ae9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "364e2ae934a0297b8d0fe478731fa1f9192e13c66c7a8d7fe51920e39294f91a"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:43"
  condition:
    hash.sha256(0, filesize) == "364e2ae934a0297b8d0fe478731fa1f9192e13c66c7a8d7fe51920e39294f91a"
}

rule MalwareBazaar_Mirai_077_38ba11af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38ba11af8b69768726565fbd3f80f2a628ae143272c4479a58457eac176506d1"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:41"
  condition:
    hash.sha256(0, filesize) == "38ba11af8b69768726565fbd3f80f2a628ae143272c4479a58457eac176506d1"
}

rule MalwareBazaar_Mirai_078_68d79770
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68d79770e4bd8910f9801f21759f0d56557a2012f056a4e9435731d8c746c948"
    family = "Mirai"
    file_name = "dlr.arm6"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:36"
  condition:
    hash.sha256(0, filesize) == "68d79770e4bd8910f9801f21759f0d56557a2012f056a4e9435731d8c746c948"
}

rule MalwareBazaar_Mirai_079_89979664
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "899796644d661334cc2e613df72ebf33989bd0a10fe0e27a7f94b0692f6475d5"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-13 13:00:34"
  condition:
    hash.sha256(0, filesize) == "899796644d661334cc2e613df72ebf33989bd0a10fe0e27a7f94b0692f6475d5"
}

rule MalwareBazaar_unknown_080_cae8be37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cae8be3796f928cc6d78c383daea8ac941cff798f85364b2dab91e23145cdf96"
    family = "unknown"
    file_name = "favico.ico"
    file_type = "sh"
    first_seen = "2026-12-13 12:59:44"
  condition:
    hash.sha256(0, filesize) == "cae8be3796f928cc6d78c383daea8ac941cff798f85364b2dab91e23145cdf96"
}

rule MalwareBazaar_Mirai_081_002e2fe2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "002e2fe252b9cc71c937c5c3c0f1f794b95e86da3890a46c955a38ee9d517584"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:39"
  condition:
    hash.sha256(0, filesize) == "002e2fe252b9cc71c937c5c3c0f1f794b95e86da3890a46c955a38ee9d517584"
}

rule MalwareBazaar_Mirai_082_a7990461
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7990461c24a9877c37ba1a4c30508e16028f1e67f8d7a043ad6f292f62f0e77"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:37"
  condition:
    hash.sha256(0, filesize) == "a7990461c24a9877c37ba1a4c30508e16028f1e67f8d7a043ad6f292f62f0e77"
}

rule MalwareBazaar_unknown_083_159d143d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "159d143d0336d12309f86411309044a33d430d0e4267b8ead985d5f98c5f4787"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:34"
  condition:
    hash.sha256(0, filesize) == "159d143d0336d12309f86411309044a33d430d0e4267b8ead985d5f98c5f4787"
}

rule MalwareBazaar_Mirai_084_d7490d3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7490d3c054b09dffa962b7ec04df6bdc85e96eb37d7d8f24b8dab27e9ef1bab"
    family = "Mirai"
    file_name = "dlr.arm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:59:22"
  condition:
    hash.sha256(0, filesize) == "d7490d3c054b09dffa962b7ec04df6bdc85e96eb37d7d8f24b8dab27e9ef1bab"
}

rule MalwareBazaar_Mirai_085_9a1c46d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a1c46d2c9c850bb628183d4615d39ea0f5c9615d1cf5ba2a8517d45b716078f"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:42"
  condition:
    hash.sha256(0, filesize) == "9a1c46d2c9c850bb628183d4615d39ea0f5c9615d1cf5ba2a8517d45b716078f"
}

rule MalwareBazaar_Mirai_086_2da94a04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2da94a04bbb8d69abd55024bbc8c35724f10bd420b4e4931d8758423e39721ab"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:39"
  condition:
    hash.sha256(0, filesize) == "2da94a04bbb8d69abd55024bbc8c35724f10bd420b4e4931d8758423e39721ab"
}

rule MalwareBazaar_Mirai_087_1588e4fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1588e4fb241d67f2c9a217913fd8347454d9e244d498370c9e2a22944e1aba63"
    family = "Mirai"
    file_name = "dlr.arm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:36"
  condition:
    hash.sha256(0, filesize) == "1588e4fb241d67f2c9a217913fd8347454d9e244d498370c9e2a22944e1aba63"
}

rule MalwareBazaar_Mirai_088_4c1eb9e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c1eb9e832a58c7e6885e085f7cbf9e5f21dfa4aa059892fe3d2210c292fdf22"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:34"
  condition:
    hash.sha256(0, filesize) == "4c1eb9e832a58c7e6885e085f7cbf9e5f21dfa4aa059892fe3d2210c292fdf22"
}

rule MalwareBazaar_unknown_089_3de203c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c"
    family = "unknown"
    file_name = "3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c"
    file_type = "elf"
    first_seen = "2026-12-13 12:58:07"
  condition:
    hash.sha256(0, filesize) == "3de203c47ca6d09cac0855822442158d4563ebdfcb300fb445a80d526312c24c"
}

rule MalwareBazaar_Mirai_090_61e7851b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61e7851bd3bc857e02d49723676f7c288bcb953f1925f51b6c5a32d5b4c6792a"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:40"
  condition:
    hash.sha256(0, filesize) == "61e7851bd3bc857e02d49723676f7c288bcb953f1925f51b6c5a32d5b4c6792a"
}

rule MalwareBazaar_Mirai_091_d4560ce9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4560ce96959b6ec41bcf5de19c6fa8a712de2e2197bbdb6796208143e4f2be1"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:38"
  condition:
    hash.sha256(0, filesize) == "d4560ce96959b6ec41bcf5de19c6fa8a712de2e2197bbdb6796208143e4f2be1"
}

rule MalwareBazaar_Mirai_092_5217b206
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5217b206b4e101a67b8b1e4840a93d43f73a54be35b6297b0d00ff7b138fb376"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:35"
  condition:
    hash.sha256(0, filesize) == "5217b206b4e101a67b8b1e4840a93d43f73a54be35b6297b0d00ff7b138fb376"
}

rule MalwareBazaar_Prometei_093_e2cb3a8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2cb3a8de6f1f46829be8dd0f3a57dc14b70e4b5f0dc72c9231cc20ae67d690b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-13 12:57:32"
  condition:
    hash.sha256(0, filesize) == "e2cb3a8de6f1f46829be8dd0f3a57dc14b70e4b5f0dc72c9231cc20ae67d690b"
}

rule MalwareBazaar_Mirai_094_302b8c18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "302b8c18a4388316aeb1a0fb52c61661b293a6e123ea6f119fbb1c543a302502"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:36"
  condition:
    hash.sha256(0, filesize) == "302b8c18a4388316aeb1a0fb52c61661b293a6e123ea6f119fbb1c543a302502"
}

rule MalwareBazaar_Mirai_095_5df373b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5df373b25a5931795043408458c00d9b7c70116e7f252ec1723a0194c8cc4138"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:33"
  condition:
    hash.sha256(0, filesize) == "5df373b25a5931795043408458c00d9b7c70116e7f252ec1723a0194c8cc4138"
}

rule MalwareBazaar_unknown_096_df3be78a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5"
    family = "unknown"
    file_name = "df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:29"
  condition:
    hash.sha256(0, filesize) == "df3be78aab90514967d97ebc513affb6135a48b6783ce34df85b81a4da2e2ab5"
}

rule MalwareBazaar_Mirai_097_0a1d8e74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a1d8e742dbe65aa67eb0d9f4151f9950b822d20c5a6f1433511cdf586872805"
    family = "Mirai"
    file_name = "dlr.mpsl"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:21"
  condition:
    hash.sha256(0, filesize) == "0a1d8e742dbe65aa67eb0d9f4151f9950b822d20c5a6f1433511cdf586872805"
}

rule MalwareBazaar_unknown_098_9de09290
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771"
    family = "unknown"
    file_name = "9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771"
    file_type = "elf"
    first_seen = "2026-12-13 12:56:01"
  condition:
    hash.sha256(0, filesize) == "9de09290755abe2e9a204c73d04f468cba6cb49adb1a69ce143d61b429ca9771"
}

rule MalwareBazaar_Mirai_099_ce02ee37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce02ee37761fa8004197e64e2583628e753bbc016d4cb4d577c5d1c06d57f811"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-13 12:55:41"
  condition:
    hash.sha256(0, filesize) == "ce02ee37761fa8004197e64e2583628e753bbc016d4cb4d577c5d1c06d57f811"
}

rule MalwareBazaar_Mirai_100_02e91334
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02e913344427aaeb2735694570cee50962c238a41538229d4799e372b046a735"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-13 12:55:39"
  condition:
    hash.sha256(0, filesize) == "02e913344427aaeb2735694570cee50962c238a41538229d4799e372b046a735"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
