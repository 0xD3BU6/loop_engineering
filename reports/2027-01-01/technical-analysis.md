# MalwareBazaar Sample-by-Sample Technical Analysis - 2027-01-01

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 626 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 626 |
| Unique family labels | 8 |
| Unique file types | 7 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 60 |
| Mirai | 28 |
| njrat | 4 |
| WannaCry | 2 |
| SNOWLIGHT | 2 |
| Prometei | 2 |
| RevStealer | 1 |
| Stop | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| apk | 34 |
| elf | 34 |
| exe | 15 |
| zip | 9 |
| macho | 6 |
| dll | 1 |
| sh | 1 |

## Per-Sample Analysis

### Sample 1: `45ffb72a6d99b814`

| Field | Value |
|---|---|
| SHA-256 | `45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a` |
| Family label | `unknown` |
| File name | `45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a.apk` |
| File type | `apk` |
| First seen | `2027-01-01 07:00:03` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `faaba1606a892b818aa39337b581bce3` |
| SHA-1 | `d46dc8c2494c092a8c97249355265cfff376ba31` |
| SHA-256 | `45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a` |
| SHA3-384 | `23c46641cd37f79b8157e7a3ec9f39092ed1b4650f0cda9a5db5290327fdf6d1d10c348eaa922917d3101b563eab02b1` |
| TLSH | `T1A71733BB58178E45FB8F193A41ABBC9570A7C4D603430D773B0C926FD7C8969E982B24` |
| SSDEEP | `393216:eWJXGTcIOsbsACJRTGnSxSfMazxithLINeTHGFyd1/01VZn7ShGg1AlHZQEV:BGgIOsg9GSxuMatE5I4GFA/01VZn76Rk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_45ffb72a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a"
    family = "unknown"
    file_name = "45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a.apk"
    file_type = "apk"
    first_seen = "2027-01-01 07:00:03"
  condition:
    hash.sha256(0, filesize) == "45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a"
}
```

### Sample 2: `a96afc42f10a830a`

| Field | Value |
|---|---|
| SHA-256 | `a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b` |
| Family label | `Mirai` |
| File name | `a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b` |
| File type | `elf` |
| First seen | `2027-01-01 06:56:36` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72a4635d9bf5fa1e45ad2e3013d2dd8c` |
| SHA-1 | `a1ac3c63d96972c5a043a78a845388388d570ca0` |
| SHA-256 | `a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b` |
| SHA3-384 | `f2017058e2f4501959ce973a24560816dd9ba97b445e48faf195f72d7f5150b2fb5a484593576dcb70b8b29e6b52edba` |
| TLSH | `T17EC3089BBC91EE654AC0177BFE2E418E330327B4D2DF71139D141F58B68A94F0E6A642` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEt:T2s/gAWuboqsJ9xcJxspJBqQgTt` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_002_a96afc42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b"
    family = "Mirai"
    file_name = "a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b"
    file_type = "elf"
    first_seen = "2027-01-01 06:56:36"
  condition:
    hash.sha256(0, filesize) == "a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b"
}
```

### Sample 3: `9062de9c1f5b1355`

| Field | Value |
|---|---|
| SHA-256 | `9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e` |
| Family label | `Mirai` |
| File name | `9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e` |
| File type | `elf` |
| First seen | `2027-01-01 06:56:06` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2aa8fa5e8f0b90b3399d218cefc934a3` |
| SHA-1 | `5968453eb591c0209d74e4029e50510a6121b44e` |
| SHA-256 | `9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e` |
| SHA3-384 | `df33979a35326330ea8ad08aedfe9a9a75a8612c7b74927327de23348dc07b4080ac8e5443f8b215aa8d7322fa31e887` |
| TLSH | `T10F14198AFD81AF1585C527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E7A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDP0:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_9062de9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e"
    family = "Mirai"
    file_name = "9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e"
    file_type = "elf"
    first_seen = "2027-01-01 06:56:06"
  condition:
    hash.sha256(0, filesize) == "9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e"
}
```

### Sample 4: `abb529625b344152`

| Field | Value |
|---|---|
| SHA-256 | `abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01` |
| Family label | `unknown` |
| File name | `abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01.bin` |
| File type | `exe` |
| First seen | `2027-01-01 06:48:26` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `623bd35c8e50337197740cd585a5e797` |
| SHA-1 | `47702d8bf632f352407472fc1fe6d630272cf76b` |
| SHA-256 | `abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01` |
| SHA3-384 | `88da165aff0af60a9a061e229ed16e09db10a7346f90877f0ab6536c39d90f3b95f24f2538b43ee12be386f9d504bb30` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T1B51833437DEA01E9D4AA9735C4774253BA60BC8C973233E71E90E6381F7A3C49A75B84` |
| SSDEEP | `1572864:Qdn7MEZzKWkTPYyWYHO8iQeKsdV37dPpb0f7ekCxlAxB7uzhs7ewI8yPVj6M:IkLVHO8iPzIf6kCxm7ahsKw2wM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_abb52962
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01"
    family = "unknown"
    file_name = "abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01.bin"
    file_type = "exe"
    first_seen = "2027-01-01 06:48:26"
  condition:
    hash.sha256(0, filesize) == "abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01"
}
```

### Sample 5: `39bd267783fcf409`

| Field | Value |
|---|---|
| SHA-256 | `39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838` |
| Family label | `WannaCry` |
| File name | `39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838` |
| File type | `dll` |
| First seen | `2027-01-01 06:41:15` |
| Reporter | `zam89` |
| Tags | `dll, honeypot, trojan.wannawannacry, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6cf3006714ece7195321d2feb17d385` |
| SHA-1 | `6b9e6c09096eb9b7b97f72b7d7d639ee88b32b2f` |
| SHA-256 | `39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838` |
| SHA3-384 | `35cb0de230019d6650cfb388fcd5f6bf6a31d613c70b4882ee8e50cbfda5062920d4c76f8df0c2fe1918585d8860871f` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T129368D43E20604BDD02D8631819B4FA0DD775DB5765D614A2F23B61E3AB33D2BE92E83` |
| SSDEEP | `98304:+DqPoBhz1aRxcSUDk36SAEdh8FiOPY/Dm6C6KQ:+DqPe1Cxcxk3ZAENT/s6F` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_005_39bd2677
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838"
    family = "WannaCry"
    file_name = "39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838"
    file_type = "dll"
    first_seen = "2027-01-01 06:41:15"
  condition:
    hash.sha256(0, filesize) == "39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838"
}
```

### Sample 6: `332afa87382566a3`

| Field | Value |
|---|---|
| SHA-256 | `332afa87382566a3955db81279026ca8c4a9246ae1b94dbe6f27804b369242e1` |
| Family label | `Mirai` |
| File name | `phantom.arm` |
| File type | `elf` |
| First seen | `2027-01-01 06:40:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9940c4151bd827da51b5461ac9de1860` |
| SHA-1 | `a777d3459da3b3b432422de9db4849520345ad55` |
| SHA-256 | `332afa87382566a3955db81279026ca8c4a9246ae1b94dbe6f27804b369242e1` |
| SHA3-384 | `ac51ea7c9427c4af45eff730c66136581f2372a182a19e925a6eacbe0ebc07013f86dcddcfd9635b875d27b96bd2778e` |
| TLSH | `T1204308817881A626C7D05377FA5F018D33199798E0EE33578C296FA07B8AD1F0D6774A` |
| TELFHASH | `t10131c2b7499607ec2be4d3c466cf61298aae34fd3b00257cce1da79f42535c1b01ac16` |
| SSDEEP | `768:30ESWRYSaG0wBXAy9abThYrB2dPsnjVB5uEBwLRzqmPrqlhH8qkJSULwCVy/rCxE:dSaP0waejVMqYIcJ8fhWfM5tMd7oHm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_332afa87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "332afa87382566a3955db81279026ca8c4a9246ae1b94dbe6f27804b369242e1"
    family = "Mirai"
    file_name = "phantom.arm"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:33"
  condition:
    hash.sha256(0, filesize) == "332afa87382566a3955db81279026ca8c4a9246ae1b94dbe6f27804b369242e1"
}
```

### Sample 7: `8e8385990b5d77c9`

| Field | Value |
|---|---|
| SHA-256 | `8e8385990b5d77c9abe8940551626dcb6be1b3383c4d3e995a6effc406bd3a45` |
| Family label | `Mirai` |
| File name | `phantom.arm5` |
| File type | `elf` |
| First seen | `2027-01-01 06:40:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d45eae94b78cab2e63d4383e5e8ad319` |
| SHA-1 | `71143844a3295704f1967b280cc14477e5af8c44` |
| SHA-256 | `8e8385990b5d77c9abe8940551626dcb6be1b3383c4d3e995a6effc406bd3a45` |
| SHA3-384 | `b6cd3e7c4a2f95a3dd7dd3774e073be0a989e4c04825c6deb7c88c1ccfe09aed4f862c018894cb129eb74400a3ced4c0` |
| TLSH | `T11B23E8C57882B639C3D057B7EE5F014E330497DCD1EA3357C8281B94BA8A94F1D66B4A` |
| TELFHASH | `t1c5e02600ac759a2c98d7aa74dded07a496016222505a4b10cf11daf4c83f448e30cd5a` |
| SSDEEP | `768:oMjcmSayWpShJu7RvFZS1uM1LnjvGDoCerCGyR0rCf6UkeSU7wCVy/rCxHghW1/L:MmyyShJ3FjvuR0rCS9nvhW75EtJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_8e838599
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e8385990b5d77c9abe8940551626dcb6be1b3383c4d3e995a6effc406bd3a45"
    family = "Mirai"
    file_name = "phantom.arm5"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:29"
  condition:
    hash.sha256(0, filesize) == "8e8385990b5d77c9abe8940551626dcb6be1b3383c4d3e995a6effc406bd3a45"
}
```

### Sample 8: `c7c923d361491fb2`

| Field | Value |
|---|---|
| SHA-256 | `c7c923d361491fb21c25f908c68a397af9e0d44983035ed90919946b1f58a6d7` |
| Family label | `Mirai` |
| File name | `phantom.mpsl` |
| File type | `elf` |
| First seen | `2027-01-01 06:40:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c28f857efe2584046b94c225415de803` |
| SHA-1 | `d4b0ed3d525955815c93f373e58a8ca051c425b4` |
| SHA-256 | `c7c923d361491fb21c25f908c68a397af9e0d44983035ed90919946b1f58a6d7` |
| SHA3-384 | `f3f944186e8605b4e853c42386ec81a222c62b937406471611595ff689c4593130590103374b8426181c3c368a91e4c0` |
| TLSH | `T1ED63C546BF610EF7D89BEC3745E92B0529EC560B21B97B75BA30D818F64B20F19D3860` |
| SSDEEP | `768:wMqXhQgHSUNKdxIRfH2wLX3YEs/a6PN1oAs5oRKxeU3hVpxedxAxePx28szceZfN:wMqXhxHX2wEZ/ZPzsj1GCmebYXc5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_c7c923d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7c923d361491fb21c25f908c68a397af9e0d44983035ed90919946b1f58a6d7"
    family = "Mirai"
    file_name = "phantom.mpsl"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:24"
  condition:
    hash.sha256(0, filesize) == "c7c923d361491fb21c25f908c68a397af9e0d44983035ed90919946b1f58a6d7"
}
```

### Sample 9: `f083e07c6c45325a`

| Field | Value |
|---|---|
| SHA-256 | `f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f` |
| Family label | `Mirai` |
| File name | `phantom.arm` |
| File type | `elf` |
| First seen | `2027-01-01 06:40:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `05701bb40262f9a8b9cb6e4cea387e83` |
| SHA-1 | `c5bff4d96597dc19d4589f8bc36e898c168a1409` |
| SHA-256 | `f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f` |
| SHA3-384 | `b7d12e095d8309d6ac8b4167bb054d4f4fa9c31821b035167f5aac5eb0ae75a220cec444a87128e53b0687ae13521059` |
| TLSH | `T1A1B2D0717011B8B6C7E201B79EEDDB83FA801EF8D0E473391465099DEAD4D42AAF1147` |
| SSDEEP | `768:5X9nxn8o9wnBoWzEQf2EjKb3pAp1s3UozQ:5tn+o9wjfBAZDzQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_f083e07c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f"
    family = "Mirai"
    file_name = "phantom.arm"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:11"
  condition:
    hash.sha256(0, filesize) == "f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f"
}
```

### Sample 10: `1f1ea762e0f81a07`

| Field | Value |
|---|---|
| SHA-256 | `1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca` |
| Family label | `Mirai` |
| File name | `phantom.arm5` |
| File type | `elf` |
| First seen | `2027-01-01 06:40:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8bdf62ea8aa37aab54709bae75b41d51` |
| SHA-1 | `584329f1b67d2532640aa5f2ca29771d57eb2783` |
| SHA-256 | `1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca` |
| SHA3-384 | `286b8dff422fd1d74404c74e3fa595c22185289d554d63034c455ebda64b86fb8213e553db00822dea7558fe9a6edb72` |
| TLSH | `T1FFA2D01825CDED22D1B0943AE23CC247AEDB47BA52FE717E1E0807DDA48491AD3BE945` |
| SSDEEP | `384:YAmog4c6L5i4+stIW01vhQIE2TQKMpI8QwxZVFjfPnSbhphymdGUop5hXh:Ypoh/DxCvhdR4IjWVFbSFps3UozJh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_1f1ea762
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca"
    family = "Mirai"
    file_name = "phantom.arm5"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:08"
  condition:
    hash.sha256(0, filesize) == "1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca"
}
```

### Sample 11: `25afcaac03a0d95d`

| Field | Value |
|---|---|
| SHA-256 | `25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174` |
| Family label | `Mirai` |
| File name | `phantom.mips` |
| File type | `elf` |
| First seen | `2027-01-01 06:40:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c076b33ff5408fcd64badde975d8f5d3` |
| SHA-1 | `3a02d22aee51265df6e920e1f8d28b11f7d419b6` |
| SHA-256 | `25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174` |
| SHA3-384 | `532fecf4102d183e9b6f6593eea675bfb3e71bba45b05ef15e9418e012fa56db70c1d4b16b5e2fa1265c79be5ea864ec` |
| TLSH | `T19CC2D0E8D90E85C9C09975B0C3B817543FB48B265943EC9A5FEED6C7EC0A7E472826C4` |
| SSDEEP | `768:P8kbmEOt3oOmSQxJUdvwte/sA/JgGlzDpbuR1JI:UkbmEOt49SiCdoisuVJuO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_25afcaac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174"
    family = "Mirai"
    file_name = "phantom.mips"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:05"
  condition:
    hash.sha256(0, filesize) == "25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174"
}
```

### Sample 12: `bdf8ca339a201fc9`

| Field | Value |
|---|---|
| SHA-256 | `bdf8ca339a201fc9734cf217f740b08eb0d124bc1e59600df9226a4b74494cb7` |
| Family label | `Mirai` |
| File name | `phantom.arm7` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f66378c97874299c70e361b821241a5` |
| SHA-1 | `cdbe353302c5d3f75335408d0f94b0024586b268` |
| SHA-256 | `bdf8ca339a201fc9734cf217f740b08eb0d124bc1e59600df9226a4b74494cb7` |
| SHA3-384 | `0bc2bb47941a386c12d610bb85234f82af4534942d716bfd6a312ffa72a466d84f2a2c9a48908065d694531259f40dde` |
| TLSH | `T1CCC32B46EA408B17C5D61777FAEF41463322DB5493DB330689285FF43F86A9E0E27A06` |
| TELFHASH | `t1c121e4b1471a56246665cfec8ddd73aa022c83155386df33df21c4ec640909de535c8f` |
| SSDEEP | `3072:38PXmy9MV9JXM9fN30yDShgFKeqBFuCwrM/9tFlF/:sPXmy9M2T0yDShg4ecuCMM/9tFlF/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_bdf8ca33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdf8ca339a201fc9734cf217f740b08eb0d124bc1e59600df9226a4b74494cb7"
    family = "Mirai"
    file_name = "phantom.arm7"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:27"
  condition:
    hash.sha256(0, filesize) == "bdf8ca339a201fc9734cf217f740b08eb0d124bc1e59600df9226a4b74494cb7"
}
```

### Sample 13: `e6bd773715307f88`

| Field | Value |
|---|---|
| SHA-256 | `e6bd773715307f88cfb612a011919974f1d1eb623e3f15e4bece690d095a8822` |
| Family label | `Mirai` |
| File name | `phantom.arm6` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f8c7b7697bf57814a3bb3513bd16d9b6` |
| SHA-1 | `d1ec23895fde8042103186198d20f0ac1b3cca13` |
| SHA-256 | `e6bd773715307f88cfb612a011919974f1d1eb623e3f15e4bece690d095a8822` |
| SHA3-384 | `586de7c58517215119ed7649fe6f7579281a385714a0b5a4ab473900e0e2814cb12db59baad9037a9b15f096f3862a99` |
| TLSH | `T129530A85B8819A25C6D113BBFE1F018E3316975CE2DE73128D145F647BCBD5F0E2AA0A` |
| TELFHASH | `t16b117a721e8b2e8c1be8c148815b845959ac32f51b1522accf2d9f2315e30c1b71a837` |
| SSDEEP | `1536:YdnWpBh3cLDNoATqHjjO5yAMQ1fonWmLdI8niD7noKWp:lH3+po+qHe4XQtom7noKWp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_e6bd7737
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6bd773715307f88cfb612a011919974f1d1eb623e3f15e4bece690d095a8822"
    family = "Mirai"
    file_name = "phantom.arm6"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:23"
  condition:
    hash.sha256(0, filesize) == "e6bd773715307f88cfb612a011919974f1d1eb623e3f15e4bece690d095a8822"
}
```

### Sample 14: `82b9f007a38e67bd`

| Field | Value |
|---|---|
| SHA-256 | `82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814` |
| Family label | `Mirai` |
| File name | `phantom.spc` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c369a5a17aa48f7d5e76116d6663e350` |
| SHA-1 | `5f117f28ecde35c0ca340beb1ef27bc93c3c8883` |
| SHA-256 | `82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814` |
| SHA3-384 | `8f7565a0170bf3ccb261b21bed7a11952839d86779062c915e5b0f2f71fd386ca7574450f40d6e43afa7206f2b4f861c` |
| TLSH | `T1D6432925AD792E26C0D8B57E11F7C724F2E2620E25B8C65E3C721E4EEF04740A5537BA` |
| SSDEEP | `768:eLobAxU6q9Hfymp0xginuYvCkLB6WsTwIC1DQdszoDaS0O+DCDS:eL0AxvSHfymp0xgunvCkV6vTMDau5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_014_82b9f007
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814"
    family = "Mirai"
    file_name = "phantom.spc"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:18"
  condition:
    hash.sha256(0, filesize) == "82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814"
}
```

### Sample 15: `c3138e2e86cd330f`

| Field | Value |
|---|---|
| SHA-256 | `c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0` |
| Family label | `Mirai` |
| File name | `phantom.mpsl` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `085479efdcad5e957c7d7503a4edac70` |
| SHA-1 | `a97dd36ef47e9f57b0cfc10b69c666c009aa628a` |
| SHA-256 | `c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0` |
| SHA3-384 | `b74c212b29b8f14d811538e3cd7141f7ec99f1f84acff781509323d41333fbf5821fc28a41256e8af1da07be5dd3f831` |
| TLSH | `T10BC2C07DE8A4BD46CDED08388CDD13B4089D36C6B68E4F9D92261DC4BB2528B3C9E474` |
| SSDEEP | `384:3KWUv+78AdGa2nS3xbjJUFbviosPlozhfbIAawprR9gICSk3kImQ0KnEzrEcftws:l7ddenS3j6Koolozxfk5JmsEzrttNlWi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_c3138e2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0"
    family = "Mirai"
    file_name = "phantom.mpsl"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:15"
  condition:
    hash.sha256(0, filesize) == "c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0"
}
```

### Sample 16: `8dc3e5e1d5f387c5`

| Field | Value |
|---|---|
| SHA-256 | `8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3` |
| Family label | `Mirai` |
| File name | `phantom.m68k` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `257fab0bcabd4742991647e26cfdcf19` |
| SHA-1 | `ea3cbefb3852d9d631a87036af6efdbe47f1cea0` |
| SHA-256 | `8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3` |
| SHA3-384 | `789d96b4f245dfcdd773a1c7b28d48d9b6f7015adcc73aa7335ebb45fa7659b13cf2527dc7840b48027859ee78244707` |
| TLSH | `T18E332ADAB902AD7CF98BEABE80160E0AB23123541053073777EBFDD37E321549956E46` |
| SSDEEP | `768:mLGOe2kf9e9X9nbermI7vc59QPQs5gFHviPuzWeHXpi2UJTpDnH638gN:mL/4f8F1ef0YgFvimzpZi2UJJnHY88` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_8dc3e5e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3"
    family = "Mirai"
    file_name = "phantom.m68k"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:13"
  condition:
    hash.sha256(0, filesize) == "8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3"
}
```

### Sample 17: `a99714d45210152d`

| Field | Value |
|---|---|
| SHA-256 | `a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49` |
| Family label | `Mirai` |
| File name | `phantom.arm7` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `47c01c0e2c8bc09a185e1d507d539fe1` |
| SHA-1 | `8f61b919ab317220867ef153ca359dbc10b4d465` |
| SHA-256 | `a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49` |
| SHA3-384 | `e9b7f45feec4d1408494ee0e09063df2b1de04ccc30241a533bb72a8e35cf2895c133713c68755e48a98029e31f962b7` |
| TLSH | `T17C23021320A7ED13E420847BD9259D687D0049F8B9EDBB7728051294CD20F62BEF1BBE` |
| SSDEEP | `768:AK7y1XGO1LCNgukEkvwtqPnH7u83nc0iFw9q3UELv1Q06pMBwAA3i5S:y12O1LCNguovDPH7TcrHLtQ/pSAy5S` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_a99714d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49"
    family = "Mirai"
    file_name = "phantom.arm7"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:10"
  condition:
    hash.sha256(0, filesize) == "a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49"
}
```

### Sample 18: `16522647741c73b7`

| Field | Value |
|---|---|
| SHA-256 | `16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e` |
| Family label | `Mirai` |
| File name | `phantom.sh4` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea4c6d04bdcb9e3a256788df25020905` |
| SHA-1 | `9fa739e785230a138f548a3eb52c1061bacaab63` |
| SHA-256 | `16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e` |
| SHA3-384 | `3bf65d4e6b2ad302428111d9e1d7a22b14f1e92663471867b708233130a4edbc880d0d95d22ec848cee1f955165d4d7d` |
| TLSH | `T1D8338CB5C579EDE8D1144A78BE248E749723E400C6932EFADA44C6A99083EFCF5583F4` |
| SSDEEP | `768:jaixFwtLSYAagMo0ebH4/ZvQX3hyWfs3INgCJUU/qMCqKomQRCvQ:jaQFwtOGBvQXxfs3kgCJt/qMF/RCvQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_16522647
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e"
    family = "Mirai"
    file_name = "phantom.sh4"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:08"
  condition:
    hash.sha256(0, filesize) == "16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e"
}
```

### Sample 19: `5ad5bf35b0b18a80`

| Field | Value |
|---|---|
| SHA-256 | `5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c` |
| Family label | `Mirai` |
| File name | `phantom.arm6` |
| File type | `elf` |
| First seen | `2027-01-01 06:39:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b7293d3360c8f15524dde3111d32e97` |
| SHA-1 | `86e7fe312f60af0d58be8034db2e5c11ff74e8c8` |
| SHA-256 | `5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c` |
| SHA3-384 | `6d64c2c7c91b221f469584a343e971a774c3974c3b0f0cba444e02ef88376e2de5df4727b200c55d0253873c99b10d47` |
| TLSH | `T1A9D2E1026641FEE1D5B00231E967869B72267EB9C1D134FB963C0DF8E6E9A0D47F8943` |
| SSDEEP | `768:EusHfRavjynNKnjFcZIhQzhKMXg8L9q3UEL72:WRwynNIOQQ1KMwRLa` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_5ad5bf35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c"
    family = "Mirai"
    file_name = "phantom.arm6"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:06"
  condition:
    hash.sha256(0, filesize) == "5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c"
}
```

### Sample 20: `cc69a30cec7ced8e`

| Field | Value |
|---|---|
| SHA-256 | `cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7` |
| Family label | `unknown` |
| File name | `cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:37:19` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd1ecdda76e1bbf7e47bd3e40fac3e6b` |
| SHA-1 | `ea953de6879fae924585b658ec7bf9efd9506bc7` |
| SHA-256 | `cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7` |
| SHA3-384 | `b6c9bfd1e9f697e27c00cae210d94038cb6ccdbc7664191d248cd513b6a9f03cb4b1cba115eaf28e8b3a3ce08a198fee` |
| TLSH | `T11E4733CBB812AE77C93746FC287732155A3EC64553E4829F85A59B0C282B1E1B33E4D7` |
| SSDEEP | `786432:T6OVg8ZM6aLx7C1m1y/K5ggwzenQoWxrRO:Tg8qYJKCRzSAx1O` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_cc69a30c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7"
    family = "unknown"
    file_name = "cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:37:19"
  condition:
    hash.sha256(0, filesize) == "cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7"
}
```

### Sample 21: `b199be9eb438c06b`

| Field | Value |
|---|---|
| SHA-256 | `b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f` |
| Family label | `unknown` |
| File name | `b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:36:31` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c25ee55fff5c87960172e0dd226b7a92` |
| SHA-1 | `04069bde9ac7091873e1b23a1db0bc8e2db9e8bb` |
| SHA-256 | `b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f` |
| SHA3-384 | `55e1e229fb50aeb77b01e440d0bc77c55913c8388f79400890092ba61923738430747d91ae894409a3c80acc4d772a9a` |
| TLSH | `T12717339D8A59AF07D9CF017203F03CF49871917ADA97B433BCBE125A8BD4B6996409C3` |
| SSDEEP | `393216:vchNDBiQNITJmE0eX//qP0J608aD1u6IF5yambdBFCuLP0NweJdSUQE0:0hNDfyJVX/CC6NuoFlmbHFB8NwenSL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_b199be9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f"
    family = "unknown"
    file_name = "b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:36:31"
  condition:
    hash.sha256(0, filesize) == "b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f"
}
```

### Sample 22: `5cfbb88fb5faa9e6`

| Field | Value |
|---|---|
| SHA-256 | `5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1` |
| Family label | `unknown` |
| File name | `5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:36:05` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2ae67ab473a5086ba67f698aea49bf9` |
| SHA-1 | `b01c66b4b484f361f466f18344943090abca1713` |
| SHA-256 | `5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1` |
| SHA3-384 | `f7e8adafe5c56e23aa6b8f68124f845754c6c7733bf0f33a29de0e76555050e4116ddfb0ec964de64e538c8097d39e01` |
| TLSH | `T11B1733DFC42D5560DE1B003F9348E799B018C18A25435E147EEE718EEFAE8E9ACD8E41` |
| SSDEEP | `393216:xWONbAixEjx1YLypWiX/FtJj0on/CXepAgZ/gLq1ZSHx76Ek:LNcDvYLEWiP1jTn/g7Kge12S` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_5cfbb88f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1"
    family = "unknown"
    file_name = "5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:36:05"
  condition:
    hash.sha256(0, filesize) == "5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1"
}
```

### Sample 23: `5294c85cf71d9341`

| Field | Value |
|---|---|
| SHA-256 | `5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3` |
| Family label | `unknown` |
| File name | `5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:35:38` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `833add9a60566ef508a19273e1154f4e` |
| SHA-1 | `913e128467bd6faa855b36978a4768fb25d5ff82` |
| SHA-256 | `5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3` |
| SHA3-384 | `de93c937840e0439873b1d97918ab3730bcceabc6b4a17a4b2e1bcf8e90e58076bad222d83be3d2061536d60e72c87bd` |
| TLSH | `T1CF17339A05584D0CFF13EABF48F66CE6DCA050C9B61326443A9CB1F8AF8590DF798764` |
| SSDEEP | `393216:R6g2UzXFBv/ejtwPFEUz5S9XUxV8VTHDWXuyGjBKEL:grUz1Bv/ej2OUz5S9ExV8mdU1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_5294c85c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3"
    family = "unknown"
    file_name = "5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:35:38"
  condition:
    hash.sha256(0, filesize) == "5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3"
}
```

### Sample 24: `e4ee839d0353c366`

| Field | Value |
|---|---|
| SHA-256 | `e4ee839d0353c36644c402d30b034a0e92bafd0982e1437ab3b8f4cc1e110cb7` |
| Family label | `unknown` |
| File name | `e4ee839d0353c366.bin` |
| File type | `macho` |
| First seen | `2027-01-01 06:25:25` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad38f4ab4010f630b079cc80591fceec` |
| SHA-1 | `4cb18bf5a1232950c5f96c5c9be62219db23f855` |
| SHA-256 | `e4ee839d0353c36644c402d30b034a0e92bafd0982e1437ab3b8f4cc1e110cb7` |
| SHA3-384 | `e561e67090fad2de0285c19059704c160287f3e806ec6cf04d27135e6a6374c163dd27f74e8ab1043952c1256371145a` |
| TLSH | `T107F24F139B1C1A61C15D633C92BB1B026276F5D086C56B674B10C72CAFCA3C5BDB5D8B` |
| SSDEEP | `48:MGLMqlGI9IKU2yqm3DaORJncf4gmJBkeDxPMRjPlxkllLRgowjWaXLRgoz0MLAau:MGL7IKo4Gxcf/mJfKlilltg1jJtgSNu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_e4ee839d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4ee839d0353c36644c402d30b034a0e92bafd0982e1437ab3b8f4cc1e110cb7"
    family = "unknown"
    file_name = "e4ee839d0353c366.bin"
    file_type = "macho"
    first_seen = "2027-01-01 06:25:25"
  condition:
    hash.sha256(0, filesize) == "e4ee839d0353c36644c402d30b034a0e92bafd0982e1437ab3b8f4cc1e110cb7"
}
```

### Sample 25: `17948f606142e048`

| Field | Value |
|---|---|
| SHA-256 | `17948f606142e048e5c0f721f4aa53732d3da786e35bf13b0c748702d1407640` |
| Family label | `unknown` |
| File name | `17948f606142e048.bin` |
| File type | `elf` |
| First seen | `2027-01-01 06:25:19` |
| Reporter | `Tuxxin` |
| Tags | `elf, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b593283aecdae7ba5586161b86b120f1` |
| SHA-1 | `c5573cc08fe31e37fa454d49c51b4b19b80e65aa` |
| SHA-256 | `17948f606142e048e5c0f721f4aa53732d3da786e35bf13b0c748702d1407640` |
| SHA3-384 | `c2e460242e76bb2891b46c7edb0b30c99dfd5436715d2e01cec8e436c9e84cfc2b6e19045246811eb9d93b1da636707f` |
| TLSH | `T106124047A2D0CE3FC8D9533844A7122472B394BEDF629713064915B63F427E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6hH5ML09V1J9G8Ym0+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWH+ZMWT1Ym1hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_17948f60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17948f606142e048e5c0f721f4aa53732d3da786e35bf13b0c748702d1407640"
    family = "unknown"
    file_name = "17948f606142e048.bin"
    file_type = "elf"
    first_seen = "2027-01-01 06:25:19"
  condition:
    hash.sha256(0, filesize) == "17948f606142e048e5c0f721f4aa53732d3da786e35bf13b0c748702d1407640"
}
```

### Sample 26: `43ce8e312b76d28b`

| Field | Value |
|---|---|
| SHA-256 | `43ce8e312b76d28b8548953503e0c9ed275fc3385539e8a2031c27e242d7903e` |
| Family label | `unknown` |
| File name | `8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:15:56` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, xor-config, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1189100c12d77e82a940699e030954d0` |
| SHA-1 | `7e483b13da6f590db4b4f305ba41f2ae66bd621c` |
| SHA-256 | `43ce8e312b76d28b8548953503e0c9ed275fc3385539e8a2031c27e242d7903e` |
| SHA3-384 | `d60c8fdc164832bf446418b87ae8f966d76807fbe44fc254956a6b37f247da20239f100b9152ab6a8d6ab544b41e2d17` |
| TLSH | `T13BB2F140C8ECEDB70073F673A1E3D61E862256402E94B759C645EDDEA33E11A3C14ADD` |
| SSDEEP | `768:LLU8JVF0KdzILo5DnOUaV31gh4CBMqBI69TdoQuWFWb:LQ8JVF0T4DOUw2MqBIETdoQrFWb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_43ce8e31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43ce8e312b76d28b8548953503e0c9ed275fc3385539e8a2031c27e242d7903e"
    family = "unknown"
    file_name = "8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:56"
  condition:
    hash.sha256(0, filesize) == "43ce8e312b76d28b8548953503e0c9ed275fc3385539e8a2031c27e242d7903e"
}
```

### Sample 27: `fa3e1c6433d92c97`

| Field | Value |
|---|---|
| SHA-256 | `fa3e1c6433d92c97af84c3942965cfffde73ae1278710e3a4ba10f2ebb121124` |
| Family label | `unknown` |
| File name | `f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:15:53` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c36331c1f49c6ba241189381a81381c8` |
| SHA-1 | `e3e613d0e80de88d43c9495f50b611305284e814` |
| SHA-256 | `fa3e1c6433d92c97af84c3942965cfffde73ae1278710e3a4ba10f2ebb121124` |
| SHA3-384 | `72a245771bf88d94d061e480e3fe5f00a0edcfad0cab0497396e35af97501e33da37fbfb53a60a513fa76c45098c0de4` |
| TLSH | `T146B2F1A485CAB5A3E2933CE53C17BDB8DEA025E60B4439904165B93D21CCE6A2F0CCC9` |
| SSDEEP | `384:TopCIhsuXp3Hcdr5lkfdCcbGue90KGOhHPvBtiW0qFITtcqLqf:kpCIZ538dNQ9bG9GOlv7i3IeLLM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_fa3e1c64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa3e1c6433d92c97af84c3942965cfffde73ae1278710e3a4ba10f2ebb121124"
    family = "unknown"
    file_name = "f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:53"
  condition:
    hash.sha256(0, filesize) == "fa3e1c6433d92c97af84c3942965cfffde73ae1278710e3a4ba10f2ebb121124"
}
```

### Sample 28: `17f2c9df6638f361`

| Field | Value |
|---|---|
| SHA-256 | `17f2c9df6638f361f64c3a6a9d71f77c74d745eb9ec3b6a4d191920ec6f00e24` |
| Family label | `unknown` |
| File name | `25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:15:50` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be8e703d0b2d7b069ce20d781cd2f88a` |
| SHA-1 | `c08ab09a1419acc3ed4a1065bc08224ac9bcb926` |
| SHA-256 | `17f2c9df6638f361f64c3a6a9d71f77c74d745eb9ec3b6a4d191920ec6f00e24` |
| SHA3-384 | `b653931127c10190c36a821dd4a24bbc6a0032b13e995e5b9763bb0fce6f2622a492994c2ff2f70ab8f5a649b12c609b` |
| TLSH | `T19BB2E0CEDD2DB414DE962821F08D7184929B4293BEFCC44618B8FDA0387EB4A79381C9` |
| SSDEEP | `768:v4nz5joG/HY4YYmQE5pMQb4aQ9LeoLwb1yC:Qn9jzBYYrkGQb5QcotC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_17f2c9df
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17f2c9df6638f361f64c3a6a9d71f77c74d745eb9ec3b6a4d191920ec6f00e24"
    family = "unknown"
    file_name = "25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:50"
  condition:
    hash.sha256(0, filesize) == "17f2c9df6638f361f64c3a6a9d71f77c74d745eb9ec3b6a4d191920ec6f00e24"
}
```

### Sample 29: `bcc82d03c5ca6bd3`

| Field | Value |
|---|---|
| SHA-256 | `bcc82d03c5ca6bd3df1a05062fa8a0ab5a6b07892708e26ba7f819d09c7e835a` |
| Family label | `unknown` |
| File name | `82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:15:47` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, xor-config, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e37e2d9838645186b15f59e86036ca9` |
| SHA-1 | `51092465fd04f3a820270e7a9f8e1e5d7549b848` |
| SHA-256 | `bcc82d03c5ca6bd3df1a05062fa8a0ab5a6b07892708e26ba7f819d09c7e835a` |
| SHA3-384 | `f83516d24a6971378c2e275c273024e667bf8ee711d98799434bfd822eda89d549f4ff6ed88f5c95b23411d880da60ae` |
| TLSH | `T13AD2F14E23F0EBE2F64B4DF883C91561D015613D5CE70E2B828EEB45B5A1AF885F7544` |
| SSDEEP | `768:67xny9WCi8QsEwal1sWRBl88K2UJf45risU:6lny9s8E6WXJqslU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_bcc82d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcc82d03c5ca6bd3df1a05062fa8a0ab5a6b07892708e26ba7f819d09c7e835a"
    family = "unknown"
    file_name = "82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:47"
  condition:
    hash.sha256(0, filesize) == "bcc82d03c5ca6bd3df1a05062fa8a0ab5a6b07892708e26ba7f819d09c7e835a"
}
```

### Sample 30: `8a2a7c24639edb7b`

| Field | Value |
|---|---|
| SHA-256 | `8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971` |
| Family label | `unknown` |
| File name | `8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971` |
| File type | `sh` |
| First seen | `2027-01-01 06:15:43` |
| Reporter | `zam89` |
| Tags | `honeypot, sh, VC2` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d9124470f83a5269816d014602b037b` |
| SHA-1 | `26b5dcf9cbd9954bbaeb08ac443a647e2d41d314` |
| SHA-256 | `8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971` |
| SHA3-384 | `6cccf4b5903e53a09e0aacb21186f8b73aef09b7418823c12b2fa25e2f6f1dcc49ec1f250905b7784cd8eeb3e35850b2` |
| TLSH | `T1B3B294F2F999D23075A80428EED96547BA874B7E4AB9381B704E7CB9733C509F034636` |
| SSDEEP | `768:nkBAl/xtgo5zziVqU1iWoHKziyW6K5Z0M4dTlN9wMDaZ:nkBAl3go5T9yW6K5Z0M4dr+MDaZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_8a2a7c24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971"
    family = "unknown"
    file_name = "8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971"
    file_type = "sh"
    first_seen = "2027-01-01 06:15:43"
  condition:
    hash.sha256(0, filesize) == "8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971"
}
```

### Sample 31: `3db7b4cdcb5d3d8c`

| Field | Value |
|---|---|
| SHA-256 | `3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31` |
| Family label | `unknown` |
| File name | `3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:14:44` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `729180947fc9811e9337a3e27b89bb37` |
| SHA-1 | `27eacbff215ce9498ee8b10bcd749da04f1044c7` |
| SHA-256 | `3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31` |
| SHA3-384 | `885910984eb0f81484392cbd2bb526ac053dc5b42179fe16577b69a6a99ad7850e3ddab8cd5c3ff31b3b03643e2ac481` |
| TLSH | `T1CB17330A19430DDFF43358BA01BE95333EA819DA9C6160B4B71CFA1DCF40D962EDB696` |
| SSDEEP | `393216:NSnk1s7ZIyfR7Ci0wVWKx3zYNsVfnc4U/As8/fIpdPVeREW:NSyAIeRCwz2um4UILnIpdPgJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_3db7b4cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31"
    family = "unknown"
    file_name = "3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:14:44"
  condition:
    hash.sha256(0, filesize) == "3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31"
}
```

### Sample 32: `1da0a3809f4a394f`

| Field | Value |
|---|---|
| SHA-256 | `1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125` |
| Family label | `unknown` |
| File name | `1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:14:12` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8806628e20a839d8a5da70776ec33697` |
| SHA-1 | `3e79b9ec0d76a5a3a4424efb1f7197fcc0c9c5ea` |
| SHA-256 | `1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125` |
| SHA3-384 | `4affccb022262890de7109b21fa6c0262cfb853132601946915749e48fefed75aa5d7535963aaae95a6a3b58166022a3` |
| TLSH | `T148572357FF856A79F4F2933249366721E4079C2487A7828BAD04323868F79D09FC5ADC` |
| SSDEEP | `393216:vp6cuaVQVh+G1BQB99vdsX387fe9qpSTR0KOJeUkzsM2TfyaHf:v8nG3G1Bw9vF7ffSTRhOYNXy/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_1da0a380
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125"
    family = "unknown"
    file_name = "1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:14:12"
  condition:
    hash.sha256(0, filesize) == "1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125"
}
```

### Sample 33: `7b3f59700b4aea62`

| Field | Value |
|---|---|
| SHA-256 | `7b3f59700b4aea623c1c33c7b97ef11a5e3eb4f362ac1314e8e71362dbce1fd3` |
| Family label | `unknown` |
| File name | `c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:14:11` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c25352fb5f0f5762599ebc48165fe2d` |
| SHA-1 | `0a91b6694b8aabc5409dd215de0902cb7b4f10e3` |
| SHA-256 | `7b3f59700b4aea623c1c33c7b97ef11a5e3eb4f362ac1314e8e71362dbce1fd3` |
| SHA3-384 | `1b2a77a89bb7fcdbac3c3b12cca9562195e056284578405e65782e9ec28ea0b55f93efd76bdda09ded9a1e7c436e865b` |
| TLSH | `T1B7C2F1E7245B3241CD36E1E6327D35DB969BEEC740AEB07DE462588480604FCD6FA4C1` |
| SSDEEP | `768:FBUW7WS+i9KEldwbu9/2WDEv4C3mH2695:FBUWBxtwP8g62Q5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_7b3f5970
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b3f59700b4aea623c1c33c7b97ef11a5e3eb4f362ac1314e8e71362dbce1fd3"
    family = "unknown"
    file_name = "c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:11"
  condition:
    hash.sha256(0, filesize) == "7b3f59700b4aea623c1c33c7b97ef11a5e3eb4f362ac1314e8e71362dbce1fd3"
}
```

### Sample 34: `5f264478636a5af0`

| Field | Value |
|---|---|
| SHA-256 | `5f264478636a5af030e7a242b18081a263b70a7271c9a576bb1357d784f45bdf` |
| Family label | `unknown` |
| File name | `a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:14:08` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2e93cb61661db58429ba4d20de6d3cfc` |
| SHA-1 | `3e78c33d1b22402d7536d89af5fd661ce7504ea6` |
| SHA-256 | `5f264478636a5af030e7a242b18081a263b70a7271c9a576bb1357d784f45bdf` |
| SHA3-384 | `7a2032652591c8ef3cf25ccc1eb968ecdebcd7561afa74317f6cb80b52a459d464570d286e77da6d60ef841111f56658` |
| TLSH | `T1A023F1B9DA4AFF51CD69DAB6321C8E59F76D991D8D001342F1123E7C19EAAA0C0443AB` |
| SSDEEP | `768:Ah78W7CUqZhD9lEIadPBoWyG7W7NdS126jAx2QRoI6m708QU8Eyys5H9XOq77QH:Ah7iUqApZoWva7N01M2Q/7HpEvXOq77g` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_5f264478
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f264478636a5af030e7a242b18081a263b70a7271c9a576bb1357d784f45bdf"
    family = "unknown"
    file_name = "a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:08"
  condition:
    hash.sha256(0, filesize) == "5f264478636a5af030e7a242b18081a263b70a7271c9a576bb1357d784f45bdf"
}
```

### Sample 35: `ee0e4e78e3ca5085`

| Field | Value |
|---|---|
| SHA-256 | `ee0e4e78e3ca5085ac96e092f474aec3cc585150f6ed100db08f11569ba1eb69` |
| Family label | `unknown` |
| File name | `1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:14:04` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1a151eebf4cea605c509a630183c5c88` |
| SHA-1 | `6526569164b769c69a64d6d61cf9e814b599c78f` |
| SHA-256 | `ee0e4e78e3ca5085ac96e092f474aec3cc585150f6ed100db08f11569ba1eb69` |
| SHA3-384 | `d0b2bd76ae985a62d5acb1109d7105a019fbb630ae9715aef87e603e1dcf9ca4a11c4fb587ebd3e79888fc7325ddd5dc` |
| TLSH | `T194A2E13C7034589FFAA3E33250694B87866D56500011AAFC28DEC5E7627858BF1D3DBA` |
| SSDEEP | `384:7TtIWFGxwZIWseobRO/kckd4ERXp5L9sNqS9jTGkX+sveoKOM+161Maw:7xIWGYIlV8kpSE5pbS9HfuWFKOp16Cz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_ee0e4e78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee0e4e78e3ca5085ac96e092f474aec3cc585150f6ed100db08f11569ba1eb69"
    family = "unknown"
    file_name = "1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:04"
  condition:
    hash.sha256(0, filesize) == "ee0e4e78e3ca5085ac96e092f474aec3cc585150f6ed100db08f11569ba1eb69"
}
```

### Sample 36: `9b0c52b64129433a`

| Field | Value |
|---|---|
| SHA-256 | `9b0c52b64129433a7e56ce699135fac93816310e27d59e0581ac7480cba8dd04` |
| Family label | `unknown` |
| File name | `16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:14:01` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e031f9b3ac4d9f020357f718612cd790` |
| SHA-1 | `5aa9a9d846ef160e6c95581c791f0a9a5d01d567` |
| SHA-256 | `9b0c52b64129433a7e56ce699135fac93816310e27d59e0581ac7480cba8dd04` |
| SHA3-384 | `1582195515581fc090bca1a46b676d82bd4f1ff5aeee891f99fc385df7dbfa61d8dda01e9f102456cfd5557106df6bb7` |
| TLSH | `T132D2E15989B5BBE17ECDD87749F7387A42204C94BC16F3A2D110D09F1A41F89E28AB17` |
| SSDEEP | `768:hmWJjPWt9eG+Z4WR/FeHaK872tzOB5Rjxz79cQ:hRdjhFFKAkK7hx15` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_9b0c52b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b0c52b64129433a7e56ce699135fac93816310e27d59e0581ac7480cba8dd04"
    family = "unknown"
    file_name = "16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:01"
  condition:
    hash.sha256(0, filesize) == "9b0c52b64129433a7e56ce699135fac93816310e27d59e0581ac7480cba8dd04"
}
```

### Sample 37: `14cdd370fbc7eeb5`

| Field | Value |
|---|---|
| SHA-256 | `14cdd370fbc7eeb544faf147a2773f1f71d663708c017b18fbbb7784a6f1a284` |
| Family label | `unknown` |
| File name | `5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c.zip` |
| File type | `zip` |
| First seen | `2027-01-01 06:13:58` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81b7d583b3c16c511daa330bdbeaaeaa` |
| SHA-1 | `de7d6b68f00cf482d5ee4b89389ecaeb7d67aed1` |
| SHA-256 | `14cdd370fbc7eeb544faf147a2773f1f71d663708c017b18fbbb7784a6f1a284` |
| SHA3-384 | `c90cbe36b78f834e81296e1c856830f1c07180e2d61edecd610850ef06f1330ffd02325f5f15df3b62b9f66b894a9ef0` |
| TLSH | `T19CD2F14762CB697BDC3B49762B414FEF891C3964541BCF2209B2DA289A44F04882D49B` |
| SSDEEP | `768:mssKtXGcyg56KngpIgWZ5/cqo/v9kFB9cssrt4a:mssIG6kKgw5Uq+vmB9ja4a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_14cdd370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14cdd370fbc7eeb544faf147a2773f1f71d663708c017b18fbbb7784a6f1a284"
    family = "unknown"
    file_name = "5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:13:58"
  condition:
    hash.sha256(0, filesize) == "14cdd370fbc7eeb544faf147a2773f1f71d663708c017b18fbbb7784a6f1a284"
}
```

### Sample 38: `6652ad5f5ac74d86`

| Field | Value |
|---|---|
| SHA-256 | `6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6` |
| Family label | `unknown` |
| File name | `6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:02:01` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b86c75ca414ac5b8e85e964e0ae65b0` |
| SHA-1 | `af751beac6e2117deedf0f2c545f023e4488a9be` |
| SHA-256 | `6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6` |
| SHA3-384 | `8c4518438f36b1bc28b98ad561a88b23daf9bf42f482cb0c40ab5bfa6700311d8ae7bb602d4c4d8bd596ae4b4ba621e6` |
| TLSH | `T1C4173361BD3A6C50FCEBBB7DD414EB943A8580C6835F921A7A1CA3361F0505B66B4F38` |
| SSDEEP | `393216:ft2nfH+mmu4cniHzHI/nhZutbTox/7Hbe1/KE+T0E8:ftc4ciTo/nhWoxr61/D` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_6652ad5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6"
    family = "unknown"
    file_name = "6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:02:01"
  condition:
    hash.sha256(0, filesize) == "6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6"
}
```

### Sample 39: `4a60760b50af22bc`

| Field | Value |
|---|---|
| SHA-256 | `4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c` |
| Family label | `unknown` |
| File name | `4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c.apk` |
| File type | `apk` |
| First seen | `2027-01-01 06:01:35` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cea686c89ae840f6b657904b009f22ac` |
| SHA-1 | `42b4433d100a86986c1a7f7b64a219fc5cbe04de` |
| SHA-256 | `4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c` |
| SHA3-384 | `f729484363eccd6164e6322d95a33412b33ce35b166b71fbd18e432ca2b22cdfdc04220d441c19b9d353ac8442945a2e` |
| TLSH | `T1541733140427DF30FD8712BE816C2C5A3A15DE62E0D3D929BE4E276E4F9617DD8E3298` |
| SSDEEP | `393216:KcWk03cSLCP04E1kCu2w8JtlX0oi1EH9/MDMDuJdEb:KcWkIcfPyu2w8Jtl6yH1MYDuJE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_4a60760b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c"
    family = "unknown"
    file_name = "4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:01:35"
  condition:
    hash.sha256(0, filesize) == "4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c"
}
```

### Sample 40: `247ea147ab9f301a`

| Field | Value |
|---|---|
| SHA-256 | `247ea147ab9f301a350fca16da068492a5d0c76e29a0c320f7c65ff9289eba55` |
| Family label | `Mirai` |
| File name | `phantom.x86` |
| File type | `elf` |
| First seen | `2027-01-01 05:53:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0a39b7593bcbabb2e45c21d51d49629f` |
| SHA-1 | `d3ad3709f29e98cc9e7413f9a59e4dfcb88a54d7` |
| SHA-256 | `247ea147ab9f301a350fca16da068492a5d0c76e29a0c320f7c65ff9289eba55` |
| SHA3-384 | `0d466b39811f9e6c587564ca950085e564373ec7fa9136355f69bc0948f7097b949d473315a71866fe32f780272c5ace` |
| TLSH | `T1D8B2F1D5D6FE27C3D292D332E0BC5A4DE1721AC1074B480B6109769E939760E87FB3A5` |
| SSDEEP | `768:R/QOC0Yhn6ROHWF09cwNPFCnNBxcGhHch:R/nihneF1wKNBak8h` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_247ea147
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "247ea147ab9f301a350fca16da068492a5d0c76e29a0c320f7c65ff9289eba55"
    family = "Mirai"
    file_name = "phantom.x86"
    file_type = "elf"
    first_seen = "2027-01-01 05:53:05"
  condition:
    hash.sha256(0, filesize) == "247ea147ab9f301a350fca16da068492a5d0c76e29a0c320f7c65ff9289eba55"
}
```

### Sample 41: `eaef68efd117cc6f`

| Field | Value |
|---|---|
| SHA-256 | `eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad` |
| Family label | `Mirai` |
| File name | `eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad` |
| File type | `elf` |
| First seen | `2027-01-01 05:52:27` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3c5636518357e7aba2780346b2346e0` |
| SHA-1 | `88140e1d953d30f1893689a9ed958bfd0c9eb19e` |
| SHA-256 | `eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad` |
| SHA3-384 | `15c1ecbe0945f86b5e765d113e2f12ddd5fca9da4bbf6130e85455d1f0d5b858b0060861dd8e6c0759a0dff22ad51b39` |
| TLSH | `T14224198AFC81AF5595C126BBFE2E418A331317B8E2EE71129D145F2477CA94F0F3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqV:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBt` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_eaef68ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad"
    family = "Mirai"
    file_name = "eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad"
    file_type = "elf"
    first_seen = "2027-01-01 05:52:27"
  condition:
    hash.sha256(0, filesize) == "eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad"
}
```

### Sample 42: `286908886f71db1f`

| Field | Value |
|---|---|
| SHA-256 | `286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31` |
| Family label | `Mirai` |
| File name | `286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31` |
| File type | `elf` |
| First seen | `2027-01-01 05:51:56` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `02a40b1b6a2d116038962adb4b4e1f8c` |
| SHA-1 | `30b8130cd81447371def2c097b22979036b5e86a` |
| SHA-256 | `286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31` |
| SHA3-384 | `ca8dc9c9986073a8b49e24a6f8ad7d42ec5988442f7c2069fc11b3ee4ea5fdb3c10338dfdd2a057ebd4f7329ab47a0f1` |
| TLSH | `T185C3189BFC91DE6946C0277BFE2E418A331327B4D1DF71139D041F28B68A94F0E6A652` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhl:T2s/gAWuboqsJ9xcJxspJBqQgTuaJf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_042_28690888
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31"
    family = "Mirai"
    file_name = "286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31"
    file_type = "elf"
    first_seen = "2027-01-01 05:51:56"
  condition:
    hash.sha256(0, filesize) == "286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31"
}
```

### Sample 43: `0f406dc5bbad4a8f`

| Field | Value |
|---|---|
| SHA-256 | `0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc` |
| Family label | `Mirai` |
| File name | `0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc` |
| File type | `elf` |
| First seen | `2027-01-01 05:51:33` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8d2d97d904b7827bcbf69c1ff1cfb31` |
| SHA-1 | `87b81f040446cb600bbdc49c963f6adc290b9267` |
| SHA-256 | `0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc` |
| SHA3-384 | `76f7df8e1d7e23077515a481422792ae294cf4ef13fc94be5921a55b53b6aae91d0d1eb5fa46f3b73bd5f6791cefd0ef` |
| TLSH | `T1F8F2E585AC8285668AD813BFB93D45CD3312B3B9D1CF7152CD115F08B6CAA4F0DB7A92` |
| SSDEEP | `768:CMn1EjZA//+1vTRfRiOC7wYqT4JqsWA3B5d7I9ybMioW+j/Ls+:CMn12A//SrRftY97WARbIcbboW+zLs+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_0f406dc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc"
    family = "Mirai"
    file_name = "0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc"
    file_type = "elf"
    first_seen = "2027-01-01 05:51:33"
  condition:
    hash.sha256(0, filesize) == "0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc"
}
```

### Sample 44: `f3352fdf1ce82869`

| Field | Value |
|---|---|
| SHA-256 | `f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1` |
| Family label | `unknown` |
| File name | `f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1.apk` |
| File type | `apk` |
| First seen | `2027-01-01 05:50:31` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c102fc903ec39088e5b724234e3cc73` |
| SHA-1 | `8ca7b0307a24a7c52efcad3c5f810f8cba7ae47d` |
| SHA-256 | `f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1` |
| SHA3-384 | `e6f98e13c9d7d849d5a06163784d4fb72e6cb8f339a0bf631ca28c4c4a8e951ab4c95663807e1363253967a9a57af2d1` |
| TLSH | `T15757235BFBC89876F4F2A3365832A360E9079C358B1392879904763D68F77D41F869C8` |
| SSDEEP | `393216:Dg6N/2H05QhDwOyRRzqGzJxbRs/4HcQOS5YvETVqSnVl12Xnsg9LEPsDJ:DX67hDwOynDFFHcQOSCSnVrp+LEPO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_f3352fdf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1"
    family = "unknown"
    file_name = "f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:50:31"
  condition:
    hash.sha256(0, filesize) == "f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1"
}
```

### Sample 45: `77610308e1c558f0`

| Field | Value |
|---|---|
| SHA-256 | `77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4` |
| Family label | `unknown` |
| File name | `77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4.bin` |
| File type | `exe` |
| First seen | `2027-01-01 05:47:17` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f206adba64d6595626fed84cf35318dd` |
| SHA-1 | `a7b7d16b80c588bc796b6f08f420ea4e6fde3873` |
| SHA-256 | `77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4` |
| SHA3-384 | `920d324b34486f649152279390f3d2af96f272d6df00677fc292c2c453ed3e43fe3306d03e6783f094d43a48d6854fab` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T132183303FED19567C486E231C976A222BB74BC4DAB3223D73F9066742E767D065B9B00` |
| SSDEEP | `1572864:VfmQHBqP0j6lOWLHUffrcaMT7h2vyDbZKsjdpjl7XvujPfM/ZUmeTKmRwTEdXB0k:xvHBSlO2wSTdsyDNHBaTkymiwTsBAdva` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_77610308
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4"
    family = "unknown"
    file_name = "77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4.bin"
    file_type = "exe"
    first_seen = "2027-01-01 05:47:17"
  condition:
    hash.sha256(0, filesize) == "77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4"
}
```

### Sample 46: `03937f0b6926c269`

| Field | Value |
|---|---|
| SHA-256 | `03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1` |
| Family label | `unknown` |
| File name | `03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1.bin` |
| File type | `elf` |
| First seen | `2027-01-01 05:32:33` |
| Reporter | `ccups101` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `966bd0630cc8cb2bd94e55bf64bd45e3` |
| SHA-1 | `cd274dcd8a73d3f0ec487f0aaa400972a7c6d9b2` |
| SHA-256 | `03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1` |
| SHA3-384 | `0afa87305ddfe5e28a215e49a759435a070ad830a46fbd69b4fa130482c7dd20ede67024a8f5856520f532daa76f69f9` |
| TLSH | `T1A68633F37D0340FAE9A0F7046576FA3B6A2408BB1E315A6441C7E550FDC6A93B6AB05C` |
| SSDEEP | `196608:uhiObxFoShiObZ0FoShiObZ0FoShiObZ0FoShil:4Zb1ZbZwZbZwZbZwE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_03937f0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1"
    family = "unknown"
    file_name = "03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1.bin"
    file_type = "elf"
    first_seen = "2027-01-01 05:32:33"
  condition:
    hash.sha256(0, filesize) == "03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1"
}
```

### Sample 47: `e326b8f3b0a11d49`

| Field | Value |
|---|---|
| SHA-256 | `e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420` |
| Family label | `unknown` |
| File name | `e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420.apk` |
| File type | `apk` |
| First seen | `2027-01-01 05:29:18` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19ad0c88def6fdc04ee724be70ebb133` |
| SHA-1 | `96af6bf2e1a51d8b7f7ec0f5a02dce187223d750` |
| SHA-256 | `e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420` |
| SHA3-384 | `315713b69cef75d46b1f12ee45dfdf839ce8b9614a6a4d6cee9dd0c614777ba1e110b8d83583a99f5673e0f3e3fc8354` |
| TLSH | `T1B9572367EBC4A979D4F2C33108766725290B9C31CB63A3CB9D04767C6CB72D41E99AC8` |
| SSDEEP | `393216:O/HIxkY3Ij9NlQlsB9BeSityeYeTSjMuryF9NHTkO0awHGvFk2YXcRJMpR:ObYSReppTTSjMuryF9NzYPHgG2WJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_e326b8f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420"
    family = "unknown"
    file_name = "e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:29:18"
  condition:
    hash.sha256(0, filesize) == "e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420"
}
```

### Sample 48: `a5564024d0c2cb37`

| Field | Value |
|---|---|
| SHA-256 | `a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2` |
| Family label | `unknown` |
| File name | `a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2.apk` |
| File type | `apk` |
| First seen | `2027-01-01 05:28:12` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d948958a0bb2965873724145528b0794` |
| SHA-1 | `23152bd67fa8848d0984081bfc08d4e53941afae` |
| SHA-256 | `a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2` |
| SHA3-384 | `ae3b673f016a8e0ac5702915dcbde786295eaf434d9386df2cb27c0fe1da63e6e5344b6f4b5049e088c0053ee1a8d008` |
| TLSH | `T1F417334346E62983C47F55B1C757AE1162C8CE0F22AE31B2306E55F6AFD949DC6B06F0` |
| SSDEEP | `393216:toiIoGKcTWmPLIjFKj4txgug1MM5QNGgZFGMOqNRPRZWc4BrRwfYlBEb:tYTHPLIK2bwklFGMLRqrwY+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_a5564024
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2"
    family = "unknown"
    file_name = "a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:28:12"
  condition:
    hash.sha256(0, filesize) == "a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2"
}
```

### Sample 49: `4b628553d1a7a467`

| Field | Value |
|---|---|
| SHA-256 | `4b628553d1a7a4674cea17d047a0a59dcf28a71bce43bfef9d5d35fb1fbd7a47` |
| Family label | `unknown` |
| File name | `macho_4b628553d1a7.bin` |
| File type | `macho` |
| First seen | `2027-01-01 05:28:11` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22d146ccd675235d3fa1decaf15f90b5` |
| SHA-1 | `80d25fd6383b774b284046cbe924fcdc8b1c4f97` |
| SHA-256 | `4b628553d1a7a4674cea17d047a0a59dcf28a71bce43bfef9d5d35fb1fbd7a47` |
| SHA3-384 | `54240de5d62699c11b10bcbe2f8d8f46f6031bdb0d9249a21f1afb0f5f7dda85da1db09c92a08131cf0860642fb6e06d` |
| TLSH | `T1FAF512506A7AD6A7D5C2813369258F111590ABF00F08F5F92713E70F7D3A6C3BBA7292` |
| SSDEEP | `49152:7vIPCpUCfpprEmd5uwyQSyMRZGpL4gh8JUYjLRdA0Z5OmyaW:AWp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_4b628553
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b628553d1a7a4674cea17d047a0a59dcf28a71bce43bfef9d5d35fb1fbd7a47"
    family = "unknown"
    file_name = "macho_4b628553d1a7.bin"
    file_type = "macho"
    first_seen = "2027-01-01 05:28:11"
  condition:
    hash.sha256(0, filesize) == "4b628553d1a7a4674cea17d047a0a59dcf28a71bce43bfef9d5d35fb1fbd7a47"
}
```

### Sample 50: `930a356f904286e1`

| Field | Value |
|---|---|
| SHA-256 | `930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f` |
| Family label | `unknown` |
| File name | `930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f.apk` |
| File type | `apk` |
| First seen | `2027-01-01 05:27:29` |
| Reporter | `tajapps` |
| Tags | `apk, Remo, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `edc050e0c0ffaf9fa8231ede1a0533bf` |
| SHA-1 | `bee5486c3f42160d4775c280dcd3504c2731ec32` |
| SHA-256 | `930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f` |
| SHA3-384 | `600c29352df58d8bbd2b2997ce5d90ef3f75f6aeaff56f6d1ec12ad7b72dc9acbd81af10035e80a43dab8efef4e975a3` |
| TLSH | `T1E1773347F770D52AC8B315354887C7515A5E9C478A82A2833784B72CACB3BE84F4AFD9` |
| SSDEEP | `786432:JRYu+YIvdACLzah7DZR9kPj/MwgyVJyXNOTI+f236hEXR7:JVbIvdChR9TwjuDzt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_930a356f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f"
    family = "unknown"
    file_name = "930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:27:29"
  condition:
    hash.sha256(0, filesize) == "930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f"
}
```

### Sample 51: `e241d11a53c2503a`

| Field | Value |
|---|---|
| SHA-256 | `e241d11a53c2503ac133b62f12b33e8163b867d935144081512e6471aa727ad8` |
| Family label | `unknown` |
| File name | `e241d11a53c2503a.bin` |
| File type | `exe` |
| First seen | `2027-01-01 05:24:38` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4ee79a716df6b98daa96f3c61f536177` |
| SHA-1 | `be3459095872a30a9ee571fa5f5892d376b9fa87` |
| SHA-256 | `e241d11a53c2503ac133b62f12b33e8163b867d935144081512e6471aa727ad8` |
| SHA3-384 | `3a071e360ade92d4bacb46ad7e6af915a2099b9fb9709b8b31675e6c5b33aa3b920b6cf0a306dea22de1872570779994` |
| IMPHASH | `6df49bce16563409a844684c26983d2e` |
| TLSH | `T1B2150157F38444EEE666C53895124976BB623C0727606BEB2751061E1F3EAF18F39F20` |
| SSDEEP | `12288:ccSwnCy3Rj3oyXrXBiOjHt5BmzHX/QNgmeEKe02BbnfUqKvIem986z+s2lwL03V:rffbXBjNwINgm/KH2NncqDePe2lJ` |
| ICON-DHASH | `2014306969301440` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_e241d11a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e241d11a53c2503ac133b62f12b33e8163b867d935144081512e6471aa727ad8"
    family = "unknown"
    file_name = "e241d11a53c2503a.bin"
    file_type = "exe"
    first_seen = "2027-01-01 05:24:38"
  condition:
    hash.sha256(0, filesize) == "e241d11a53c2503ac133b62f12b33e8163b867d935144081512e6471aa727ad8"
}
```

### Sample 52: `377fdd5b3cdfbda5`

| Field | Value |
|---|---|
| SHA-256 | `377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb` |
| Family label | `Mirai` |
| File name | `377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb` |
| File type | `elf` |
| First seen | `2027-01-01 05:20:46` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dbcf95ef23e67a1ed3d0f66e0d0b3359` |
| SHA-1 | `3edd977c7e534fc0b1c328c1dee3eef14018d4d7` |
| SHA-256 | `377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb` |
| SHA3-384 | `f5334dfecbbc1c2e7b205bfc495a98f02152faa2fae3efe208eb6e63f2b8aabd9fb0a35800817ad506cb7ffc12769c4d` |
| TLSH | `T1C004198AFD81AF1585C527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E7A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPk:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_377fdd5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb"
    family = "Mirai"
    file_name = "377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb"
    file_type = "elf"
    first_seen = "2027-01-01 05:20:46"
  condition:
    hash.sha256(0, filesize) == "377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb"
}
```

### Sample 53: `f0e6cefb173229e4`

| Field | Value |
|---|---|
| SHA-256 | `f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f` |
| Family label | `unknown` |
| File name | `f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f.apk` |
| File type | `apk` |
| First seen | `2027-01-01 05:15:34` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dbda1c265b6cef9b94864c6262217b9` |
| SHA-1 | `ed9468eac655fdfffd3dcda83241c2b734c69902` |
| SHA-256 | `f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f` |
| SHA3-384 | `95a2de43693e02589d2476172e84dd4c2c37bb929e484f3ff771adca0708a03f2c0609ed709958d828d29b9ae0316639` |
| TLSH | `T1FD1733E92688BB87FA1FA0BB33AF60987A3FDA504742C53239DF6095E7DD105E440D54` |
| SSDEEP | `393216:L+bUb6ub0Bl0agXa/+oCpUebPO85LDgvAAIPabAkUzT13BENiEj:LsA6KCDgXa/+o2DdDgvsPabFUZBo3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_f0e6cefb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f"
    family = "unknown"
    file_name = "f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:15:34"
  condition:
    hash.sha256(0, filesize) == "f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f"
}
```

### Sample 54: `06e562ffd45bd90c`

| Field | Value |
|---|---|
| SHA-256 | `06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c` |
| Family label | `WannaCry` |
| File name | `06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c` |
| File type | `exe` |
| First seen | `2027-01-01 05:15:06` |
| Reporter | `pawscobbler` |
| Tags | `dionaea, exe, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d9bf8eb8178b2d332bf6c14a8909e23` |
| SHA-1 | `9017553aaba7ca08fb02232654d69cc8480cb361` |
| SHA-256 | `06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c` |
| SHA3-384 | `e43f8d94f6448e0d467195fd7d0bec733cb3ba714df4a6d87076c45a00c72532ec16212de2033d3e13c097c84fc9aea4` |
| IMPHASH | `0cdadfa1098d845dd3b4cf92625b5f04` |
| TLSH | `T1E93612027284C068D0180635CC67CAFDA6A3BC95EE6D910F7ED17F4F7D73A86AA51B12` |
| SSDEEP | `98304:DXDqPoBhz1aRxcSUDk36SAEdhvxWa9P593R8iV:DXDqPe1Cxcxk3ZAEUadzR8` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_054_06e562ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c"
    family = "WannaCry"
    file_name = "06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c"
    file_type = "exe"
    first_seen = "2027-01-01 05:15:06"
  condition:
    hash.sha256(0, filesize) == "06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c"
}
```

### Sample 55: `8b3adede5d1a1876`

| Field | Value |
|---|---|
| SHA-256 | `8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d` |
| Family label | `unknown` |
| File name | `8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d.apk` |
| File type | `apk` |
| First seen | `2027-01-01 05:15:05` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54699e2829e0c76214bb1b9ba034f6dd` |
| SHA-1 | `d4a559f26ea4ddf5faaea64c4273e6ccd8514de7` |
| SHA-256 | `8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d` |
| SHA3-384 | `1c8db3b457ddb168fc946fb23711639ff0aaea38b367be8572666e2d750f4bfaa0739cd956dcc358f464f0ce839cf4f4` |
| TLSH | `T1A75723A7FB84997AF4F3833649756721E5078C348B93E6879904323C29B72D01F89ADD` |
| SSDEEP | `786432:2hnlZicxd/oTAsYL+L6edmZGMR+LSk96aP+5Vd0CuEl:2hnlwEMAtL+LtLMR+GS6aPsnh/l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_8b3adede
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d"
    family = "unknown"
    file_name = "8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:15:05"
  condition:
    hash.sha256(0, filesize) == "8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d"
}
```

### Sample 56: `a9bd119f86bf5fa3`

| Field | Value |
|---|---|
| SHA-256 | `a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654` |
| Family label | `unknown` |
| File name | `a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654` |
| File type | `elf` |
| First seen | `2027-01-01 04:59:14` |
| Reporter | `zam89` |
| Tags | `elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `94426951da649c50297dd01c706af7dd` |
| SHA-1 | `c209fc9cd41b4e841131e13350a58e99ccd563c9` |
| SHA-256 | `a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654` |
| SHA3-384 | `b93f171bd45f5d5ff6dcebd751ac1d6c44ef55fa04aa8a550aded49265b9db1d1fc5b72095628afdd0ca3bc3da55b04d` |
| TLSH | `T1A041F92E955F3E07DFA030BDD04807C1973AF521ABAC8A150871D80CBA066739CE6E0B` |
| SSDEEP | `24:5zG8cnvI8BxmwOAAougaFQep5cBBzAcAWja61zvkBeCLvliUkXDl7etAiDZPNPFH:9cA8Bkl4VxFIYwvUUkJetDHdH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_a9bd119f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654"
    family = "unknown"
    file_name = "a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654"
    file_type = "elf"
    first_seen = "2027-01-01 04:59:14"
  condition:
    hash.sha256(0, filesize) == "a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654"
}
```

### Sample 57: `05452a4b20c28808`

| Field | Value |
|---|---|
| SHA-256 | `05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014` |
| Family label | `Mirai` |
| File name | `05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014` |
| File type | `elf` |
| First seen | `2027-01-01 04:51:39` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a93ff02acd5d988a8f9d8cdfaf79ba87` |
| SHA-1 | `df8cfd0984dacc134a3cf44ec80ecb176d69c32f` |
| SHA-256 | `05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014` |
| SHA3-384 | `91971e790cdb8d617d9814e419d3a168cfad2168fc76573eb1a2b7cc47b7c12f84d48bd5cbc60e16f8a0b9f1ba6049a9` |
| TLSH | `T16A44398AFD80AF25D5C5267BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJO:T2s/bW+UmJqBxAuaPRhVabEDSDP99zB6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_05452a4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014"
    family = "Mirai"
    file_name = "05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014"
    file_type = "elf"
    first_seen = "2027-01-01 04:51:39"
  condition:
    hash.sha256(0, filesize) == "05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014"
}
```

### Sample 58: `cecf05f6ec57a51a`

| Field | Value |
|---|---|
| SHA-256 | `cecf05f6ec57a51a34133fb7e7a4294045f0cff576b4df2ca33ad673d965b3e2` |
| Family label | `unknown` |
| File name | `macho_cecf05f6ec57.bin` |
| File type | `macho` |
| First seen | `2027-01-01 04:51:36` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62628707673f71ccf74c778dc0449485` |
| SHA-1 | `8318625201ceb2cc1b2cae6780b0e95b85812d46` |
| SHA-256 | `cecf05f6ec57a51a34133fb7e7a4294045f0cff576b4df2ca33ad673d965b3e2` |
| SHA3-384 | `f5b06db6f0294ff087f07837ea217ac0545dace7b64c4c99fbc83de7148edbb219a494840f512a4537f64d0b62c760cf` |
| TLSH | `T14A262250F63A6756E09851F28C147F603460ABC75A08BAFC9726CB673D39B43B1EB136` |
| SSDEEP | `49152:sfHf9vJr0wRp+9OWReZ/H+547wp11g5w0+LLwgRJ+t+iR4ZP34j07ghpH0zY:sf/8Y` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_cecf05f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cecf05f6ec57a51a34133fb7e7a4294045f0cff576b4df2ca33ad673d965b3e2"
    family = "unknown"
    file_name = "macho_cecf05f6ec57.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:51:36"
  condition:
    hash.sha256(0, filesize) == "cecf05f6ec57a51a34133fb7e7a4294045f0cff576b4df2ca33ad673d965b3e2"
}
```

### Sample 59: `2d8040f4e00012fe`

| Field | Value |
|---|---|
| SHA-256 | `2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7` |
| Family label | `unknown` |
| File name | `2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7.bin` |
| File type | `exe` |
| First seen | `2027-01-01 04:46:11` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a82cf999aecbbb9e736a04acbe65dabb` |
| SHA-1 | `81ca531f2f2e76aec2de46be68108123083d0b42` |
| SHA-256 | `2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7` |
| SHA3-384 | `ca536ddea3aaa203e88b9ad0e707a1bd25fdbc4150ce232c10fd42d4766e62806c67e93703af4e2071015ae817429276` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T16C183303FE9045A6C156E635C966A262EB70BC4DAB3273D32F90AB743E753C065B6F10` |
| SSDEEP | `1572864:f6jQZ6zOBn5lpb8eTh1a7PgcpNOIUGOAHIb307ONdb7hVWU/9dK:f6jQ4+/GUhxJIUGOAoI7ODPhV9/C` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_2d8040f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7"
    family = "unknown"
    file_name = "2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:46:11"
  condition:
    hash.sha256(0, filesize) == "2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7"
}
```

### Sample 60: `a41214560523fa73`

| Field | Value |
|---|---|
| SHA-256 | `a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4` |
| Family label | `unknown` |
| File name | `a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:43:56` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41799b5fa3686434245cf32a1abeab15` |
| SHA-1 | `f7b85cdcdac519c32a6ad2ce4268ec34e0ff2f7b` |
| SHA-256 | `a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4` |
| SHA3-384 | `83e096c2db8bda4a84117b2008ed1115e986b0fea8c8223fe368b0917724049febf1ea55ab29926ab2cb807ca80b23b1` |
| TLSH | `T19F1733B6DA73DA51DF922F73A4869134D1E2814F9186C32C7A5C6C3FCB9CC7E0A95890` |
| SSDEEP | `393216:m/V0Ad96/DsMSieP7elfC9pU/RADicZy0Bq8WiEzYbEd:mWAH6/DsMSv7cQpU/e/p5Er` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_a4121456
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4"
    family = "unknown"
    file_name = "a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:43:56"
  condition:
    hash.sha256(0, filesize) == "a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4"
}
```

### Sample 61: `8d85a3cefeac2207`

| Field | Value |
|---|---|
| SHA-256 | `8d85a3cefeac2207d240b3d645641fa60de8a47cc0d140ad4936ba4c462d2877` |
| Family label | `njrat` |
| File name | `1b640f154d598b2c034cab551b8ffdf1.exe` |
| File type | `exe` |
| First seen | `2027-01-01 04:35:20` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1b640f154d598b2c034cab551b8ffdf1` |
| SHA-1 | `1b3f2b65dd1793c6c880a6a77690185fcde1bf8e` |
| SHA-256 | `8d85a3cefeac2207d240b3d645641fa60de8a47cc0d140ad4936ba4c462d2877` |
| SHA3-384 | `ec9dd9370b6cc9c19302e05b73ca462948382593d038ea0112713c7ee6f7ffb758f240fbf2053fbe9ebda656e9210240` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T107A2198DB7588218C3AE1A7449A3232487F1F78B8951DF4B4CDA10DE6F236D16642EFD` |
| SSDEEP | `384:2W6JwUSlWXMpv7MQTmKB4Xf5hsbNmH5aOWQ+dcs//34LAZSTzQNg:H6JwUqWXsv7MQTmKQhOMZWQuHqa+` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_061_8d85a3ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d85a3cefeac2207d240b3d645641fa60de8a47cc0d140ad4936ba4c462d2877"
    family = "njrat"
    file_name = "1b640f154d598b2c034cab551b8ffdf1.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:35:20"
  condition:
    hash.sha256(0, filesize) == "8d85a3cefeac2207d240b3d645641fa60de8a47cc0d140ad4936ba4c462d2877"
}
```

### Sample 62: `8adbeb8c933062e8`

| Field | Value |
|---|---|
| SHA-256 | `8adbeb8c933062e8fcc56981a79c6d830df03a26dc6cbaec90fa786cf3161e1f` |
| Family label | `njrat` |
| File name | `1850a8f7d8e005ce84248e8d3770ced8.exe` |
| File type | `exe` |
| First seen | `2027-01-01 04:35:15` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1850a8f7d8e005ce84248e8d3770ced8` |
| SHA-1 | `befdc0ceef2e92843ca94694e009bb009c052b3e` |
| SHA-256 | `8adbeb8c933062e8fcc56981a79c6d830df03a26dc6cbaec90fa786cf3161e1f` |
| SHA3-384 | `9b23fdaa3f3e43dc38285fea0a85c1b39662e866045e094dc1cc7b5d39e6e4f3c1f0344403a682c4037f07cf42b5f1e3` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D0432844BFEA4A05E2BD8F3468F655150634AA63E532EB1F4CD668EB13327C58C40FE6` |
| SSDEEP | `768:+LBpUKt1ManMr3Z2NaDyBmH3UekSNemwFvfu0YMDHPstL7XJSxI3pm6m:+LU4DnFNaDyByfDzwsNMDkXExI3pm6m` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_062_8adbeb8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8adbeb8c933062e8fcc56981a79c6d830df03a26dc6cbaec90fa786cf3161e1f"
    family = "njrat"
    file_name = "1850a8f7d8e005ce84248e8d3770ced8.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:35:15"
  condition:
    hash.sha256(0, filesize) == "8adbeb8c933062e8fcc56981a79c6d830df03a26dc6cbaec90fa786cf3161e1f"
}
```

### Sample 63: `6c8b6f09975318db`

| Field | Value |
|---|---|
| SHA-256 | `6c8b6f09975318dbc9e187cbc6fa00a8019aa0db6110a6b8926b120f16033b78` |
| Family label | `njrat` |
| File name | `074f9c119f6568613403650fa1389514.exe` |
| File type | `exe` |
| First seen | `2027-01-01 04:35:10` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `074f9c119f6568613403650fa1389514` |
| SHA-1 | `0f42b67ca5ac34459ddc50892f4a8b41a902de50` |
| SHA-256 | `6c8b6f09975318dbc9e187cbc6fa00a8019aa0db6110a6b8926b120f16033b78` |
| SHA3-384 | `66db3040dbdb0d85221ba69622d961a47d9fcb06f59652e32ef1bfc1f6cedb0e4da11df4c73cb09871056d288fc1474e` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T18424E67F76888F01DB552971D0DFA02483E5A9D75632E34A3F4A636D090237BDC4ABCA` |
| SSDEEP | `3072:iQ5eF2sm3dnHtGKG8A6PO+Kxt6aWt5JpYt7R3eYUf09dKfXbZ+COG+knE43w9EYQ:iQRr1Vt5JKtQYN9dKfb9OG+knQGd` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_063_6c8b6f09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c8b6f09975318dbc9e187cbc6fa00a8019aa0db6110a6b8926b120f16033b78"
    family = "njrat"
    file_name = "074f9c119f6568613403650fa1389514.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:35:10"
  condition:
    hash.sha256(0, filesize) == "6c8b6f09975318dbc9e187cbc6fa00a8019aa0db6110a6b8926b120f16033b78"
}
```

### Sample 64: `ec76ee85ef24c6e7`

| Field | Value |
|---|---|
| SHA-256 | `ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003` |
| Family label | `unknown` |
| File name | `ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:32:56` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fb729ccfd6cd0bb0a4c3a10e42b20c9f` |
| SHA-1 | `46aad5260d411abca5ed501dc0f367ce620ee721` |
| SHA-256 | `ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003` |
| SHA3-384 | `adce1b7a173ccaef7b194e65c210d9b512863cdb155e99430e05854f850275fc14c901d022cfcda89cbae1dc4951557b` |
| TLSH | `T18017337517A9255BFF6964BAA8A22DF32C2CBD0E44017F3C364E45908F70A878588FDD` |
| SSDEEP | `393216:8Cfr9ev8RMfE+Q9zMh4wyWSDFugms293YcuxRO0enzUU4jJgEM:54ZrIMpSpugms2lU8zUU4js` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_ec76ee85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003"
    family = "unknown"
    file_name = "ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:32:56"
  condition:
    hash.sha256(0, filesize) == "ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003"
}
```

### Sample 65: `62e6f26240dfca40`

| Field | Value |
|---|---|
| SHA-256 | `62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af` |
| Family label | `unknown` |
| File name | `62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:32:29` |
| Reporter | `tajapps` |
| Tags | `apk, signed, SpyNote, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b4b44f17d02565306d6368f3463d726` |
| SHA-1 | `72e7e4fff350bcb6deffba49b3bba295c2cb33e5` |
| SHA-256 | `62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af` |
| SHA3-384 | `bbbde7e3d085be09d92e770e467c0d081c89e5e8bda7a36ea518911bc1f2e37650528861796d200d5aa5e789c8c09962` |
| TLSH | `T12B26F103FB48C687D8BE83F66F270CAA29071F14CA4266E71455376E2E775C50ED6A8C` |
| SSDEEP | `98304:Y9/yawgeb6eXQDdDwmz7zB/TN0tg+V+oAu:oa3reegpDPzdC3Y0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_62e6f262
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af"
    family = "unknown"
    file_name = "62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:32:29"
  condition:
    hash.sha256(0, filesize) == "62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af"
}
```

### Sample 66: `b80397891e9e939a`

| Field | Value |
|---|---|
| SHA-256 | `b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27` |
| Family label | `unknown` |
| File name | `b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:32:06` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b73981408e1a3b218b39800312437881` |
| SHA-1 | `d8ce35623d598ba8f18b50a7ee3d1b2e49945f27` |
| SHA-256 | `b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27` |
| SHA3-384 | `b75f4b5b8819c1b3e2446add14230204c3c295da6ed891f01e64c80203efb307555568e093f58d1f56e0599f82506f8d` |
| TLSH | `T13917333176A30D4EFF1B30F96B9F586179A9B9DA951D2136310C149A8F63CCEA310BB4` |
| SSDEEP | `393216:Xfw1FFRzolJvVd4I44OLK5wRPdIg/AKn/XAgovS08KEO:G1oX9SI44Om5w0g4GDovki` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_b8039789
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27"
    family = "unknown"
    file_name = "b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:32:06"
  condition:
    hash.sha256(0, filesize) == "b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27"
}
```

### Sample 67: `05c15125ee67fe73`

| Field | Value |
|---|---|
| SHA-256 | `05c15125ee67fe733e63316597c28a008106ff03286dc793a2f0a45ec6041aa3` |
| Family label | `SNOWLIGHT` |
| File name | `05c15125ee67fe73.bin` |
| File type | `macho` |
| First seen | `2027-01-01 04:23:52` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6ddafbf8e10672a4c774823db9c8b259` |
| SHA-1 | `ec11fafc0ccd184beb673529680f40d081e2576e` |
| SHA-256 | `05c15125ee67fe733e63316597c28a008106ff03286dc793a2f0a45ec6041aa3` |
| SHA3-384 | `130dff8f314ea0ab1bcb3fa342b853fa7be67b4c69c39551b6921441c9eddb57145c279d61f66156951d1fa65410d01a` |
| TLSH | `T1C3E22D43AB4C8965C26D42301AF71BC6A616F5B09EE16B875750C7217FE17883C72E8F` |
| SSDEEP | `96:x94ZZh5vvURVZqDDt0TOTLZ0BbFw2KHKk6XrMclSibFqAMcl:z4ZZXvv4VZMt0TO2bVW/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_067_05c15125
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05c15125ee67fe733e63316597c28a008106ff03286dc793a2f0a45ec6041aa3"
    family = "SNOWLIGHT"
    file_name = "05c15125ee67fe73.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:23:52"
  condition:
    hash.sha256(0, filesize) == "05c15125ee67fe733e63316597c28a008106ff03286dc793a2f0a45ec6041aa3"
}
```

### Sample 68: `9c8513f616cf951e`

| Field | Value |
|---|---|
| SHA-256 | `9c8513f616cf951ebb438e2ecf4a62eb272c5aebc318fbb93ac1b20c13635b3c` |
| Family label | `SNOWLIGHT` |
| File name | `9c8513f616cf951e.bin` |
| File type | `macho` |
| First seen | `2027-01-01 04:23:42` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc11e2a6c7146627d0e1a91859dbdeea` |
| SHA-1 | `2ce367e9cd3888da7f39d290ba5228dd2c2e1693` |
| SHA-256 | `9c8513f616cf951ebb438e2ecf4a62eb272c5aebc318fbb93ac1b20c13635b3c` |
| SHA3-384 | `76e7165437f37163930e04027ff9909e28a57150db6cf0dbf2d5ac670792a6dcf4c7640bef72fea75c20781e88be99ba` |
| TLSH | `T14AF262239B1C5922C48C623C82BB6742A23AF1A145D677674B04872DAFCA3C5B9A5D87` |
| SSDEEP | `96:RUdKC8jTDj5lpWK7WHe4z1dgngS6BndngN/4B0:RUdp8j3jvpWK76eMdgngBFdngN/4B0` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_068_9c8513f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c8513f616cf951ebb438e2ecf4a62eb272c5aebc318fbb93ac1b20c13635b3c"
    family = "SNOWLIGHT"
    file_name = "9c8513f616cf951e.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:23:42"
  condition:
    hash.sha256(0, filesize) == "9c8513f616cf951ebb438e2ecf4a62eb272c5aebc318fbb93ac1b20c13635b3c"
}
```

### Sample 69: `3d03ff90ff6c9055`

| Field | Value |
|---|---|
| SHA-256 | `3d03ff90ff6c905506adfa60f0afdf1b6f09f04a26797d53e025cd814e3af4ab` |
| Family label | `unknown` |
| File name | `3d03ff90ff6c9055.bin` |
| File type | `exe` |
| First seen | `2027-01-01 04:23:35` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c87c4317f5b030bd2e89b220f539d54b` |
| SHA-1 | `d5fedd82f2eaeb5434418d84909b018671e95cee` |
| SHA-256 | `3d03ff90ff6c905506adfa60f0afdf1b6f09f04a26797d53e025cd814e3af4ab` |
| SHA3-384 | `823e512524909be18dd9b6d33749e93a2c73c6c89ee7fb5579bf93a1c71c878637755d4d4ef904d5566da138e57b8672` |
| IMPHASH | `33435dcc776924760c0ba24a7f039c1c` |
| TLSH | `T143A63307494A7138D15AC078E6A77CD8FAE7632407E4AC2E3289ED8DF754906438E7B7` |
| SSDEEP | `196608:p2S8w/r6Dp778QL3EV+IJBoRNPiOWQ0E0wRCG/tAmw0nrWJNS22HI:MS8A0p0QYVHBoRNoE0lG/tDryNBm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_3d03ff90
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d03ff90ff6c905506adfa60f0afdf1b6f09f04a26797d53e025cd814e3af4ab"
    family = "unknown"
    file_name = "3d03ff90ff6c9055.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:23:35"
  condition:
    hash.sha256(0, filesize) == "3d03ff90ff6c905506adfa60f0afdf1b6f09f04a26797d53e025cd814e3af4ab"
}
```

### Sample 70: `2df3a4dd4a93ae1f`

| Field | Value |
|---|---|
| SHA-256 | `2df3a4dd4a93ae1fa728aaaee8c162ceaae1ce3bdabfb95f7903573261002bda` |
| Family label | `RevStealer` |
| File name | `2df3a4dd4a93ae1f.bin` |
| File type | `exe` |
| First seen | `2027-01-01 04:23:26` |
| Reporter | `Tuxxin` |
| Tags | `exe, RevStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dd3f3a2d69d2f68f380bf9d72b606550` |
| SHA-1 | `43802d588ede3fabdd2fc97c6f43e39c7fdcba00` |
| SHA-256 | `2df3a4dd4a93ae1fa728aaaee8c162ceaae1ce3bdabfb95f7903573261002bda` |
| SHA3-384 | `e03e7b7e1e625bff4394f87ea9a18fa4845d799e9ad9ba7810be9527480f37a9c31dc3dca6cbcaaac0c63ef42b21a24d` |
| IMPHASH | `46ce5c12b293febbeb513b196aa7f843` |
| TLSH | `T1C196338CEAE27F22D5E848732C6D6A7FCE504871709D2FA4492893B8E245274F67FD50` |
| SSDEEP | `196608:bhKy+fRABIdgS6ilErQVfy5jz8XV/R/GaeDbPnWQA5R2u/60vKrZLBN:bUymkJS6sErQV6z8vkDWQA5RI0vKxBN` |
| ICON-DHASH | `b2a89c96a2cada72` |

#### Technical Assessment

- The sample is tracked as `RevStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RevStealer_070_2df3a4dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2df3a4dd4a93ae1fa728aaaee8c162ceaae1ce3bdabfb95f7903573261002bda"
    family = "RevStealer"
    file_name = "2df3a4dd4a93ae1f.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:23:26"
  condition:
    hash.sha256(0, filesize) == "2df3a4dd4a93ae1fa728aaaee8c162ceaae1ce3bdabfb95f7903573261002bda"
}
```

### Sample 71: `bb4329e482cd7955`

| Field | Value |
|---|---|
| SHA-256 | `bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f` |
| Family label | `Mirai` |
| File name | `bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f` |
| File type | `elf` |
| First seen | `2027-01-01 04:20:40` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f1057c3103ec59dbb2e95bc7a6c26956` |
| SHA-1 | `485a58664b40431d538c9aa141e3f52aa6aedd20` |
| SHA-256 | `bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f` |
| SHA3-384 | `d72600d69e23bc4d86e7c9c5d6c37c572d9eb4484bfa7f130c21a656d3e2556baa28928f2970f688718ce7e2d9d4fe6b` |
| TLSH | `T1A5E3198FFD819E6546C127BBFE2E418A331327B4D2EB71029D141F2876CA94F0E7A552` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabj:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_bb4329e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f"
    family = "Mirai"
    file_name = "bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f"
    file_type = "elf"
    first_seen = "2027-01-01 04:20:40"
  condition:
    hash.sha256(0, filesize) == "bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f"
}
```

### Sample 72: `11ca7b134058c61f`

| Field | Value |
|---|---|
| SHA-256 | `11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521` |
| Family label | `unknown` |
| File name | `11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:19:53` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49fe04c18e8e509999c4715f0648729d` |
| SHA-1 | `04d14f21bd47bcee25ca5f308efee7c9e6511401` |
| SHA-256 | `11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521` |
| SHA3-384 | `5011e2148d9d9ac449f619753b1d734b12b76c12fd9c3fd1ccdd6e470160f3ad19cce15cb670f71eb38f8c917174b2ce` |
| TLSH | `T1FB57235BFB89A879F4F383361831A615EA079C248B57934B9954363C78F76C01F89ACC` |
| SSDEEP | `786432:iKeKT6BlnvlgeuZHdPUd8ajfcCgRlZ7e7+:i3KKveDLhaDczJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_11ca7b13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521"
    family = "unknown"
    file_name = "11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:19:53"
  condition:
    hash.sha256(0, filesize) == "11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521"
}
```

### Sample 73: `8561ed894189b533`

| Field | Value |
|---|---|
| SHA-256 | `8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488` |
| Family label | `Mirai` |
| File name | `8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488` |
| File type | `elf` |
| First seen | `2027-01-01 04:19:47` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10c9266a062194e70c68de4684c5fc8f` |
| SHA-1 | `a6b46413d8b82a11892d6fe19377aa5d294a630c` |
| SHA-256 | `8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488` |
| SHA3-384 | `b70dc626f7438d4e7674cba7788bbb78a13b8ab73cf4544e6b55986d8e9ac001010e6ab60be04a336f8d036cb73d412a` |
| TLSH | `T19793099ABC919A9545D413BBBE7E818E331323B8D2DF7103DD051F18B6CA94F0E7A642` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3LEVwjUt87HwJXUS:T2s/ITo7WCkybotgsJ913DhrbW4UYSxc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_8561ed89
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488"
    family = "Mirai"
    file_name = "8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488"
    file_type = "elf"
    first_seen = "2027-01-01 04:19:47"
  condition:
    hash.sha256(0, filesize) == "8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488"
}
```

### Sample 74: `860d45da457c1a19`

| Field | Value |
|---|---|
| SHA-256 | `860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8` |
| Family label | `unknown` |
| File name | `860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:19:01` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `743c433333a0d254ff38503ac9954541` |
| SHA-1 | `cde05f6d10c1a2057032994d893cb4209245d3f6` |
| SHA-256 | `860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8` |
| SHA3-384 | `9465d25d3624999d1c54e6558f6c44638aef49c8ab6afa8a67bd20b33ee48824d2e20e15ebae34c9f208c21b7fdde538` |
| TLSH | `T16517337A1E38BEABFA5740F5D444FB120349CE2B50210F9B7B1C9333BF4255B9A42A65` |
| SSDEEP | `393216:EUbFbKxp1CYM8IZIuG27NoW9HlI/Mg4xGAvGBzjzV1GAl3E731uZ9lEA:EUb5KP1CsIZIuG2JSBA2jz/NEW9T` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_860d45da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8"
    family = "unknown"
    file_name = "860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:19:01"
  condition:
    hash.sha256(0, filesize) == "860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8"
}
```

### Sample 75: `0a053106ae9a2df4`

| Field | Value |
|---|---|
| SHA-256 | `0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148` |
| Family label | `unknown` |
| File name | `0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:18:33` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1389303f711227e5149992d91865d13` |
| SHA-1 | `9f1cd6194d79f4a053ab58e908f8055f1c9ddfd4` |
| SHA-256 | `0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148` |
| SHA3-384 | `6c2a03369d85551165d73bbc97aad3f01df73cde7054171d9dda2b75edf82bb6d2a023f9d412301fa7fe47002fcc52e0` |
| TLSH | `T1451733977C5A1A0EDC770B7545CF1ACDE2BAC0EAAAA0C81437DC65174F62C430ACB5AD` |
| SSDEEP | `393216:BvM23cxm2kVe7K9176vfEk0gwrSOsd/pJLZ8jaIu70P8sLwg4ADcEP:BvM2Md7K91760SwWOsr8mIDks34k` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_0a053106
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148"
    family = "unknown"
    file_name = "0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:18:33"
  condition:
    hash.sha256(0, filesize) == "0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148"
}
```

### Sample 76: `0028e6d17776ea23`

| Field | Value |
|---|---|
| SHA-256 | `0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76` |
| Family label | `Mirai` |
| File name | `0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76` |
| File type | `elf` |
| First seen | `2027-01-01 04:18:23` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e776105e47032feef15f9661c5e37ef8` |
| SHA-1 | `57807ad7051c820423c8581cd966aa4b3fdd96bf` |
| SHA-256 | `0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76` |
| SHA3-384 | `1aa2f5237630c3aece18c0a2080020402a5a0260bed74d1d3418522473cf80c073001e4eb1ad9c702164614a5a52d603` |
| TLSH | `T12FC3098BBC91EE6946C0277BFE2E418E331327B4D1DF71139D141F58B68A94F0E6A642` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaz:T2s/gAWuboqsJ9xcJxspJBqQgTuaz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_0028e6d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76"
    family = "Mirai"
    file_name = "0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76"
    file_type = "elf"
    first_seen = "2027-01-01 04:18:23"
  condition:
    hash.sha256(0, filesize) == "0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76"
}
```

### Sample 77: `b1ca0a245214c771`

| Field | Value |
|---|---|
| SHA-256 | `b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c` |
| Family label | `unknown` |
| File name | `b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:18:04` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e9ec023b65f455a959024397c883d7cb` |
| SHA-1 | `78a6964fbc9f3af75edc27f206663c9c23e81884` |
| SHA-256 | `b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c` |
| SHA3-384 | `b240c42ec5b6c222651b328d717574f669c9125cf860c1b8cf312fb64acf7021b1a0ce7f2a7370d1dfaef3d759de9f83` |
| TLSH | `T1D6572357FB80A9B9F4F6833109365721E90B9C308B6397979904327D39B32D16F89EC9` |
| SSDEEP | `786432:mMBCJICAbu1ZyLs/UbYfkRFZXcO9Id26HIZ:mMBC2CAb2yA/KYszZsOidbI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_b1ca0a24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c"
    family = "unknown"
    file_name = "b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:18:04"
  condition:
    hash.sha256(0, filesize) == "b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c"
}
```

### Sample 78: `a2588efd3e4a987e`

| Field | Value |
|---|---|
| SHA-256 | `a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1` |
| Family label | `unknown` |
| File name | `a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:17:26` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `883b776648054ba6bd6c03aec298fb77` |
| SHA-1 | `46b43339226e660efe502dfeda8d5c86629c8a27` |
| SHA-256 | `a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1` |
| SHA3-384 | `e314baf108175b07e188c0d317ea3524b0f5f12e2ac344032a5de449552ee9226bffe467ca301db6b5f85aa97a2f01db` |
| TLSH | `T1B91733D33C6B2330E9636EF161CE4F50E6A3F0E9406A76983AAF10269F5C4C7B4A45D4` |
| SSDEEP | `393216:rMwGveDMfuSxU+YSiJMjrGhzoku40T39/oH3wx2oMCF0rVao3Eu:rSveDMfuJSCmiJokE9/+wBZ0rUoj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_a2588efd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1"
    family = "unknown"
    file_name = "a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:17:26"
  condition:
    hash.sha256(0, filesize) == "a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1"
}
```

### Sample 79: `15c7ab3d61c47d16`

| Field | Value |
|---|---|
| SHA-256 | `15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4` |
| Family label | `unknown` |
| File name | `15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4.bin` |
| File type | `exe` |
| First seen | `2027-01-01 04:15:50` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d5c6af3be54e6145cfcb215a12a60af8` |
| SHA-1 | `c74113b7f67cbc46ca6376f39ef165635e688274` |
| SHA-256 | `15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4` |
| SHA3-384 | `4deff56b3a3f1baaf186b8b56141a8c6de12f8f9df1f6ccb06a6f36a7d58e933d4c9b91272b94131aeb71bc24365c710` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T119183303FED096A7C496E231C576A252AB74BC4CA73263D32F9067742E767C065BAF04` |
| SSDEEP | `1572864:1dlgXeg7A4d3qEMMH5jHuFjfE4M9FgGSWgccfhAy9y4su73te4EWSiY8Wa7:aXTkpxW5jHuFbEbZtvCzAO3s4WiY8Wa7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_15c7ab3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4"
    family = "unknown"
    file_name = "15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:15:50"
  condition:
    hash.sha256(0, filesize) == "15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4"
}
```

### Sample 80: `5e68a515defe04cf`

| Field | Value |
|---|---|
| SHA-256 | `5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05` |
| Family label | `unknown` |
| File name | `5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05.bin` |
| File type | `exe` |
| First seen | `2027-01-01 04:15:40` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b9b67bf92860c1840deaeefd2076390` |
| SHA-1 | `4aa7e0508f36d294eec50a39473959599b45da46` |
| SHA-256 | `5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05` |
| SHA3-384 | `f52fc3c9913d8531aa0369417f10a230d038c22eb008702195d2e9af650667324ed0a3d54be981ca7b4d04f99b00a89c` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1F1283303FE9185A6C495E631C5666262FB75BC4CAB3233D36F806B742FB63C0A576B04` |
| SSDEEP | `1572864:f3pcGWSZ0y2CPJjxFR2cf9Kn0J6IMZo8D/HGpA++Ec79bXX5JKA:f3AUCCP1JNfYn9r4QhpX5MA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_5e68a515
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05"
    family = "unknown"
    file_name = "5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:15:40"
  condition:
    hash.sha256(0, filesize) == "5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05"
}
```

### Sample 81: `245406538d850646`

| Field | Value |
|---|---|
| SHA-256 | `245406538d850646b766d7537828350bb34ab9f428419d43d4b16f01de5d317f` |
| Family label | `Mirai` |
| File name | `phantom.x86` |
| File type | `elf` |
| First seen | `2027-01-01 04:09:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5848d5ab04abad7507fd4968947a3d98` |
| SHA-1 | `c17f46cbeca898a8a65d25806019b1d312a082e7` |
| SHA-256 | `245406538d850646b766d7537828350bb34ab9f428419d43d4b16f01de5d317f` |
| SHA3-384 | `a7490fe3968df759752ce8741ef73bcaf0f7045a02b7d66ae2bccfa8b4dfa3f9e9abfade5f48f5213081382dbf1f6b15` |
| TLSH | `T1CEB2E1D5D6FB27D3C2A1C336D0BC5A4DE2731AC00346451A110A729F96A764E4BFB3B5` |
| SSDEEP | `384:M8DKKQOcRpmYLdn6RBOFRFt5rUFW10iSelCo3AnupPFNqnrrd1NEZgO8UXWozPLu:R/QOC0Yhn6ROHWFGrcwNVFCnNBxcFcH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_24540653
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "245406538d850646b766d7537828350bb34ab9f428419d43d4b16f01de5d317f"
    family = "Mirai"
    file_name = "phantom.x86"
    file_type = "elf"
    first_seen = "2027-01-01 04:09:05"
  condition:
    hash.sha256(0, filesize) == "245406538d850646b766d7537828350bb34ab9f428419d43d4b16f01de5d317f"
}
```

### Sample 82: `08fb846ede1b1b4c`

| Field | Value |
|---|---|
| SHA-256 | `08fb846ede1b1b4c1ef833ab11974cdc0de6777b21ed046fa556688c09f2bb40` |
| Family label | `unknown` |
| File name | `macho_08fb846ede1b.bin` |
| File type | `macho` |
| First seen | `2027-01-01 04:08:23` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6880c114136515c71cbec58bc85644d` |
| SHA-1 | `e664f84864ad5ed2a0953fcd920842b7ee589df6` |
| SHA-256 | `08fb846ede1b1b4c1ef833ab11974cdc0de6777b21ed046fa556688c09f2bb40` |
| SHA3-384 | `e9948a511f3bb7640e4f677bd64d680fbf364884a7d077e911b7c3c95f2aa0b1debd0931eb06d5502d306602cb0c30d2` |
| TLSH | `T110061220CA4BA1E7E44A00336DAA4B55853021B1CE48DDE85715F76ADE336E3B393D7B` |
| SSDEEP | `49152:7LkSval4coSqrCB6mmMfjh/D95pqSav3UoMOF/7YQ2comghMTKCwMLzX9z9zd:8So+U5q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_08fb846e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08fb846ede1b1b4c1ef833ab11974cdc0de6777b21ed046fa556688c09f2bb40"
    family = "unknown"
    file_name = "macho_08fb846ede1b.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:08:23"
  condition:
    hash.sha256(0, filesize) == "08fb846ede1b1b4c1ef833ab11974cdc0de6777b21ed046fa556688c09f2bb40"
}
```

### Sample 83: `0ab3312fe1a127fa`

| Field | Value |
|---|---|
| SHA-256 | `0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de` |
| Family label | `unknown` |
| File name | `0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:04:30` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ceb1f6f11c62969d328e8a1d144a9e3e` |
| SHA-1 | `cc4f8c8be00f773cb2adf4f4fa8fcfee1fab8377` |
| SHA-256 | `0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de` |
| SHA3-384 | `8c827d35b7fbdb3ee040f1ba6552200987cdb0f109da1b3bcf6b5c587750dabdca5adfc18ffc7ccd1579d860996e4480` |
| TLSH | `T10E17339552290A15FB51DAFFE448DCC88E2A919FC1708D3DBBCC5A2B6BD0CB469709F0` |
| SSDEEP | `393216:E0/J9DTd6YsBXZNpbzt6Br8dYezDt3fdMfM96EAIphdaEK:PJBTdyxUBRmDpdMfMcERndW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_0ab3312f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de"
    family = "unknown"
    file_name = "0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:04:30"
  condition:
    hash.sha256(0, filesize) == "0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de"
}
```

### Sample 84: `f97f141fe0e0fd2f`

| Field | Value |
|---|---|
| SHA-256 | `f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4` |
| Family label | `unknown` |
| File name | `f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:03:43` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d5c9710b67201262519d562fd0d06eec` |
| SHA-1 | `116a29718fc4fb3e7f45da0df2e732da0e2136a5` |
| SHA-256 | `f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4` |
| SHA3-384 | `5efcf6b6fc96651ed1c789b9d8d3fc7b8e255340759ec93e65faf1d8ac7c5a60a242c9f140f3bc2dab79b0bec3d51ef4` |
| TLSH | `T10917333F0B563738C91B897D159AEE2930F1CE2E4751B9643ACE0B18DBC74B8A720795` |
| SSDEEP | `393216:ZgvruxyD4k0TA2SCo0Awkyf3Xz7ifHqG/ITOoa3Jn6REZlWbIbnQW6E2:ZeueeA2Sn0AyvD7yHqmIaokJn/ZEyQWy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_f97f141f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4"
    family = "unknown"
    file_name = "f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:03:43"
  condition:
    hash.sha256(0, filesize) == "f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4"
}
```

### Sample 85: `9851f597f9fa69e2`

| Field | Value |
|---|---|
| SHA-256 | `9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480` |
| Family label | `unknown` |
| File name | `9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:03:09` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79af630a334c6b47711527760f7898c9` |
| SHA-1 | `beb42c36147cbcc9f67f79b3a607eed4cad0db9c` |
| SHA-256 | `9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480` |
| SHA3-384 | `ca9f5c00a89b4867c2f8d6c013f483ef2adcc7c6c72c632e1cbfbf439885c102814415d43aa20cdfd9bca70744798252` |
| TLSH | `T1314733CBB526BD77C87702FC147B2611593DCA4543E4825F88AA6B1C286B1D1B33E8DB` |
| SSDEEP | `786432:C28nzp2pg0Huz/zwQ9v95eyqDJ/kEmAjwD89Z+:9C2pgB/zwQ753qDRkXAjY89s` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_9851f597
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480"
    family = "unknown"
    file_name = "9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:03:09"
  condition:
    hash.sha256(0, filesize) == "9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480"
}
```

### Sample 86: `b08163aa0cffa0cf`

| Field | Value |
|---|---|
| SHA-256 | `b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134` |
| Family label | `unknown` |
| File name | `b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:02:17` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `176f5e8ebd27eb71d36e2eacac98ffae` |
| SHA-1 | `13ceca3861d8fd1400a3ecdc84cae505dbab11f2` |
| SHA-256 | `b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134` |
| SHA3-384 | `436f6d9184f7160e00522c9a52260818d22e6a398fc5473b8486c3e43730ac2457249a720d1db46f7af1669d27c62ef1` |
| TLSH | `T16317334D3B6B5050CCB5C133966AB1924E98857BCA32B2A33F2C0671DFDF10B8DA8567` |
| SSDEEP | `393216:u3VTJWnmt+weUqsKnbSPwTbecU85O6KJw6ReDkzbIXs4WJ+1+9EK:u3Vonmt+f44eG5O6z6RQSIXGJ+1+R` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_b08163aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134"
    family = "unknown"
    file_name = "b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:02:17"
  condition:
    hash.sha256(0, filesize) == "b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134"
}
```

### Sample 87: `82918aa48ba80b5f`

| Field | Value |
|---|---|
| SHA-256 | `82918aa48ba80b5f70e51f4e7d717d1cbfb62a1f948996136aef68e81ecab71a` |
| Family label | `Stop` |
| File name | `win.exe` |
| File type | `exe` |
| First seen | `2027-01-01 04:02:02` |
| Reporter | `8uggy` |
| Tags | `ddos, exe, go, Stop, winbot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `59e6982f5818846baaac96d84ce1248f` |
| SHA-1 | `2610e1103dc123877fe006bff82e964423e13177` |
| SHA-256 | `82918aa48ba80b5f70e51f4e7d717d1cbfb62a1f948996136aef68e81ecab71a` |
| SHA3-384 | `64126c63f1d5a27542631ef80882c8db94867a764b545b4b9e4abe7103a4161413b1a630b542877a86e3cfd2e40e962d` |
| IMPHASH | `4e2bd2c481372f7ab13b83b63b424e97` |
| TLSH | `T1CF363913EC6668E5C0AED63189B29153BF727C891B2623C71B50B6342F77BD0ADB9314` |
| SSDEEP | `49152:clFRKTN2mn4Ab3qxTF8CILmL1vP5UoIEk6xAV9LLkrrKhK5KhybIe645EV:cxEoLJFu7VRLfSE` |

#### Technical Assessment

- The sample is tracked as `Stop` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Stop_087_82918aa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82918aa48ba80b5f70e51f4e7d717d1cbfb62a1f948996136aef68e81ecab71a"
    family = "Stop"
    file_name = "win.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:02:02"
  condition:
    hash.sha256(0, filesize) == "82918aa48ba80b5f70e51f4e7d717d1cbfb62a1f948996136aef68e81ecab71a"
}
```

### Sample 88: `b45bb512a74773a9`

| Field | Value |
|---|---|
| SHA-256 | `b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec` |
| Family label | `unknown` |
| File name | `b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec.apk` |
| File type | `apk` |
| First seen | `2027-01-01 04:01:42` |
| Reporter | `tajapps` |
| Tags | `apk, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92802d0acd63e66cab0f66a6a025f461` |
| SHA-1 | `69999afcb219088cc9c0e7530b651447237207fc` |
| SHA-256 | `b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec` |
| SHA3-384 | `4638e677fa3a15296d4fd49b2629bd107c8634d315dbd42dc61adeb07c867084f9c4a42aa95a3acca43b096d37c6f948` |
| TLSH | `T1D4F6BC23F50529AACED6A134F5E3179176341E440393A229671FF126FDF25CECA36AC2` |
| SSDEEP | `196608:/27mLwMTe4WUC1GSgsEHcHQqXcKfzyzgV9srTW2WiElQLNu1kBiVpJmiHw4hUIyS:O7aeUpsEMD5HsPzE6Nu1kBupnvyS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_b45bb512
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec"
    family = "unknown"
    file_name = "b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:01:42"
  condition:
    hash.sha256(0, filesize) == "b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec"
}
```

### Sample 89: `18982606f3b61fda`

| Field | Value |
|---|---|
| SHA-256 | `18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e` |
| Family label | `unknown` |
| File name | `18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e.apk` |
| File type | `apk` |
| First seen | `2027-01-01 03:47:26` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `69dbf8f7296ab0b06d5bcd7651abee05` |
| SHA-1 | `a90924f02eb554db2dbfc1f1dd182bba13dfdc35` |
| SHA-256 | `18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e` |
| SHA3-384 | `38ee97790eb3a2af900837293381f2264fa6b46b9ecbf108482ee632678e2f207cfd8939546b8da199d74e75e904798a` |
| TLSH | `T11717336A611E9908E896203D626CAD6A6946D6B39507C339353F1F73CFCFC1287CA47C` |
| SSDEEP | `393216:W6J59gagUYeOt0eRTBLXodbqy8fccI3ygMg2XPEI:xgTtHBBMdWmcghx6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_18982606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e"
    family = "unknown"
    file_name = "18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:47:26"
  condition:
    hash.sha256(0, filesize) == "18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e"
}
```

### Sample 90: `4db357717452cc99`

| Field | Value |
|---|---|
| SHA-256 | `4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929` |
| Family label | `Mirai` |
| File name | `4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929` |
| File type | `elf` |
| First seen | `2027-01-01 03:47:25` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1baf2f62bf1db75a061335f1ea32226a` |
| SHA-1 | `2a9f9de9c122593d4aa8608eb2e36f8d6a4c62bf` |
| SHA-256 | `4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929` |
| SHA3-384 | `a7d97b3ed9e62a929d9e22b5eefd0bebaf55c5ab0f3f73e1b0eaf8bfd5fe489785dfbe79f268fdb8024aace2788d6585` |
| TLSH | `T147B3089BBC91EE694AD0137BFE2E418E330727B4D1DF71139D141F18B68A94F0E6A642` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggy:T2s/gAWuboqsJ9xcJxspJBqQgP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_4db35771
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929"
    family = "Mirai"
    file_name = "4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929"
    file_type = "elf"
    first_seen = "2027-01-01 03:47:25"
  condition:
    hash.sha256(0, filesize) == "4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929"
}
```

### Sample 91: `190d01172c491c65`

| Field | Value |
|---|---|
| SHA-256 | `190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41` |
| Family label | `Mirai` |
| File name | `190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41` |
| File type | `elf` |
| First seen | `2027-01-01 03:46:48` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a5b0eb7df2b85e9c34deeaa635da7561` |
| SHA-1 | `4aacddc81268433469e3e056daf1a7cfb2e90424` |
| SHA-256 | `190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41` |
| SHA3-384 | `7808c0621a41cfd49b1324a3795505aa2ae8ea28871f884f6bd2caa535386f415c2319b52e2e80c230418be2f3661607` |
| TLSH | `T1FC93199ABC919A5545D413BBBA7E818E330723B4D2DF7113CD141F28B6CA94F0E7AA42` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3LEVwjUt87HwJXUn:T2s/ITo7WCkybotgsJ913DhrbW4UYSxd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_190d0117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41"
    family = "Mirai"
    file_name = "190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41"
    file_type = "elf"
    first_seen = "2027-01-01 03:46:48"
  condition:
    hash.sha256(0, filesize) == "190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41"
}
```

### Sample 92: `6214c063ada533e4`

| Field | Value |
|---|---|
| SHA-256 | `6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d` |
| Family label | `unknown` |
| File name | `6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d.apk` |
| File type | `apk` |
| First seen | `2027-01-01 03:46:32` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `361a5448f97226023fd7d68a35c66f1c` |
| SHA-1 | `ac2472f1ac0a953ca444af53ec3e853ea3ead881` |
| SHA-256 | `6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d` |
| SHA3-384 | `a134a0e35fcaf5cfecbc743247bee1f55099d26e80855a6758f6c2f052d838fb944b479dc22adfb0a383de2bc29df572` |
| TLSH | `T17D1733562DB3CD08D7CD6AB812E991E613205099C91BC6707E1C5AFC8F724AFDF25B82` |
| SSDEEP | `393216:etOKvhKbA5FbTlxvpzKhSuN98flweRWG895L7yAz+eXEORBLUaEx:e0KvhKbA5JT1XmulnWWA5XzLUd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_6214c063
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d"
    family = "unknown"
    file_name = "6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:46:32"
  condition:
    hash.sha256(0, filesize) == "6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d"
}
```

### Sample 93: `0a200be5a6da2093`

| Field | Value |
|---|---|
| SHA-256 | `0a200be5a6da2093b5be2f3582f2a7542764ab29f533293b667ef732a37f2660` |
| Family label | `njrat` |
| File name | `81D063AD559B81174DB9FE9C0BCB0BBD.exe` |
| File type | `exe` |
| First seen | `2027-01-01 03:45:08` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81d063ad559b81174db9fe9c0bcb0bbd` |
| SHA-1 | `b4d55b3b5e9266ed3a1480a9c0174707fb349837` |
| SHA-256 | `0a200be5a6da2093b5be2f3582f2a7542764ab29f533293b667ef732a37f2660` |
| SHA3-384 | `5bc373f9fd0a84f624f3fba0d1847b472d1fb5807077a90dc825d21ec9c66e3ddbeec12b6ce9cea88a339b96f7898752` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T12EA2F84E77A88614C3AD5A740DB3232587F1F68BC541DF4B0CDA10DA6F236D06646BED` |
| SSDEEP | `384:1W6EjUSlGXMWplaBoAfphsJ3mHaaOWQ+dcs//34LAZST3Ty:06+UqGXLplaXROc2WQuHqdy` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_093_0a200be5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a200be5a6da2093b5be2f3582f2a7542764ab29f533293b667ef732a37f2660"
    family = "njrat"
    file_name = "81D063AD559B81174DB9FE9C0BCB0BBD.exe"
    file_type = "exe"
    first_seen = "2027-01-01 03:45:08"
  condition:
    hash.sha256(0, filesize) == "0a200be5a6da2093b5be2f3582f2a7542764ab29f533293b667ef732a37f2660"
}
```

### Sample 94: `4d6f3db1229c2330`

| Field | Value |
|---|---|
| SHA-256 | `4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7` |
| Family label | `unknown` |
| File name | `4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7.apk` |
| File type | `apk` |
| First seen | `2027-01-01 03:44:43` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c50b056d1bc9af51fd49f04105253ea` |
| SHA-1 | `8c731cb1f2292c8fb00c060cd16337059c910f22` |
| SHA-256 | `4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7` |
| SHA3-384 | `4f1fa8e10b49251f217ac2629969db34755cd0ec7dab7ddea425984ed365a0cdd86e286350f15520d93a4bd84186ecbc` |
| TLSH | `T1BB57231BFF8899B9F4F293311531A721D9479C318B9396DB9914323868F36C02F9ADC9` |
| SSDEEP | `786432:3OxhdhE2GsA63lQfPudI1JqKT1gp+wwtg:3OxhdZzVlQfPuAqkOwtg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_4d6f3db1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7"
    family = "unknown"
    file_name = "4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:44:43"
  condition:
    hash.sha256(0, filesize) == "4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7"
}
```

### Sample 95: `8eb0a58ad63431e7`

| Field | Value |
|---|---|
| SHA-256 | `8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc` |
| Family label | `unknown` |
| File name | `8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc.exe` |
| File type | `exe` |
| First seen | `2027-01-01 03:43:07` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `744af0d313abb39b9b8beaa44be48403` |
| SHA-1 | `64581d7b7d170c16c62343113e100cd0fbb4f557` |
| SHA-256 | `8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc` |
| SHA3-384 | `e43f737d5181c211249a07a6ccacaee507542c8273950759d374fd9e1bac9060a08f089df75e5657590651a36229f2d1` |
| TLSH | `T15484808063E98E48F5FFAB7578B112054972FDAFA931D20D0D80109E19B1BA4EC64FB7` |
| SSDEEP | `6144:93l1lTvGMuwqbVS7BWjo1trtnPS10+wp9s59hUhm1Hv4pS0Wn6mLacAu/:jXuMuwU8JP50Uhm1Hv4pon6mL2a` |
| ICON-DHASH | `59b89a9aa4a2e264` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_8eb0a58a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc"
    family = "unknown"
    file_name = "8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc.exe"
    file_type = "exe"
    first_seen = "2027-01-01 03:43:07"
  condition:
    hash.sha256(0, filesize) == "8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc"
}
```

### Sample 96: `1b56630edd93b39f`

| Field | Value |
|---|---|
| SHA-256 | `1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0` |
| Family label | `unknown` |
| File name | `1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0.apk` |
| File type | `apk` |
| First seen | `2027-01-01 03:43:01` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `65dfccde449520a6ff9963d223d8aa2a` |
| SHA-1 | `d6ccc8ef5dfd77a69cb985abaa0e547ad0e9635f` |
| SHA-256 | `1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0` |
| SHA3-384 | `75b36ac7cc28c9312c6d89f25498fd2eda96569c1b9033292a34932e02dcae65c17f88a9d3a4c576a446796d59e7eef1` |
| TLSH | `T1261733E9BF51585ACBB70A3BD793FBB33450582E5E1272057B6D02488F2081F6E247E9` |
| SSDEEP | `393216:CmDBoTIrkO0pn6KY31WXyjw5zFlUisgZzsce8OQVe0oJemonno2E6:tD2TIoOu6KY3o9xUfgB5mf0fh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_1b56630e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0"
    family = "unknown"
    file_name = "1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:43:01"
  condition:
    hash.sha256(0, filesize) == "1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0"
}
```

### Sample 97: `6ea93f49cb1393ff`

| Field | Value |
|---|---|
| SHA-256 | `6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27` |
| Family label | `unknown` |
| File name | `6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27.apk` |
| File type | `apk` |
| First seen | `2027-01-01 03:40:50` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddd1b6981823a4245d7b135044d25d8d` |
| SHA-1 | `021740dcc9ad72dddcfa26fad50f24b8dd6dc235` |
| SHA-256 | `6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27` |
| SHA3-384 | `9d4dd1bc404fc5d4f541c7a780ace997cbac4c1c5489f05b11eee7f18744ba23d15d4257bc9892fc29d01026cc2c2d71` |
| TLSH | `T126D61252FF49483AD8B65474571A523076266D988BD193C7AA04B32C7CF7AD88F3EBC0` |
| SSDEEP | `393216:/DFDKqKYEcm0g2gMjo+jJ2Pw1iIhji/IyQDo:1K5cm0gKo+ltjoIyQDo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_6ea93f49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27"
    family = "unknown"
    file_name = "6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:40:50"
  condition:
    hash.sha256(0, filesize) == "6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27"
}
```

### Sample 98: `fcca80b5ef10da23`

| Field | Value |
|---|---|
| SHA-256 | `fcca80b5ef10da23f09a47e4d1c950330632a4f20488536d632c6f6dafebabfe` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-01 03:35:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ebeac70bb63c535803286895ecf650e0` |
| SHA-1 | `e3efba6a3933bdf95dacd29593ca71a8417e11fb` |
| SHA-256 | `fcca80b5ef10da23f09a47e4d1c950330632a4f20488536d632c6f6dafebabfe` |
| SHA3-384 | `6232fae63dac68536dad1df3de00b80ed4055cde6e6be4f311251fb24f8ca111fa69f3a50c5cd1946917088ce0bab0f7` |
| TLSH | `T10A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS+:SDjxB4m5n8XlaPWi+d+a4TjxQP44` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_098_fcca80b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fcca80b5ef10da23f09a47e4d1c950330632a4f20488536d632c6f6dafebabfe"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-01 03:35:07"
  condition:
    hash.sha256(0, filesize) == "fcca80b5ef10da23f09a47e4d1c950330632a4f20488536d632c6f6dafebabfe"
}
```

### Sample 99: `1d3eceebf113f859`

| Field | Value |
|---|---|
| SHA-256 | `1d3eceebf113f859938452e478b1f06d36c54fcdae88bdb17d4bca9adab0c686` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-01 03:34:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `31be5f6660825edb763113f0fbae1dff` |
| SHA-1 | `cefc2cb53200b0126caa225aa9889232b0349e9a` |
| SHA-256 | `1d3eceebf113f859938452e478b1f06d36c54fcdae88bdb17d4bca9adab0c686` |
| SHA3-384 | `7f1358330766cb6002191f403116121d6dd1f2352f0e8e74bce7f39d560155a80353493d65326fb589101292a646286b` |
| TLSH | `T15C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSZ:SDjxB4m5n8XlaPWi+d+a4TjxQP4f` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_099_1d3eceeb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d3eceebf113f859938452e478b1f06d36c54fcdae88bdb17d4bca9adab0c686"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-01 03:34:05"
  condition:
    hash.sha256(0, filesize) == "1d3eceebf113f859938452e478b1f06d36c54fcdae88bdb17d4bca9adab0c686"
}
```

### Sample 100: `19ba40135c269172`

| Field | Value |
|---|---|
| SHA-256 | `19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485` |
| Family label | `unknown` |
| File name | `19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485.bin` |
| File type | `elf` |
| First seen | `2027-01-01 03:32:16` |
| Reporter | `ccups101` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5cf50984de30ab9896b57418b9e55e8a` |
| SHA-1 | `9de9036d68d410fcdc68a19392ed6d93ed06d219` |
| SHA-256 | `19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485` |
| SHA3-384 | `0446637beb04ff30ab88ca58443119459a1a3ec5c130de49440c3cdc789b9ed97310270c528a5980cc4e55b4f0626c76` |
| TLSH | `T11272241FE3A1CD3FC4E8633989DB427062B1A8B0AB7213131E14D5771D933589D79E56` |
| TELFHASH | `t160a00245f3352d5492d17511b89597f14003991be4dc5b255fda44d0480532b2515c2c` |
| SSDEEP | `192:RA85JNZwn0kc0sE8UMkc0avE3GFSHhdeP4JdeXei:zJNZE0kc0sE8UMkc0avEgSHhdAAG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_19ba4013
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485"
    family = "unknown"
    file_name = "19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485.bin"
    file_type = "elf"
    first_seen = "2027-01-01 03:32:16"
  condition:
    hash.sha256(0, filesize) == "19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485"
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
 * Generated: 2027-01-01T07:13:19.490932+00:00
 */

rule MalwareBazaar_unknown_001_45ffb72a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a"
    family = "unknown"
    file_name = "45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a.apk"
    file_type = "apk"
    first_seen = "2027-01-01 07:00:03"
  condition:
    hash.sha256(0, filesize) == "45ffb72a6d99b81409fb51f39a2b110975a4a64b3a1234dd8560163e34198d5a"
}

rule MalwareBazaar_Mirai_002_a96afc42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b"
    family = "Mirai"
    file_name = "a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b"
    file_type = "elf"
    first_seen = "2027-01-01 06:56:36"
  condition:
    hash.sha256(0, filesize) == "a96afc42f10a830a05ba98da6692ed04bea58794eb8eb1f33e3ce90d85c2b58b"
}

rule MalwareBazaar_Mirai_003_9062de9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e"
    family = "Mirai"
    file_name = "9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e"
    file_type = "elf"
    first_seen = "2027-01-01 06:56:06"
  condition:
    hash.sha256(0, filesize) == "9062de9c1f5b135525d16db27b6863516be0b3a4edfb4dd62d156d96a96d0b5e"
}

rule MalwareBazaar_unknown_004_abb52962
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01"
    family = "unknown"
    file_name = "abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01.bin"
    file_type = "exe"
    first_seen = "2027-01-01 06:48:26"
  condition:
    hash.sha256(0, filesize) == "abb529625b3441521d3e06c10e49f6ff3a01461c404ca3859321b31e94334b01"
}

rule MalwareBazaar_WannaCry_005_39bd2677
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838"
    family = "WannaCry"
    file_name = "39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838"
    file_type = "dll"
    first_seen = "2027-01-01 06:41:15"
  condition:
    hash.sha256(0, filesize) == "39bd267783fcf409b06ed6a459c7b4bdbae18d91ddd2836b7d81636adea83838"
}

rule MalwareBazaar_Mirai_006_332afa87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "332afa87382566a3955db81279026ca8c4a9246ae1b94dbe6f27804b369242e1"
    family = "Mirai"
    file_name = "phantom.arm"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:33"
  condition:
    hash.sha256(0, filesize) == "332afa87382566a3955db81279026ca8c4a9246ae1b94dbe6f27804b369242e1"
}

rule MalwareBazaar_Mirai_007_8e838599
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e8385990b5d77c9abe8940551626dcb6be1b3383c4d3e995a6effc406bd3a45"
    family = "Mirai"
    file_name = "phantom.arm5"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:29"
  condition:
    hash.sha256(0, filesize) == "8e8385990b5d77c9abe8940551626dcb6be1b3383c4d3e995a6effc406bd3a45"
}

rule MalwareBazaar_Mirai_008_c7c923d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7c923d361491fb21c25f908c68a397af9e0d44983035ed90919946b1f58a6d7"
    family = "Mirai"
    file_name = "phantom.mpsl"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:24"
  condition:
    hash.sha256(0, filesize) == "c7c923d361491fb21c25f908c68a397af9e0d44983035ed90919946b1f58a6d7"
}

rule MalwareBazaar_Mirai_009_f083e07c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f"
    family = "Mirai"
    file_name = "phantom.arm"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:11"
  condition:
    hash.sha256(0, filesize) == "f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f"
}

rule MalwareBazaar_Mirai_010_1f1ea762
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca"
    family = "Mirai"
    file_name = "phantom.arm5"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:08"
  condition:
    hash.sha256(0, filesize) == "1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca"
}

rule MalwareBazaar_Mirai_011_25afcaac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174"
    family = "Mirai"
    file_name = "phantom.mips"
    file_type = "elf"
    first_seen = "2027-01-01 06:40:05"
  condition:
    hash.sha256(0, filesize) == "25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174"
}

rule MalwareBazaar_Mirai_012_bdf8ca33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdf8ca339a201fc9734cf217f740b08eb0d124bc1e59600df9226a4b74494cb7"
    family = "Mirai"
    file_name = "phantom.arm7"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:27"
  condition:
    hash.sha256(0, filesize) == "bdf8ca339a201fc9734cf217f740b08eb0d124bc1e59600df9226a4b74494cb7"
}

rule MalwareBazaar_Mirai_013_e6bd7737
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6bd773715307f88cfb612a011919974f1d1eb623e3f15e4bece690d095a8822"
    family = "Mirai"
    file_name = "phantom.arm6"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:23"
  condition:
    hash.sha256(0, filesize) == "e6bd773715307f88cfb612a011919974f1d1eb623e3f15e4bece690d095a8822"
}

rule MalwareBazaar_Mirai_014_82b9f007
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814"
    family = "Mirai"
    file_name = "phantom.spc"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:18"
  condition:
    hash.sha256(0, filesize) == "82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814"
}

rule MalwareBazaar_Mirai_015_c3138e2e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0"
    family = "Mirai"
    file_name = "phantom.mpsl"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:15"
  condition:
    hash.sha256(0, filesize) == "c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0"
}

rule MalwareBazaar_Mirai_016_8dc3e5e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3"
    family = "Mirai"
    file_name = "phantom.m68k"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:13"
  condition:
    hash.sha256(0, filesize) == "8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3"
}

rule MalwareBazaar_Mirai_017_a99714d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49"
    family = "Mirai"
    file_name = "phantom.arm7"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:10"
  condition:
    hash.sha256(0, filesize) == "a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49"
}

rule MalwareBazaar_Mirai_018_16522647
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e"
    family = "Mirai"
    file_name = "phantom.sh4"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:08"
  condition:
    hash.sha256(0, filesize) == "16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e"
}

rule MalwareBazaar_Mirai_019_5ad5bf35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c"
    family = "Mirai"
    file_name = "phantom.arm6"
    file_type = "elf"
    first_seen = "2027-01-01 06:39:06"
  condition:
    hash.sha256(0, filesize) == "5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c"
}

rule MalwareBazaar_unknown_020_cc69a30c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7"
    family = "unknown"
    file_name = "cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:37:19"
  condition:
    hash.sha256(0, filesize) == "cc69a30cec7ced8ebc48e70cec2a9c4ca167d70be759905db012d6a4f1f992b7"
}

rule MalwareBazaar_unknown_021_b199be9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f"
    family = "unknown"
    file_name = "b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:36:31"
  condition:
    hash.sha256(0, filesize) == "b199be9eb438c06b7fd293a60c7f3f242979a7c1a84bfc481a28b4fe33f9802f"
}

rule MalwareBazaar_unknown_022_5cfbb88f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1"
    family = "unknown"
    file_name = "5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:36:05"
  condition:
    hash.sha256(0, filesize) == "5cfbb88fb5faa9e6f7d76785a89316e643e4b3361cbef1cbee942314bc8d58f1"
}

rule MalwareBazaar_unknown_023_5294c85c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3"
    family = "unknown"
    file_name = "5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:35:38"
  condition:
    hash.sha256(0, filesize) == "5294c85cf71d9341f0c260aff7055a2a4c610bfb438354982550d3c9b35426c3"
}

rule MalwareBazaar_unknown_024_e4ee839d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4ee839d0353c36644c402d30b034a0e92bafd0982e1437ab3b8f4cc1e110cb7"
    family = "unknown"
    file_name = "e4ee839d0353c366.bin"
    file_type = "macho"
    first_seen = "2027-01-01 06:25:25"
  condition:
    hash.sha256(0, filesize) == "e4ee839d0353c36644c402d30b034a0e92bafd0982e1437ab3b8f4cc1e110cb7"
}

rule MalwareBazaar_unknown_025_17948f60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17948f606142e048e5c0f721f4aa53732d3da786e35bf13b0c748702d1407640"
    family = "unknown"
    file_name = "17948f606142e048.bin"
    file_type = "elf"
    first_seen = "2027-01-01 06:25:19"
  condition:
    hash.sha256(0, filesize) == "17948f606142e048e5c0f721f4aa53732d3da786e35bf13b0c748702d1407640"
}

rule MalwareBazaar_unknown_026_43ce8e31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43ce8e312b76d28b8548953503e0c9ed275fc3385539e8a2031c27e242d7903e"
    family = "unknown"
    file_name = "8dc3e5e1d5f387c5108500b073679fb5265d5423ef9b74c75b429cf558e194c3.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:56"
  condition:
    hash.sha256(0, filesize) == "43ce8e312b76d28b8548953503e0c9ed275fc3385539e8a2031c27e242d7903e"
}

rule MalwareBazaar_unknown_027_fa3e1c64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa3e1c6433d92c97af84c3942965cfffde73ae1278710e3a4ba10f2ebb121124"
    family = "unknown"
    file_name = "f083e07c6c45325aad95f0f37a65d30ab438597009ad025537b956b36396a54f.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:53"
  condition:
    hash.sha256(0, filesize) == "fa3e1c6433d92c97af84c3942965cfffde73ae1278710e3a4ba10f2ebb121124"
}

rule MalwareBazaar_unknown_028_17f2c9df
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17f2c9df6638f361f64c3a6a9d71f77c74d745eb9ec3b6a4d191920ec6f00e24"
    family = "unknown"
    file_name = "25afcaac03a0d95de8db8be4bcb6acc072f594f1e9421f2b4ce74458d3e89174.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:50"
  condition:
    hash.sha256(0, filesize) == "17f2c9df6638f361f64c3a6a9d71f77c74d745eb9ec3b6a4d191920ec6f00e24"
}

rule MalwareBazaar_unknown_029_bcc82d03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcc82d03c5ca6bd3df1a05062fa8a0ab5a6b07892708e26ba7f819d09c7e835a"
    family = "unknown"
    file_name = "82b9f007a38e67bd7a67d2fd8e81a62339d7642e250d58a002991554927e0814.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:15:47"
  condition:
    hash.sha256(0, filesize) == "bcc82d03c5ca6bd3df1a05062fa8a0ab5a6b07892708e26ba7f819d09c7e835a"
}

rule MalwareBazaar_unknown_030_8a2a7c24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971"
    family = "unknown"
    file_name = "8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971"
    file_type = "sh"
    first_seen = "2027-01-01 06:15:43"
  condition:
    hash.sha256(0, filesize) == "8a2a7c24639edb7b957a948bfb50235d7b9f4f0fbcf8199f8c14d95906665971"
}

rule MalwareBazaar_unknown_031_3db7b4cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31"
    family = "unknown"
    file_name = "3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:14:44"
  condition:
    hash.sha256(0, filesize) == "3db7b4cdcb5d3d8cdf03835547ad0d29e55408f296ce651274ade9163987cf31"
}

rule MalwareBazaar_unknown_032_1da0a380
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125"
    family = "unknown"
    file_name = "1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:14:12"
  condition:
    hash.sha256(0, filesize) == "1da0a3809f4a394fca2fb2023a8c988f6a18460a421af73a0bab272089302125"
}

rule MalwareBazaar_unknown_033_7b3f5970
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b3f59700b4aea623c1c33c7b97ef11a5e3eb4f362ac1314e8e71362dbce1fd3"
    family = "unknown"
    file_name = "c3138e2e86cd330f7d74ec67f4473ff34ddf8041b12e1052a1ef21ab21e4b0a0.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:11"
  condition:
    hash.sha256(0, filesize) == "7b3f59700b4aea623c1c33c7b97ef11a5e3eb4f362ac1314e8e71362dbce1fd3"
}

rule MalwareBazaar_unknown_034_5f264478
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f264478636a5af030e7a242b18081a263b70a7271c9a576bb1357d784f45bdf"
    family = "unknown"
    file_name = "a99714d45210152d25343d32a55bd61cda394ffacd50762644c87d8d5c8aee49.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:08"
  condition:
    hash.sha256(0, filesize) == "5f264478636a5af030e7a242b18081a263b70a7271c9a576bb1357d784f45bdf"
}

rule MalwareBazaar_unknown_035_ee0e4e78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee0e4e78e3ca5085ac96e092f474aec3cc585150f6ed100db08f11569ba1eb69"
    family = "unknown"
    file_name = "1f1ea762e0f81a074b8c6acc683bc9c966fd53259c5b69274d2316eb08a68aca.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:04"
  condition:
    hash.sha256(0, filesize) == "ee0e4e78e3ca5085ac96e092f474aec3cc585150f6ed100db08f11569ba1eb69"
}

rule MalwareBazaar_unknown_036_9b0c52b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b0c52b64129433a7e56ce699135fac93816310e27d59e0581ac7480cba8dd04"
    family = "unknown"
    file_name = "16522647741c73b7d27b8fa3f95f1731a453eb81b0e5a3289f95c663d04b280e.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:14:01"
  condition:
    hash.sha256(0, filesize) == "9b0c52b64129433a7e56ce699135fac93816310e27d59e0581ac7480cba8dd04"
}

rule MalwareBazaar_unknown_037_14cdd370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14cdd370fbc7eeb544faf147a2773f1f71d663708c017b18fbbb7784a6f1a284"
    family = "unknown"
    file_name = "5ad5bf35b0b18a80d0a97e8604c1d8b7f57a7d63375f5ed11a390fafad8b780c.zip"
    file_type = "zip"
    first_seen = "2027-01-01 06:13:58"
  condition:
    hash.sha256(0, filesize) == "14cdd370fbc7eeb544faf147a2773f1f71d663708c017b18fbbb7784a6f1a284"
}

rule MalwareBazaar_unknown_038_6652ad5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6"
    family = "unknown"
    file_name = "6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:02:01"
  condition:
    hash.sha256(0, filesize) == "6652ad5f5ac74d8637877cf155fafc5417924e7b9b28b3f5a7e0e60e6746c1e6"
}

rule MalwareBazaar_unknown_039_4a60760b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c"
    family = "unknown"
    file_name = "4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c.apk"
    file_type = "apk"
    first_seen = "2027-01-01 06:01:35"
  condition:
    hash.sha256(0, filesize) == "4a60760b50af22bceb48ad540a96a7268514a01f2a8fc4e9a07729713100c98c"
}

rule MalwareBazaar_Mirai_040_247ea147
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "247ea147ab9f301a350fca16da068492a5d0c76e29a0c320f7c65ff9289eba55"
    family = "Mirai"
    file_name = "phantom.x86"
    file_type = "elf"
    first_seen = "2027-01-01 05:53:05"
  condition:
    hash.sha256(0, filesize) == "247ea147ab9f301a350fca16da068492a5d0c76e29a0c320f7c65ff9289eba55"
}

rule MalwareBazaar_Mirai_041_eaef68ef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad"
    family = "Mirai"
    file_name = "eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad"
    file_type = "elf"
    first_seen = "2027-01-01 05:52:27"
  condition:
    hash.sha256(0, filesize) == "eaef68efd117cc6fc465b780ef69c32c392632b74489dc518056c8d5048974ad"
}

rule MalwareBazaar_Mirai_042_28690888
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31"
    family = "Mirai"
    file_name = "286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31"
    file_type = "elf"
    first_seen = "2027-01-01 05:51:56"
  condition:
    hash.sha256(0, filesize) == "286908886f71db1f3c47dda949190ee1270270eb9065de57c3be7b8617457e31"
}

rule MalwareBazaar_Mirai_043_0f406dc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc"
    family = "Mirai"
    file_name = "0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc"
    file_type = "elf"
    first_seen = "2027-01-01 05:51:33"
  condition:
    hash.sha256(0, filesize) == "0f406dc5bbad4a8f65fe00cf8d33d3c133027e97281f5a064b10e6ce50c786cc"
}

rule MalwareBazaar_unknown_044_f3352fdf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1"
    family = "unknown"
    file_name = "f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:50:31"
  condition:
    hash.sha256(0, filesize) == "f3352fdf1ce82869d99acda75a373cf6990d006645da3f1edb491326e5c47ef1"
}

rule MalwareBazaar_unknown_045_77610308
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4"
    family = "unknown"
    file_name = "77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4.bin"
    file_type = "exe"
    first_seen = "2027-01-01 05:47:17"
  condition:
    hash.sha256(0, filesize) == "77610308e1c558f00460da8007e2440fabe1918eea577e53cb305e0d216feea4"
}

rule MalwareBazaar_unknown_046_03937f0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1"
    family = "unknown"
    file_name = "03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1.bin"
    file_type = "elf"
    first_seen = "2027-01-01 05:32:33"
  condition:
    hash.sha256(0, filesize) == "03937f0b6926c269679179b5cd667b2a35423dfd5fb75ab513083a22c93e25f1"
}

rule MalwareBazaar_unknown_047_e326b8f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420"
    family = "unknown"
    file_name = "e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:29:18"
  condition:
    hash.sha256(0, filesize) == "e326b8f3b0a11d49a3244dac011499ebc7e2bad5ed2e3c68d278ec7a7235a420"
}

rule MalwareBazaar_unknown_048_a5564024
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2"
    family = "unknown"
    file_name = "a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:28:12"
  condition:
    hash.sha256(0, filesize) == "a5564024d0c2cb3745f27a77734d3d4dd16fa5eaa35d24d733058d93928dfab2"
}

rule MalwareBazaar_unknown_049_4b628553
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b628553d1a7a4674cea17d047a0a59dcf28a71bce43bfef9d5d35fb1fbd7a47"
    family = "unknown"
    file_name = "macho_4b628553d1a7.bin"
    file_type = "macho"
    first_seen = "2027-01-01 05:28:11"
  condition:
    hash.sha256(0, filesize) == "4b628553d1a7a4674cea17d047a0a59dcf28a71bce43bfef9d5d35fb1fbd7a47"
}

rule MalwareBazaar_unknown_050_930a356f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f"
    family = "unknown"
    file_name = "930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:27:29"
  condition:
    hash.sha256(0, filesize) == "930a356f904286e1963459a7f63ab8ba82128d464b4f9db5ff557a748e40d39f"
}

rule MalwareBazaar_unknown_051_e241d11a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e241d11a53c2503ac133b62f12b33e8163b867d935144081512e6471aa727ad8"
    family = "unknown"
    file_name = "e241d11a53c2503a.bin"
    file_type = "exe"
    first_seen = "2027-01-01 05:24:38"
  condition:
    hash.sha256(0, filesize) == "e241d11a53c2503ac133b62f12b33e8163b867d935144081512e6471aa727ad8"
}

rule MalwareBazaar_Mirai_052_377fdd5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb"
    family = "Mirai"
    file_name = "377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb"
    file_type = "elf"
    first_seen = "2027-01-01 05:20:46"
  condition:
    hash.sha256(0, filesize) == "377fdd5b3cdfbda5ad5646d8dfc2285bdfcec8a2e7338fde3fece91db78553cb"
}

rule MalwareBazaar_unknown_053_f0e6cefb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f"
    family = "unknown"
    file_name = "f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:15:34"
  condition:
    hash.sha256(0, filesize) == "f0e6cefb173229e4abee7c46c538f8d010e5208ae731028fd8b7c08141be1a0f"
}

rule MalwareBazaar_WannaCry_054_06e562ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c"
    family = "WannaCry"
    file_name = "06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c"
    file_type = "exe"
    first_seen = "2027-01-01 05:15:06"
  condition:
    hash.sha256(0, filesize) == "06e562ffd45bd90c44dd6d25bd19bf76d1c183b34b5e503f3947869e5dd3561c"
}

rule MalwareBazaar_unknown_055_8b3adede
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d"
    family = "unknown"
    file_name = "8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d.apk"
    file_type = "apk"
    first_seen = "2027-01-01 05:15:05"
  condition:
    hash.sha256(0, filesize) == "8b3adede5d1a18760d9eb50e3b93c459724177245c0c371f8bd9f398c996806d"
}

rule MalwareBazaar_unknown_056_a9bd119f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654"
    family = "unknown"
    file_name = "a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654"
    file_type = "elf"
    first_seen = "2027-01-01 04:59:14"
  condition:
    hash.sha256(0, filesize) == "a9bd119f86bf5fa3b246d88798212605c6054c3af36f8920a74ed058383c1654"
}

rule MalwareBazaar_Mirai_057_05452a4b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014"
    family = "Mirai"
    file_name = "05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014"
    file_type = "elf"
    first_seen = "2027-01-01 04:51:39"
  condition:
    hash.sha256(0, filesize) == "05452a4b20c2880886be564d2a9dba75fd2a41371a5231641f1fbff4bad20014"
}

rule MalwareBazaar_unknown_058_cecf05f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cecf05f6ec57a51a34133fb7e7a4294045f0cff576b4df2ca33ad673d965b3e2"
    family = "unknown"
    file_name = "macho_cecf05f6ec57.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:51:36"
  condition:
    hash.sha256(0, filesize) == "cecf05f6ec57a51a34133fb7e7a4294045f0cff576b4df2ca33ad673d965b3e2"
}

rule MalwareBazaar_unknown_059_2d8040f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7"
    family = "unknown"
    file_name = "2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:46:11"
  condition:
    hash.sha256(0, filesize) == "2d8040f4e00012fe1eba604f3843026e3357ed46abaf467fa4d12213adcbb5e7"
}

rule MalwareBazaar_unknown_060_a4121456
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4"
    family = "unknown"
    file_name = "a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:43:56"
  condition:
    hash.sha256(0, filesize) == "a41214560523fa73546edc3a35dab8a38118280bdff63c8afc0294fe285465a4"
}

rule MalwareBazaar_njrat_061_8d85a3ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d85a3cefeac2207d240b3d645641fa60de8a47cc0d140ad4936ba4c462d2877"
    family = "njrat"
    file_name = "1b640f154d598b2c034cab551b8ffdf1.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:35:20"
  condition:
    hash.sha256(0, filesize) == "8d85a3cefeac2207d240b3d645641fa60de8a47cc0d140ad4936ba4c462d2877"
}

rule MalwareBazaar_njrat_062_8adbeb8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8adbeb8c933062e8fcc56981a79c6d830df03a26dc6cbaec90fa786cf3161e1f"
    family = "njrat"
    file_name = "1850a8f7d8e005ce84248e8d3770ced8.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:35:15"
  condition:
    hash.sha256(0, filesize) == "8adbeb8c933062e8fcc56981a79c6d830df03a26dc6cbaec90fa786cf3161e1f"
}

rule MalwareBazaar_njrat_063_6c8b6f09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c8b6f09975318dbc9e187cbc6fa00a8019aa0db6110a6b8926b120f16033b78"
    family = "njrat"
    file_name = "074f9c119f6568613403650fa1389514.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:35:10"
  condition:
    hash.sha256(0, filesize) == "6c8b6f09975318dbc9e187cbc6fa00a8019aa0db6110a6b8926b120f16033b78"
}

rule MalwareBazaar_unknown_064_ec76ee85
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003"
    family = "unknown"
    file_name = "ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:32:56"
  condition:
    hash.sha256(0, filesize) == "ec76ee85ef24c6e7b4612c8e6dcb2790797b91093fb25d4a4e34290f7f876003"
}

rule MalwareBazaar_unknown_065_62e6f262
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af"
    family = "unknown"
    file_name = "62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:32:29"
  condition:
    hash.sha256(0, filesize) == "62e6f26240dfca405c62f1a0de2017744841456873d17d9ecd3b8fe4454019af"
}

rule MalwareBazaar_unknown_066_b8039789
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27"
    family = "unknown"
    file_name = "b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:32:06"
  condition:
    hash.sha256(0, filesize) == "b80397891e9e939a658886174c275e39145746ecf2b2dcd25eacccfc04b26c27"
}

rule MalwareBazaar_SNOWLIGHT_067_05c15125
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05c15125ee67fe733e63316597c28a008106ff03286dc793a2f0a45ec6041aa3"
    family = "SNOWLIGHT"
    file_name = "05c15125ee67fe73.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:23:52"
  condition:
    hash.sha256(0, filesize) == "05c15125ee67fe733e63316597c28a008106ff03286dc793a2f0a45ec6041aa3"
}

rule MalwareBazaar_SNOWLIGHT_068_9c8513f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c8513f616cf951ebb438e2ecf4a62eb272c5aebc318fbb93ac1b20c13635b3c"
    family = "SNOWLIGHT"
    file_name = "9c8513f616cf951e.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:23:42"
  condition:
    hash.sha256(0, filesize) == "9c8513f616cf951ebb438e2ecf4a62eb272c5aebc318fbb93ac1b20c13635b3c"
}

rule MalwareBazaar_unknown_069_3d03ff90
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d03ff90ff6c905506adfa60f0afdf1b6f09f04a26797d53e025cd814e3af4ab"
    family = "unknown"
    file_name = "3d03ff90ff6c9055.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:23:35"
  condition:
    hash.sha256(0, filesize) == "3d03ff90ff6c905506adfa60f0afdf1b6f09f04a26797d53e025cd814e3af4ab"
}

rule MalwareBazaar_RevStealer_070_2df3a4dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2df3a4dd4a93ae1fa728aaaee8c162ceaae1ce3bdabfb95f7903573261002bda"
    family = "RevStealer"
    file_name = "2df3a4dd4a93ae1f.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:23:26"
  condition:
    hash.sha256(0, filesize) == "2df3a4dd4a93ae1fa728aaaee8c162ceaae1ce3bdabfb95f7903573261002bda"
}

rule MalwareBazaar_Mirai_071_bb4329e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f"
    family = "Mirai"
    file_name = "bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f"
    file_type = "elf"
    first_seen = "2027-01-01 04:20:40"
  condition:
    hash.sha256(0, filesize) == "bb4329e482cd79555dd45a8e5cd46c38688406a12c5eb237d97f09225715a08f"
}

rule MalwareBazaar_unknown_072_11ca7b13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521"
    family = "unknown"
    file_name = "11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:19:53"
  condition:
    hash.sha256(0, filesize) == "11ca7b134058c61f8918a6131689caec0412912ee721578a6d1ebe9703945521"
}

rule MalwareBazaar_Mirai_073_8561ed89
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488"
    family = "Mirai"
    file_name = "8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488"
    file_type = "elf"
    first_seen = "2027-01-01 04:19:47"
  condition:
    hash.sha256(0, filesize) == "8561ed894189b53335e51146ced21a02a1387b740aea205d00035ca07bc9c488"
}

rule MalwareBazaar_unknown_074_860d45da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8"
    family = "unknown"
    file_name = "860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:19:01"
  condition:
    hash.sha256(0, filesize) == "860d45da457c1a19064a1d03bcc4f6faafa5836d9767494eb5cbaa3a4a0e29f8"
}

rule MalwareBazaar_unknown_075_0a053106
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148"
    family = "unknown"
    file_name = "0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:18:33"
  condition:
    hash.sha256(0, filesize) == "0a053106ae9a2df41ce7e4a604a8b0ef9ed1118b2a714585029bd1efe98bf148"
}

rule MalwareBazaar_Mirai_076_0028e6d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76"
    family = "Mirai"
    file_name = "0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76"
    file_type = "elf"
    first_seen = "2027-01-01 04:18:23"
  condition:
    hash.sha256(0, filesize) == "0028e6d17776ea23b06563f8304d35746e8f368246d2a0008902f6c7d079ac76"
}

rule MalwareBazaar_unknown_077_b1ca0a24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c"
    family = "unknown"
    file_name = "b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:18:04"
  condition:
    hash.sha256(0, filesize) == "b1ca0a245214c771296482e579d7577f490c5d800824a603de811469638e732c"
}

rule MalwareBazaar_unknown_078_a2588efd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1"
    family = "unknown"
    file_name = "a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:17:26"
  condition:
    hash.sha256(0, filesize) == "a2588efd3e4a987e42c230b875342057d0e5e8423d7e432277026bbbe959bbe1"
}

rule MalwareBazaar_unknown_079_15c7ab3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4"
    family = "unknown"
    file_name = "15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:15:50"
  condition:
    hash.sha256(0, filesize) == "15c7ab3d61c47d162dbcd37cee781b1f8a68ffb12fecf2d38062776a25ef14b4"
}

rule MalwareBazaar_unknown_080_5e68a515
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05"
    family = "unknown"
    file_name = "5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05.bin"
    file_type = "exe"
    first_seen = "2027-01-01 04:15:40"
  condition:
    hash.sha256(0, filesize) == "5e68a515defe04cf4ae0d2fa7e67ae75ee1e5ee85d6518b10ffcf4d1effa7e05"
}

rule MalwareBazaar_Mirai_081_24540653
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "245406538d850646b766d7537828350bb34ab9f428419d43d4b16f01de5d317f"
    family = "Mirai"
    file_name = "phantom.x86"
    file_type = "elf"
    first_seen = "2027-01-01 04:09:05"
  condition:
    hash.sha256(0, filesize) == "245406538d850646b766d7537828350bb34ab9f428419d43d4b16f01de5d317f"
}

rule MalwareBazaar_unknown_082_08fb846e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08fb846ede1b1b4c1ef833ab11974cdc0de6777b21ed046fa556688c09f2bb40"
    family = "unknown"
    file_name = "macho_08fb846ede1b.bin"
    file_type = "macho"
    first_seen = "2027-01-01 04:08:23"
  condition:
    hash.sha256(0, filesize) == "08fb846ede1b1b4c1ef833ab11974cdc0de6777b21ed046fa556688c09f2bb40"
}

rule MalwareBazaar_unknown_083_0ab3312f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de"
    family = "unknown"
    file_name = "0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:04:30"
  condition:
    hash.sha256(0, filesize) == "0ab3312fe1a127fad58a864e35ed4f7301e30a64685eedee0eb5d366294f34de"
}

rule MalwareBazaar_unknown_084_f97f141f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4"
    family = "unknown"
    file_name = "f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:03:43"
  condition:
    hash.sha256(0, filesize) == "f97f141fe0e0fd2f312e411562af463aed07928aa9409a1da21afd134ca1faf4"
}

rule MalwareBazaar_unknown_085_9851f597
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480"
    family = "unknown"
    file_name = "9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:03:09"
  condition:
    hash.sha256(0, filesize) == "9851f597f9fa69e27aba89b781fb21d955f33dd81694c8dcdc0b1e8f110fb480"
}

rule MalwareBazaar_unknown_086_b08163aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134"
    family = "unknown"
    file_name = "b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:02:17"
  condition:
    hash.sha256(0, filesize) == "b08163aa0cffa0cf3dac2798501ef728c7cd4e66f3f6a08e9022f12dad278134"
}

rule MalwareBazaar_Stop_087_82918aa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82918aa48ba80b5f70e51f4e7d717d1cbfb62a1f948996136aef68e81ecab71a"
    family = "Stop"
    file_name = "win.exe"
    file_type = "exe"
    first_seen = "2027-01-01 04:02:02"
  condition:
    hash.sha256(0, filesize) == "82918aa48ba80b5f70e51f4e7d717d1cbfb62a1f948996136aef68e81ecab71a"
}

rule MalwareBazaar_unknown_088_b45bb512
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec"
    family = "unknown"
    file_name = "b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec.apk"
    file_type = "apk"
    first_seen = "2027-01-01 04:01:42"
  condition:
    hash.sha256(0, filesize) == "b45bb512a74773a940087f61f7be1bfaca9cd5f816c1fc68a2cd56b735404aec"
}

rule MalwareBazaar_unknown_089_18982606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e"
    family = "unknown"
    file_name = "18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:47:26"
  condition:
    hash.sha256(0, filesize) == "18982606f3b61fda721e0487937d74ce8cb90fbd50dc49846d86fae73cfc504e"
}

rule MalwareBazaar_Mirai_090_4db35771
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929"
    family = "Mirai"
    file_name = "4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929"
    file_type = "elf"
    first_seen = "2027-01-01 03:47:25"
  condition:
    hash.sha256(0, filesize) == "4db357717452cc9990eef2aa7a5ac387e7f44e13c5921ace1dfcd5f542035929"
}

rule MalwareBazaar_Mirai_091_190d0117
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41"
    family = "Mirai"
    file_name = "190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41"
    file_type = "elf"
    first_seen = "2027-01-01 03:46:48"
  condition:
    hash.sha256(0, filesize) == "190d01172c491c6513cc759dbbc54db4f76c65842f2bc5f7fc26bd70c6aabf41"
}

rule MalwareBazaar_unknown_092_6214c063
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d"
    family = "unknown"
    file_name = "6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:46:32"
  condition:
    hash.sha256(0, filesize) == "6214c063ada533e41fc8d7df39151270e896677ef26c5d57e861ef2c84b8c89d"
}

rule MalwareBazaar_njrat_093_0a200be5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a200be5a6da2093b5be2f3582f2a7542764ab29f533293b667ef732a37f2660"
    family = "njrat"
    file_name = "81D063AD559B81174DB9FE9C0BCB0BBD.exe"
    file_type = "exe"
    first_seen = "2027-01-01 03:45:08"
  condition:
    hash.sha256(0, filesize) == "0a200be5a6da2093b5be2f3582f2a7542764ab29f533293b667ef732a37f2660"
}

rule MalwareBazaar_unknown_094_4d6f3db1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7"
    family = "unknown"
    file_name = "4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:44:43"
  condition:
    hash.sha256(0, filesize) == "4d6f3db1229c2330250d7449b8d914eadb6788407dff84c0ec0ced8dbbb5a4f7"
}

rule MalwareBazaar_unknown_095_8eb0a58a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc"
    family = "unknown"
    file_name = "8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc.exe"
    file_type = "exe"
    first_seen = "2027-01-01 03:43:07"
  condition:
    hash.sha256(0, filesize) == "8eb0a58ad63431e711563d7dbdbcbb85a99e87ede400f5a845014ced78ae49dc"
}

rule MalwareBazaar_unknown_096_1b56630e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0"
    family = "unknown"
    file_name = "1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:43:01"
  condition:
    hash.sha256(0, filesize) == "1b56630edd93b39f069b7bff27f826fd41de75cf22148beaf987f349298b8cb0"
}

rule MalwareBazaar_unknown_097_6ea93f49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27"
    family = "unknown"
    file_name = "6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27.apk"
    file_type = "apk"
    first_seen = "2027-01-01 03:40:50"
  condition:
    hash.sha256(0, filesize) == "6ea93f49cb1393ff50a05fe7cbc74679c1c154cc0d6117f3591f96eb068dde27"
}

rule MalwareBazaar_Prometei_098_fcca80b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fcca80b5ef10da23f09a47e4d1c950330632a4f20488536d632c6f6dafebabfe"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-01 03:35:07"
  condition:
    hash.sha256(0, filesize) == "fcca80b5ef10da23f09a47e4d1c950330632a4f20488536d632c6f6dafebabfe"
}

rule MalwareBazaar_Prometei_099_1d3eceeb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d3eceebf113f859938452e478b1f06d36c54fcdae88bdb17d4bca9adab0c686"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-01 03:34:05"
  condition:
    hash.sha256(0, filesize) == "1d3eceebf113f859938452e478b1f06d36c54fcdae88bdb17d4bca9adab0c686"
}

rule MalwareBazaar_unknown_100_19ba4013
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485"
    family = "unknown"
    file_name = "19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485.bin"
    file_type = "elf"
    first_seen = "2027-01-01 03:32:16"
  condition:
    hash.sha256(0, filesize) == "19ba40135c269172983cb89c1368c10379b0072ccef4a9ee32ef5e3c5baee485"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
