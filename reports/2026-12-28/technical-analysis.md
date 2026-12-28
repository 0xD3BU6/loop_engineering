# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-28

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
| Unique family labels | 7 |
| Unique file types | 8 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 78 |
| Mirai | 15 |
| ConnectWise | 3 |
| RevStealer | 1 |
| RemcosRAT | 1 |
| Prometei | 1 |
| Dakkatoni | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| apk | 69 |
| elf | 17 |
| exe | 9 |
| zip | 1 |
| js | 1 |
| macho | 1 |
| msi | 1 |
| sh | 1 |

## Per-Sample Analysis

### Sample 1: `303917d991f0a63d`

| Field | Value |
|---|---|
| SHA-256 | `303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa` |
| Family label | `unknown` |
| File name | `303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:52:17` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af256b05aa36b6a759204b86771d3b5a` |
| SHA-1 | `970de3d37649ea0c63de9a49dc1fdb5fb94a2230` |
| SHA-256 | `303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa` |
| SHA3-384 | `3ed3d3af7ad91fd5ef4979b11b4d592d3b50ea0750ca6683b997f110d38506bd0c9a59d72fc708a0c47fb10c322ab53b` |
| TLSH | `T12DA60157FB88A97AD4F6833249366320254B9C318F6792C79954323C68B76D42FC9ECC` |
| SSDEEP | `196608:w9Wex05K+yVtOSBIPYueV/XRA3hKOc4aWaDms/S:BA1t7uPnhS4taDBS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_303917d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa"
    family = "unknown"
    file_name = "303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:52:17"
  condition:
    hash.sha256(0, filesize) == "303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa"
}
```

### Sample 2: `180e2f09939e0907`

| Field | Value |
|---|---|
| SHA-256 | `180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749` |
| Family label | `unknown` |
| File name | `180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:52:01` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c70d9ac4b241411039114f57253401c` |
| SHA-1 | `2433034e56fc29258a9e796aa095056b86ba16b1` |
| SHA-256 | `180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749` |
| SHA3-384 | `47d4cbbb8a29efaf4ecce0e0f17582b5eb69d5361f2cc1f0e734a768bb9a6274bc2197fdf34cb9fc8e13c35817f5aaa7` |
| TLSH | `T1B0672357FB84A9BDF8F6C33604319765E9079C218B57A68B9C14763828B37D05F88ACC` |
| SSDEEP | `786432:AI4oLxqX6t0O/2lzKJRR7MBNA/ord+5htj:AIBkX63+OJ7AAD5P` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_180e2f09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749"
    family = "unknown"
    file_name = "180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:52:01"
  condition:
    hash.sha256(0, filesize) == "180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749"
}
```

### Sample 3: `eb29be4acbfb8de9`

| Field | Value |
|---|---|
| SHA-256 | `eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed` |
| Family label | `unknown` |
| File name | `eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:51:31` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRATNxtGenmParivahandro, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2930f9625ef393fea03572941cba69f8` |
| SHA-1 | `bbc4dd224dd07b9c8584948bcf3f4700164acfc7` |
| SHA-256 | `eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed` |
| SHA3-384 | `f5e890e7e6fbcc0686ef93fbf28feff11955ba1b7067064d8498544568ad5442f9f232551e70d69c16f743955a5dffe9` |
| TLSH | `T18EC63377C7CAD9B7F40315308C5222729A9C8AF2D5501B7F2DEE404AF2E6A6BD741A4C` |
| SSDEEP | `196608:FgrxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMI:6VPyT0kdZ41wgI2hY0o6d1RCo91VZVRX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_eb29be4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed"
    family = "unknown"
    file_name = "eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:51:31"
  condition:
    hash.sha256(0, filesize) == "eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed"
}
```

### Sample 4: `66ad763cee172705`

| Field | Value |
|---|---|
| SHA-256 | `66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4` |
| Family label | `unknown` |
| File name | `66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:51:12` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4f193ed52fc2bc9fc802cd0204b38a44` |
| SHA-1 | `521b8989ad9900d26e66faa3e8c2f9e16dd344df` |
| SHA-256 | `66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4` |
| SHA3-384 | `1daaf2f49e4b97a58f0319345d2a0292c656747b8931a5ba7406f4bd4c569d073431ce1d6ccf22ce43b841543aaada8f` |
| TLSH | `T116B61267FF88A97AF4F2833509356721E9079C358B5392879914723C68B72D41F8AECC` |
| SSDEEP | `196608:ggSRqv6tDm+WqG28Ur1dCauO5caZR+oK0bH9vpCui+IEwd9l/h9uczBWX:ggDyI9qvL2auvaZR9vRiLP7IX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_66ad763c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4"
    family = "unknown"
    file_name = "66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:51:12"
  condition:
    hash.sha256(0, filesize) == "66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4"
}
```

### Sample 5: `ce86239c7f4efa2c`

| Field | Value |
|---|---|
| SHA-256 | `ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96` |
| Family label | `unknown` |
| File name | `ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:50:57` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f4e183d646bb0bc9e130a1692fef1d7c` |
| SHA-1 | `d9112bb8a5f2dda220ca39f8caee704133e4b239` |
| SHA-256 | `ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96` |
| SHA3-384 | `901c7f0bc1bbc40fb662d24f8f4f985aae767047550e573af3d3c12d42a2532d345bc6d8e25a42318a696b18de707efc` |
| TLSH | `T13A17331B00707E82CB8B95F752ED890677622B17835BAF41762D3B350FED61E78D2268` |
| SSDEEP | `393216:Tv5W4OMHV0jJXiYWlRvKzUkIFRPwp5Kl/D0w/mwlC+zThhhjE5eJtvfEV:lO9FitizevY44Ssk9hbJi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_ce86239c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96"
    family = "unknown"
    file_name = "ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:50:57"
  condition:
    hash.sha256(0, filesize) == "ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96"
}
```

### Sample 6: `38de0816ec1a3f93`

| Field | Value |
|---|---|
| SHA-256 | `38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19` |
| Family label | `Mirai` |
| File name | `38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19` |
| File type | `elf` |
| First seen | `2026-12-28 06:43:54` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a571464c5f86421fbd4c6e08e32f19a` |
| SHA-1 | `58b4d415e99f4b01fb996378d50bbd7c49b4c5a7` |
| SHA-256 | `38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19` |
| SHA3-384 | `da26dc2f4b59c7858af6ad5c59de5e091010d8310624aa5db14b064fa45d04269ee79c02fded1ee610ad59b1fd17ff5c` |
| TLSH | `T1A644398AFD81AF25D5C5227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJV:T2s/bW+UmJqBxAuaPRhVabEDSDP99zB5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_38de0816
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19"
    family = "Mirai"
    file_name = "38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19"
    file_type = "elf"
    first_seen = "2026-12-28 06:43:54"
  condition:
    hash.sha256(0, filesize) == "38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19"
}
```

### Sample 7: `2ff1768fb2b79c30`

| Field | Value |
|---|---|
| SHA-256 | `2ff1768fb2b79c30673569ecf7e272241cd83c8dbabff1ab966d4dc4f4688444` |
| Family label | `unknown` |
| File name | `b6bad7fd455f5abbe9c71c9a67c83ea36320019d1758acbf3ecb69e496bb326a.zip` |
| File type | `zip` |
| First seen | `2026-12-28 06:41:35` |
| Reporter | `kistensteinabuse` |
| Tags | `dll, http, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be6c0b725488e2d1d8e7b7dd813a015c` |
| SHA-1 | `e7b3e777ad4027055728f2196f02a07a6296ac21` |
| SHA-256 | `2ff1768fb2b79c30673569ecf7e272241cd83c8dbabff1ab966d4dc4f4688444` |
| SHA3-384 | `581a711305efb865d43324c83adb3ff7a803481484c5ba582ba62535e15d6cfb2ed3294b5475009e43e88fc1152e5ceb` |
| TLSH | `T1B8D17D0202D2A736E0ED19B7550DF9857A2CF462125941B229DFFE0B284B201BAC29FE` |
| SSDEEP | `192:LkBgOEfA/+tlnSlpeMg7xmHY1cEtHdQje:LkBgtelplg7uYFtHdKe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_2ff1768f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ff1768fb2b79c30673569ecf7e272241cd83c8dbabff1ab966d4dc4f4688444"
    family = "unknown"
    file_name = "b6bad7fd455f5abbe9c71c9a67c83ea36320019d1758acbf3ecb69e496bb326a.zip"
    file_type = "zip"
    first_seen = "2026-12-28 06:41:35"
  condition:
    hash.sha256(0, filesize) == "2ff1768fb2b79c30673569ecf7e272241cd83c8dbabff1ab966d4dc4f4688444"
}
```

### Sample 8: `7af02bcfdc70d161`

| Field | Value |
|---|---|
| SHA-256 | `7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4` |
| Family label | `unknown` |
| File name | `7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:40:28` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5cadcffa2251437bd7949f1edca2e3f1` |
| SHA-1 | `33ad0ea9c163658c68334c547d1cffbb0980602b` |
| SHA-256 | `7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4` |
| SHA3-384 | `d287fba48ae9d4591fa9b36daa09ea9983c7b8d4a7cf2778374e735b504ef02c80f73344c4f37a62b9c6b406bfc2a418` |
| TLSH | `T18B1733728B786612DD6F377B657E1FF67C20C74D090AA725B76D1000AB63E1DA8E02B1` |
| SSDEEP | `393216:R/cc6Zi1VC0ndCDkVGOrXHJ7Q7jEHs2bM8PxVFfrvYMUHOxb1KEEN:uhE1VC0dC49cvysRoV1r7UH+w7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_7af02bcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4"
    family = "unknown"
    file_name = "7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:40:28"
  condition:
    hash.sha256(0, filesize) == "7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4"
}
```

### Sample 9: `79ea6045c6d23bc8`

| Field | Value |
|---|---|
| SHA-256 | `79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1` |
| Family label | `unknown` |
| File name | `79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:40:02` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7e2caca470ea5406b46ce717565988c9` |
| SHA-1 | `6555fa5c0a15e5a6509abe2ae814d59cc5cb9d19` |
| SHA-256 | `79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1` |
| SHA3-384 | `937e5b9cdc822d9922b62c1b3390a4f337b16897f4c156d730a281c3f7762aeff07940161317e48e365fe1d7b0523098` |
| TLSH | `T18D17330601A97641D8A740FE9CF3954055B1CD8A2A0BAB5732AE4A45CFEE46FCC8FF74` |
| SSDEEP | `393216:N0HkyclCdSJmMN1do4nMrqUGCFPwpcoBzgOwfvcJ2a2IdgLZduAIB1dPBNyFdE1:mEXgSgGbPnMrn5wOoJg1qdiGBwFS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_79ea6045
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1"
    family = "unknown"
    file_name = "79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:40:02"
  condition:
    hash.sha256(0, filesize) == "79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1"
}
```

### Sample 10: `d225243c6596ed83`

| Field | Value |
|---|---|
| SHA-256 | `d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e` |
| Family label | `unknown` |
| File name | `d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:39:42` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRATNextGenmParivahanan, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5536c402ca2c497f289bdbbddbd2df2f` |
| SHA-1 | `e5d361ade588e0175d7b052ee0e55eaddfe9a3c8` |
| SHA-256 | `d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e` |
| SHA3-384 | `150f68520a988f3c0d5ecc9fa415eb5195e83a93112fd68134f1df26fe242096d0c4af10238544fa764019ad86639983` |
| TLSH | `T1A7C63377C78AD9B7F40315308C522272AA9C4AF3D5501B7F2DEE414AF2E6A6BC741A4C` |
| SSDEEP | `196608:xQrxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMw:qVPyT0kdZ41wgI2hY0o6d1RCo91VZVRD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_d225243c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e"
    family = "unknown"
    file_name = "d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:39:42"
  condition:
    hash.sha256(0, filesize) == "d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e"
}
```

### Sample 11: `99b5ddb41dd8cbb1`

| Field | Value |
|---|---|
| SHA-256 | `99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854` |
| Family label | `unknown` |
| File name | `99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:39:24` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec6e0cf67a853b642138b0d3df86c766` |
| SHA-1 | `954e0a87edecdda5a3b9d31b17add442b88f7812` |
| SHA-256 | `99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854` |
| SHA3-384 | `950656783b7d3ea53bd832c8ea6708a946c8c17cc54150393ffb4a2e6871b5b0a1c7f00fa4776393cdfdb5c871adf4e4` |
| TLSH | `T1EF17338968AA5925FDCB96FBB9E05C43F714390B82827660791D0BF1CF600CD39BD25E` |
| SSDEEP | `393216:ioIbLEYJquz+BM+4Oaw04D7txVM5T0vHrvIjK39EH:qEXq+BMc441xK5QvmK8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_99b5ddb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854"
    family = "unknown"
    file_name = "99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:39:24"
  condition:
    hash.sha256(0, filesize) == "99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854"
}
```

### Sample 12: `2477e1bd9aa784e4`

| Field | Value |
|---|---|
| SHA-256 | `2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05` |
| Family label | `unknown` |
| File name | `2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:38:58` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9926531fdf8e2ec15a90f34a460b22b9` |
| SHA-1 | `ade1f6c7c83e52ee1698b33477dfcaed309b9ab8` |
| SHA-256 | `2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05` |
| SHA3-384 | `3a90e1d56198862622f109a3914b73164dc3a62e7d333cf9bd3966ac2c5ad353117b1425cb09e9e697ff4091bf052294` |
| TLSH | `T1DA37339C36D22B48EC8BA2BEDFF415B250AD52D327EDACC4D04997DDC40C14E648A79B` |
| SSDEEP | `393216:bz1BcUJYV3+kCEjp0TfV8ovzqGCeRX5hzk8fFYoSZ+fZLn9zgUQ3qerpPMjc+rpW:bvcz3+kCEjVy37FbSZ+fV9zpQ7pPQlbG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_2477e1bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05"
    family = "unknown"
    file_name = "2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:38:58"
  condition:
    hash.sha256(0, filesize) == "2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05"
}
```

### Sample 13: `d12135ff468396fb`

| Field | Value |
|---|---|
| SHA-256 | `d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb` |
| Family label | `unknown` |
| File name | `d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:28:17` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `713b3a2e4d30c46b5ff37b304928056f` |
| SHA-1 | `2f6aba60f3f4e62453357b57d394821775dff2b0` |
| SHA-256 | `d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb` |
| SHA3-384 | `afe1457284cb31432389beb67a8543f31d1e871542cd82513810f3849d568af1ca70d1df4b3e1f39b5e2103d063046c8` |
| TLSH | `T1B047333BAFCEC4B0F4A2923A552466A6EC11B034A33975CFBE65513925F36C72385CC9` |
| SSDEEP | `786432:v3zRMLinAXbicGT8w2xl/LpB6f6n4Zku9PlUZzm:VsqAXbXw8fUY4eski` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_d12135ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb"
    family = "unknown"
    file_name = "d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:28:17"
  condition:
    hash.sha256(0, filesize) == "d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb"
}
```

### Sample 14: `fb09808d95d492a7`

| Field | Value |
|---|---|
| SHA-256 | `fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e` |
| Family label | `unknown` |
| File name | `fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:27:44` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46d5d8b0d03e23c412041c4dadf8b45b` |
| SHA-1 | `17d82e7f848eab0fd0adda42123a0a14a9f91317` |
| SHA-256 | `fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e` |
| SHA3-384 | `586572eb285d6ad2c98e2c807a3f428b125d652a843bd6b3f8b78160da03ea188e5adfdd84824e8c4a36accb26fa51d9` |
| TLSH | `T10F57235BFB8899BAC4F383350836672569079C318F53A6C79E50327C78B36D41E89ACD` |
| SSDEEP | `393216:NKT/0ljLYDe39Dz8BF1B4R8rqU3+7hGWiex0rninD3RNi+KVHDuvdA+OHddz:NKTy4BaR8rS7sno7ZGHDw/6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_fb09808d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e"
    family = "unknown"
    file_name = "fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:27:44"
  condition:
    hash.sha256(0, filesize) == "fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e"
}
```

### Sample 15: `a0dc22da87b78726`

| Field | Value |
|---|---|
| SHA-256 | `a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0` |
| Family label | `unknown` |
| File name | `a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:27:16` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `886b92bd6f709bc0a7fbdcfb02b6ed47` |
| SHA-1 | `dceb5b3120b9b456cd590b299627750432354e6a` |
| SHA-256 | `a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0` |
| SHA3-384 | `2045b791257783282a8fe45f3c52254e97a6b7df870910140a1d8a1362dfa94a7c39e8e0d0ed26fa4d423e45334d75ff` |
| TLSH | `T127672367FF85997AF4B283361831A325E5079C218B53E2839954323C78B72D46F89EDC` |
| SSDEEP | `786432:SQlFzhCN7ofdAp4glD9jeHRdn1GRjV1hj8tXb8vQCKlW:SGhMT4ghFeHfIRjVHOXbWh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_a0dc22da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0"
    family = "unknown"
    file_name = "a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:27:16"
  condition:
    hash.sha256(0, filesize) == "a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0"
}
```

### Sample 16: `e4905c1441710107`

| Field | Value |
|---|---|
| SHA-256 | `e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2` |
| Family label | `unknown` |
| File name | `e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:26:42` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec90913afc4195249421732cc175a0a5` |
| SHA-1 | `78581d1d4f591f709da4cf73538e68d31b1d8bff` |
| SHA-256 | `e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2` |
| SHA3-384 | `a86aee9d6f0df0d30a6868f05ae30533953291550b321e330f7367c0dbe6ff7309dc5cdb14098b77d771ff0521ddd8c8` |
| TLSH | `T1FEB61267FB84997AF4F2933548356721E8478C318B63968BA914323C68F76D41F89ECC` |
| SSDEEP | `196608:/mlykgF9yi3tL0wB7ZaxNvxjGo2YFTucLKjPHmKDBfHu8J0w9BP/meso41Bi1gFe:/mNgFQytJB8vxjG+7WPGuBfHdJhEesvu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_e4905c14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2"
    family = "unknown"
    file_name = "e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:26:42"
  condition:
    hash.sha256(0, filesize) == "e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2"
}
```

### Sample 17: `ae7ed5bdddcaa108`

| Field | Value |
|---|---|
| SHA-256 | `ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93` |
| Family label | `unknown` |
| File name | `ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:26:22` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `572a674508ac5de765329fea4d4d8687` |
| SHA-1 | `24058a8325ee682271df10c392f827fbe6c3eca5` |
| SHA-256 | `ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93` |
| SHA3-384 | `262b9ae484c54c5d0427e47b5255a4333153b13a8b885f2de84dcc123bf3bfe7e435cdfdc3eb6b0f7a153ecb7e9e0843` |
| TLSH | `T14DB61257FF88A97AC4F3933608366721690B9C718F5392CB9914327C68B76D41E89ECC` |
| SSDEEP | `196608:tO957h+AN+GxC/bmKSTzj7xSLQa2++QOiZn5Fp9UlZbp5OA+:tODXCS1zjs12+/OiZn5FTm9p5J+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_ae7ed5bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93"
    family = "unknown"
    file_name = "ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:26:22"
  condition:
    hash.sha256(0, filesize) == "ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93"
}
```

### Sample 18: `3bd630ebe4eae2e4`

| Field | Value |
|---|---|
| SHA-256 | `3bd630ebe4eae2e411ee3bd46f334edb1dfe3e31dad15a22d3d7731fe67f8a41` |
| Family label | `RevStealer` |
| File name | `3bd630ebe4eae2e4.bin` |
| File type | `exe` |
| First seen | `2026-12-28 06:24:47` |
| Reporter | `Tuxxin` |
| Tags | `exe, RevStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ac7e48819738fdb611f7ef8ad37fc2a` |
| SHA-1 | `691c00c2225203c77db738f7cbedcdf1425cbdaa` |
| SHA-256 | `3bd630ebe4eae2e411ee3bd46f334edb1dfe3e31dad15a22d3d7731fe67f8a41` |
| SHA3-384 | `ec7fb6a66ab55dcba359706bedade4472a4e559dbe0746ef83fd9cc99677ce41a24e46ea45e1427f96275e55d33eb103` |
| IMPHASH | `24bf8fe2c564ab8c0ea1ab1124bd2c5b` |
| TLSH | `T1A76512AD28820476F067C7B0915230BEF33A37558F954C0A36886FE44DA7617F9F6B4A` |
| SSDEEP | `24576:bNw0htexDR49Dr03aBFyECQ22iT6K05Duf8ort70rxvWOTYrvhFFBwRMuN2t:fhYhRCDwqBsECLrz0cfjd09WOTYr5FFa` |
| ICON-DHASH | `db2daeb28689528e` |

#### Technical Assessment

- The sample is tracked as `RevStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RevStealer_018_3bd630eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bd630ebe4eae2e411ee3bd46f334edb1dfe3e31dad15a22d3d7731fe67f8a41"
    family = "RevStealer"
    file_name = "3bd630ebe4eae2e4.bin"
    file_type = "exe"
    first_seen = "2026-12-28 06:24:47"
  condition:
    hash.sha256(0, filesize) == "3bd630ebe4eae2e411ee3bd46f334edb1dfe3e31dad15a22d3d7731fe67f8a41"
}
```

### Sample 19: `39e1596fe090c3a7`

| Field | Value |
|---|---|
| SHA-256 | `39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc` |
| Family label | `unknown` |
| File name | `preketredo.exe` |
| File type | `exe` |
| First seen | `2026-12-28 06:15:50` |
| Reporter | `ghozt` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `154faaae4fdf35f41b761e989ef9be3b` |
| SHA-1 | `828747805d9bcd3936c8e5d2320c09da5bc441d3` |
| SHA-256 | `39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc` |
| SHA3-384 | `e0f2d7601a660fdcefa2b584d76da0d23c1d43f1843399dc669864684fb0c5af30385e0147c59ebc1414efc597701213` |
| IMPHASH | `66abc3caa773ada58d848facdc848c02` |
| TLSH | `T13B250267F2D585E9C42BC23BD5162946D7A17C010B20A6FB63906B1D3F37BE88E39B11` |
| SSDEEP | `24576:p/31FD8HvSULSkGyZxC5fx0rjXTZImXWuDL2Q+Ijridhupxk:p/315qVLPZsfx0r5tlJc8k` |
| ICON-DHASH | `126c9a72729a6d11` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_39e1596f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc"
    family = "unknown"
    file_name = "preketredo.exe"
    file_type = "exe"
    first_seen = "2026-12-28 06:15:50"
  condition:
    hash.sha256(0, filesize) == "39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc"
}
```

### Sample 20: `0a4d38b693c1e6eb`

| Field | Value |
|---|---|
| SHA-256 | `0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53` |
| Family label | `unknown` |
| File name | `0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:15:44` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04ebb3fa7b3a9e15e83be2d758b0a806` |
| SHA-1 | `29cc0ea9faa749e8c2d6730f613b6fd94fdfefff` |
| SHA-256 | `0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53` |
| SHA3-384 | `e0fc4dd44ec787a1f1e9898cd5e7b4043cb3b2b37dfcb9563459f12afdfe9d9151589a8096cd87353ea1b49527bed2bd` |
| TLSH | `T162173369B71B84F2CE9328FA72AFDA055927C8373B15C2017D1D6287BF94386C3DA950` |
| SSDEEP | `393216:R23BfFrNdejZSFCDHZ4n7OHcdvpTLTROBoZ1YSwWIP9eGQJZEI:R6ejUMt47OWRT6nH9I` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_0a4d38b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53"
    family = "unknown"
    file_name = "0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:15:44"
  condition:
    hash.sha256(0, filesize) == "0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53"
}
```

### Sample 21: `771aef66b6faf9e8`

| Field | Value |
|---|---|
| SHA-256 | `771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25` |
| Family label | `unknown` |
| File name | `771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:15:24` |
| Reporter | `tajapps` |
| Tags | `apk, fakeLawsondropperRatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf756848441dd2b5f1877dca4a0a11ca` |
| SHA-1 | `e7d135aef66b7072e4858a449aadf7fbc4ef0d9c` |
| SHA-256 | `771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25` |
| SHA3-384 | `5c433a6a81014a51ca7f869b274dc80cb199dc31ce0ce0d089ac0f0ca3f03c614bd8f774248cd002854aebf4bb08eed0` |
| TLSH | `T1F65733CBB916BD7BCC3742FC18BB2702563DCA4583A4825F89A55B1C282B1D1633D9DB` |
| SSDEEP | `786432:4Y8p32+gZe0wHcNlnEpP4TwWPJhbjzgkZ6y:4YY2+gscLiywW/b//` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_771aef66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25"
    family = "unknown"
    file_name = "771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:15:24"
  condition:
    hash.sha256(0, filesize) == "771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25"
}
```

### Sample 22: `7154f02bc13769a6`

| Field | Value |
|---|---|
| SHA-256 | `7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c` |
| Family label | `unknown` |
| File name | `7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:14:51` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0d1cbb35dc5e54e266915ca487aed08` |
| SHA-1 | `b9c9603d2460434907ba2e04db302a266f3bb4ee` |
| SHA-256 | `7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c` |
| SHA3-384 | `442d023635461b4921bc88d3c81ac70428755d3f0eda9496bc219031243988cc924016a06beb6c0e2de7c9fb5a4cfa16` |
| TLSH | `T12A17339CA1723A50F93395FAA74BB86811D664572B6D5C633C0FC4B43F82168E8F3678` |
| SSDEEP | `393216:B4YnYOiT9G3MjMpppJ3aXuNiKN6URBDI2SomRIzrMEy:SY0I3aYp0+4nr2JmRws` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_7154f02b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c"
    family = "unknown"
    file_name = "7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:14:51"
  condition:
    hash.sha256(0, filesize) == "7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c"
}
```

### Sample 23: `1b8f6d338c75f7f6`

| Field | Value |
|---|---|
| SHA-256 | `1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c` |
| Family label | `unknown` |
| File name | `1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:14:32` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ec33a4d284b8cef4363d80227d1d0d7b` |
| SHA-1 | `c882712625e35811722751dba4a5c276811df2f0` |
| SHA-256 | `1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c` |
| SHA3-384 | `ffdf719d0b8f9a34a9a7c9b9d904b5503a2f7b3ec469fc77d5576a4871f5e2e5819feec311d4a96c367d6987dbef411e` |
| TLSH | `T1A34733CBB9266D77C93741FC287B27125A3DCA4583E0824F85A9871C386B2D1A33E5D7` |
| SSDEEP | `786432:qYxzqWVK/ahqXQvUfC7eWMMQJKqb1NcZYQNF9Ln:vzJo/sqXQQCJQJ51NcLNF9L` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_1b8f6d33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c"
    family = "unknown"
    file_name = "1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:14:32"
  condition:
    hash.sha256(0, filesize) == "1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c"
}
```

### Sample 24: `30f42000080d58c2`

| Field | Value |
|---|---|
| SHA-256 | `30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b` |
| Family label | `unknown` |
| File name | `30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:14:07` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `763764bd6722da55fe0129038d50aaff` |
| SHA-1 | `dfc713e27deabec14c5d60c15b6775347f4db8a1` |
| SHA-256 | `30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b` |
| SHA3-384 | `7891f088d23bd1105b87fb5b26df330b382a0bf26586106dd1b9daec1dcddd91329247de640349504de30973891834e8` |
| TLSH | `T1161733C133832D54C68DA17B7273FE9982A842E34643B76C3A1C12B5DBD2DE9CEC5A54` |
| SSDEEP | `393216:v8pf69HBM4VSk7CYsFd0RWlmBhJ9j9K/wCMcfa5hERCqhg1rkCEy:cyW4Ak9RWIDFK/wCMcfa8WrkW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_30f42000
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b"
    family = "unknown"
    file_name = "30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:14:07"
  condition:
    hash.sha256(0, filesize) == "30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b"
}
```

### Sample 25: `5db01b81b7f35da2`

| Field | Value |
|---|---|
| SHA-256 | `5db01b81b7f35da2e63f4921071d9cf87c6e9d8b70f19726233a1f442ee9ff6d` |
| Family label | `RemcosRAT` |
| File name | `1C26TYY_00002833.js` |
| File type | `js` |
| First seen | `2026-12-28 06:10:43` |
| Reporter | `ni_fi_70` |
| Tags | `js, RemcosRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3421ba3372502f89e107cf8ea1167545` |
| SHA-1 | `1affc9022751fe6aba82000f1a23d1a5ea51ae5b` |
| SHA-256 | `5db01b81b7f35da2e63f4921071d9cf87c6e9d8b70f19726233a1f442ee9ff6d` |
| SHA3-384 | `3f7dcceea9efd71ea18717b61aca1b1ef1b2e701ef54803e99f0a7699a4b49b1e952ff0f7b5914a0a91f77340b04d4d0` |
| TLSH | `T1C03501038E95BF1F88B4F92961041822E8AADF6B6979A1D43BCF556FD37DC20052D36C` |
| SSDEEP | `24576:QCIRccUtoEMp265NxmzBcM7SMD5P3uNMk3YyDEJDP:06cB/hMpAC` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_025_5db01b81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5db01b81b7f35da2e63f4921071d9cf87c6e9d8b70f19726233a1f442ee9ff6d"
    family = "RemcosRAT"
    file_name = "1C26TYY_00002833.js"
    file_type = "js"
    first_seen = "2026-12-28 06:10:43"
  condition:
    hash.sha256(0, filesize) == "5db01b81b7f35da2e63f4921071d9cf87c6e9d8b70f19726233a1f442ee9ff6d"
}
```

### Sample 26: `d50dae849329198b`

| Field | Value |
|---|---|
| SHA-256 | `d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e` |
| Family label | `ConnectWise` |
| File name | `d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e.exe` |
| File type | `exe` |
| First seen | `2026-12-28 06:06:54` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e51ae3391ee17e5e0a5f376887375e5` |
| SHA-1 | `a66853d3f421aed0ce53354c83173e883eb38497` |
| SHA-256 | `d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e` |
| SHA3-384 | `1b4992fdd4c740a45b9d22dd4af36e7358b4c0b4a7b1f6ddee64b1eb65c026abad6ff562d5f5ac38ce093807f11938d4` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T11EE61210B3E65175E5FF0778E93AA2655A72BC054B12C2AF5394796E2D32BC08B313B3` |
| SSDEEP | `196608:VmfefPDMOo/K6Sdr3tdiCFKpj10lMOo/K6Sdr3tXMOo/K6Sdr3taMOo/K6Sdr3tc:ZyK6cP1K70lyK6cxyK6c8yK6cHyK6c6` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_026_d50dae84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e"
    family = "ConnectWise"
    file_name = "d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e.exe"
    file_type = "exe"
    first_seen = "2026-12-28 06:06:54"
  condition:
    hash.sha256(0, filesize) == "d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e"
}
```

### Sample 27: `0146f164c3ad1de7`

| Field | Value |
|---|---|
| SHA-256 | `0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497` |
| Family label | `unknown` |
| File name | `0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:03:38` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d13f8ddc1841b6b3ed85d6def72c62d` |
| SHA-1 | `4bc1219bb7ea3ad4eec04098483638758e3e09f4` |
| SHA-256 | `0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497` |
| SHA3-384 | `67c6cbc39aec6a8793b1abe01f16f13a168d19dde6c2d1454cd6acc8e1fe6fcd563ac7fc529c489119f37402b7881191` |
| TLSH | `T1161733AA0873AA52EC5311FF59EEE75D281FB5961096FB3534AD09071F800BF802AFD5` |
| SSDEEP | `393216:dJrjhzTFYaHdFn1vBDTjuxsTz8pJ0tSu8rV1XNEdiCTrE9:XVTFYeRBDT0s38pekjbXNkk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_0146f164
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497"
    family = "unknown"
    file_name = "0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:03:38"
  condition:
    hash.sha256(0, filesize) == "0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497"
}
```

### Sample 28: `14096ea17693f46a`

| Field | Value |
|---|---|
| SHA-256 | `14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179` |
| Family label | `unknown` |
| File name | `14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:03:15` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `32720a59170c8dea141139d4b2c21fbd` |
| SHA-1 | `39b3d07d0e02f15f634246f5d8b54abc2591264e` |
| SHA-256 | `14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179` |
| SHA3-384 | `ad4578f2ddcf3da018c8f493290639da6281fff3ff93d2e2978aa24c9ca69554cc24541896442b7e75ea2d453a393797` |
| TLSH | `T1DA173387660B2360DD6B23FF54FF51001DA9508F24598FBE7B4C66874FAFA928F26409` |
| SSDEEP | `393216:TuqWCt9J5zbGf50JafBPp6UVn+Bn+30ooAe12IREG81BV53WwEL:KQOOJoBs55+30bAwjEj3e` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_14096ea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179"
    family = "unknown"
    file_name = "14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:03:15"
  condition:
    hash.sha256(0, filesize) == "14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179"
}
```

### Sample 29: `1d0f04edcbdde5cd`

| Field | Value |
|---|---|
| SHA-256 | `1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7` |
| Family label | `unknown` |
| File name | `1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:02:55` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `360865be8029cae489fbdaa211311dfd` |
| SHA-1 | `9384e81928512a2b7760a95ba2315fe2541ed5eb` |
| SHA-256 | `1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7` |
| SHA3-384 | `f6df2d7630c2ead23ed4627f00652eeea1002140cd439c306147e26c1756378738be7be0004c2162e000fb1d03a57b87` |
| TLSH | `T16E1733F7B0371E18CC5274FF65AE10063AA269575993F61F33EC040A67F92A0F631A5A` |
| SSDEEP | `393216:gV6zLk04d3LCaJcEfsQlPoytMxlO0EW4SxVd5gXQI201W7abM+Em:gV35L92KsiPDt4uSLd5gXQIH1W7awm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_1d0f04ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7"
    family = "unknown"
    file_name = "1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:02:55"
  condition:
    hash.sha256(0, filesize) == "1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7"
}
```

### Sample 30: `16c3650fd62bb582`

| Field | Value |
|---|---|
| SHA-256 | `16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38` |
| Family label | `unknown` |
| File name | `16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38.apk` |
| File type | `apk` |
| First seen | `2026-12-28 06:02:31` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f2610dbedf6275feb0ed9b85ae72ba7` |
| SHA-1 | `bf651035c8e6a147a6d26a8fa2445bd9534dde8f` |
| SHA-256 | `16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38` |
| SHA3-384 | `9f7369bf405440c9bc840ab526fbd5652fc8bf27f676f9ccc6e62348bbc1dadc7d30a23b2cb3480bb3ef0b7fc0ea758a` |
| TLSH | `T10017339F990362C6DC04BE7EF6DD7699386185838ABD076D378D6148EB8EDB008934D3` |
| SSDEEP | `393216:fKNQ7CoiPLah2W1wQE1SvveZ5Jpo7AkCLv5bOOQ0aUFWpEF:fKNQ7Cohfhvq5Jpo7AkCz5JdhW6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_16c3650f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38"
    family = "unknown"
    file_name = "16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:02:31"
  condition:
    hash.sha256(0, filesize) == "16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38"
}
```

### Sample 31: `f047dd58f37209b0`

| Field | Value |
|---|---|
| SHA-256 | `f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769` |
| Family label | `unknown` |
| File name | `f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:51:47` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `575613778c3ee815dd3b732f87dcfe38` |
| SHA-1 | `c79818ea69e17c8fb623051fde2e8181be83f2a9` |
| SHA-256 | `f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769` |
| SHA3-384 | `a2e1ef789bd54d36027a707ecda7915870d22f6e73665597752fd882e7ea7bfde7ee311f61c5bb29c9e8bc8b2efd4e0d` |
| TLSH | `T14E1733C40D7B170BE87B3EBAD6879F499489CD26D042A47A72AD8612EF433924DCB714` |
| SSDEEP | `393216:ofFF1ooQm/BcpEPOXAxuBTNZPVVwLwH0VQGLbau2kVyXE3:M1j/BTPsNdVVWwUyGLbZ2Uy+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_f047dd58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769"
    family = "unknown"
    file_name = "f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:51:47"
  condition:
    hash.sha256(0, filesize) == "f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769"
}
```

### Sample 32: `c84fe53114f6ed3c`

| Field | Value |
|---|---|
| SHA-256 | `c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477` |
| Family label | `unknown` |
| File name | `c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:51:29` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRATNxtGenmParivahandro, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1701de4d69f0c27e844d8425682e2d6` |
| SHA-1 | `54cdd5e197b72b51027daa39216e82c33bc3e2ba` |
| SHA-256 | `c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477` |
| SHA3-384 | `780ed4fc2373d9e0bde174d1fd918bc06ab039e2b87d84ea04d1dc5a1263b138c4e635e09ee28bd23e9d33642e66ac54` |
| TLSH | `T14EC63377C7CAD9B7F40315308C5222729A9C4AF2D5601B7F2DEE404AF2E6A6BD741A4C` |
| SSDEEP | `196608:y1rxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMX:kVPyT0kdZ41wgI2hY0o6d1RCo91VZVR4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_c84fe531
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477"
    family = "unknown"
    file_name = "c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:51:29"
  condition:
    hash.sha256(0, filesize) == "c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477"
}
```

### Sample 33: `90cc86a3623dcb9d`

| Field | Value |
|---|---|
| SHA-256 | `90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c` |
| Family label | `unknown` |
| File name | `90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:51:10` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd59cd9c0bde9f0c6495c3af16ca819e` |
| SHA-1 | `e77ff275345f154607005537fa612dc7bf44e1ef` |
| SHA-256 | `90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c` |
| SHA3-384 | `51d535f7d8ceec35f2e942a83fecfa9f1d5986169e4722cbc94d7340c0b756bca150adadc751b146a5f8e7bce1e2d35a` |
| TLSH | `T12317334E23320850D5737B7A8A9A4AF4FA46F123683FBA383D7D2925DF4149846E4D7C` |
| SSDEEP | `393216:LABja5MK6xzRVyubJ4EGG7CXjPHfAqQ+gAVS5qwg0JNhEf:UBj6ILbuEGGOXjP/AYkouNA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_90cc86a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c"
    family = "unknown"
    file_name = "90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:51:10"
  condition:
    hash.sha256(0, filesize) == "90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c"
}
```

### Sample 34: `fa33c977f4c71b79`

| Field | Value |
|---|---|
| SHA-256 | `fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426` |
| Family label | `unknown` |
| File name | `fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:50:48` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `106e5f6a3d92494d087e2ba70dcc9eb5` |
| SHA-1 | `4c32ba2849d737e493e332dda71a2a4efa5a1aca` |
| SHA-256 | `fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426` |
| SHA3-384 | `a7eee65947394a52dbb3b8a05bd1f6733f647704bfbdffde8c2f14798a7d2e4a202a11a72721045b4aeb33a047d36d32` |
| TLSH | `T1121733B2E93E1B04DF11D8BE7380264644F78E514C871417B98FBD646B87ADEDE63A20` |
| SSDEEP | `393216:Nq6016qhflEg9F1/MChtCdkRspjA8ZnZ40bB3+gg4WmEL:Nq6016wlFFpbtCrBAoZ4Kl+P4WD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_fa33c977
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426"
    family = "unknown"
    file_name = "fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:50:48"
  condition:
    hash.sha256(0, filesize) == "fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426"
}
```

### Sample 35: `ed42e7a66fc70be7`

| Field | Value |
|---|---|
| SHA-256 | `ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b` |
| Family label | `unknown` |
| File name | `ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:50:31` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3ed80df7f281b156c445b27d2260ef0` |
| SHA-1 | `a716e573e98b940dcd2539d1427fe87cfac910cc` |
| SHA-256 | `ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b` |
| SHA3-384 | `315c659ed567493d83e3d59eefa6696727e40121e8226fc0ee0ade9ecd463733f7a2862ea40fed812ef8e82eb48f7346` |
| TLSH | `T1C64733CBB816BD7BC87B4AFC147B2322562ACA4443D4825F8999DB1C285B1D1733E8D7` |
| SSDEEP | `786432:7dMzG33VJswRWU6lSv0mfPD8KeVDbqna5:7dMwVjR6lSvBPoNVDbqno` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_ed42e7a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b"
    family = "unknown"
    file_name = "ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:50:31"
  condition:
    hash.sha256(0, filesize) == "ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b"
}
```

### Sample 36: `01408c8d5a31b460`

| Field | Value |
|---|---|
| SHA-256 | `01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d` |
| Family label | `unknown` |
| File name | `01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:40:07` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d536c39a87ca7174e2a9ddbcd7058f4` |
| SHA-1 | `f3d69286d7e85173476818edee39bb8f7f839cae` |
| SHA-256 | `01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d` |
| SHA3-384 | `66e9c85ed114db8942b3c6de246f555b8d37063f0cf83f305905fb630529e8ead1952d01be21663db498f33e27047b0a` |
| TLSH | `T138D61252FF49482AD8B65470571E133176266D988B9293C7AA04B32CBCF76D88F3DBD0` |
| SSDEEP | `393216:mDI6X5jHV+7VQ1+StKOWp+CQ1meKyQVJPL:JQgqkStKCCQ9KyQnD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_01408c8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d"
    family = "unknown"
    file_name = "01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:40:07"
  condition:
    hash.sha256(0, filesize) == "01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d"
}
```

### Sample 37: `463147481ede5145`

| Field | Value |
|---|---|
| SHA-256 | `463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003` |
| Family label | `unknown` |
| File name | `463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:39:46` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `925d5ad3688d7756652eadd8aa1380db` |
| SHA-1 | `2e474ce4f867ca95f8ceb3059da6770e9a09bc03` |
| SHA-256 | `463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003` |
| SHA3-384 | `61d51f467eb1fe218a10269e11c1ac519f21e79d702671dcd449a650ce409f7d3a3da7fec91b27b5c728148876669c62` |
| TLSH | `T1861733091B47C278D93A89B5E3B7A0CFB779012319B7DC68FE4D13568F82A28C15276D` |
| SSDEEP | `393216:P4XIQ57bnJfGauhWR11qfFgPzOcEteLMSIGvmfH++GLHBNe1wodyEO:P44GJf8WtqtqOkpvmfe+YO1wMC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_46314748
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003"
    family = "unknown"
    file_name = "463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:39:46"
  condition:
    hash.sha256(0, filesize) == "463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003"
}
```

### Sample 38: `43273696651ba124`

| Field | Value |
|---|---|
| SHA-256 | `43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008` |
| Family label | `unknown` |
| File name | `43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:39:26` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `132d5847034f977cccd9a79f8f81a3e5` |
| SHA-1 | `a0989e338a480594996f95bc7e84ded2845d276a` |
| SHA-256 | `43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008` |
| SHA3-384 | `48a5486c5cd79df29a3e54af7db41c6de15a2c24bc27edad8cba4479063eb74a4b3f3dd039a2b22acaff941e1e17813e` |
| TLSH | `T12E3733FA63DE6314CAAAAB384052A7520CB1EB6B6FBE59D043C5C335CC5550E631BB0D` |
| SSDEEP | `393216:3z132+5KL6JyPqFGpPIrmyOoatrumuzK/b1oCONRLny1HIeWDpr0jfY2rG37n:3rKPPiGNIiNoqQ+BONg1CprcQxj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_43273696
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008"
    family = "unknown"
    file_name = "43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:39:26"
  condition:
    hash.sha256(0, filesize) == "43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008"
}
```

### Sample 39: `2ed4e30f0c1855b8`

| Field | Value |
|---|---|
| SHA-256 | `2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2` |
| Family label | `unknown` |
| File name | `2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:39:08` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e201f186d2b18dad6ee5333fbbde8470` |
| SHA-1 | `4fd91302ff0d438441eec1a42349326073851d11` |
| SHA-256 | `2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2` |
| SHA3-384 | `9b3e60be409d1231fd5c1924d9c3ccfaab6605bb71f31546df6ac6f0c0141f3ee539e80806275fe7c054a28384d454f9` |
| TLSH | `T108173367CBB8ED12D103057FACAD2AF4E196600624224175F99E00EF9F397583B2A75F` |
| SSDEEP | `393216:YVfWeXwjvglbJVF9hMZL7SpNZTB2E+eddfu7B5z0DR9LJSoMp5RR+0wED:3e4gbrDh8L7SpNlB2E+eddfu7n8rJ/a/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_2ed4e30f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2"
    family = "unknown"
    file_name = "2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:39:08"
  condition:
    hash.sha256(0, filesize) == "2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2"
}
```

### Sample 40: `0589cd6fcd8738c6`

| Field | Value |
|---|---|
| SHA-256 | `0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62` |
| Family label | `unknown` |
| File name | `0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:38:50` |
| Reporter | `tajapps` |
| Tags | `apk, fakeLawsondropperRatHat, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e0c31374141ad2f6c625a2eaa305c94` |
| SHA-1 | `7031476df128f2eb770b91f7ddf59f74bceb8848` |
| SHA-256 | `0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62` |
| SHA3-384 | `772949feb9ce1070088cba564f31162d4951af545258d622b413544c399717f985cac756ceb2109d219530fefa5ead06` |
| TLSH | `T10B5733CFB9166D7BC93746FC28B736255A3DCB4493D4824E8099A71C282B1C1A33E9D7` |
| SSDEEP | `393216:ugKC0ETqjHgmDjo/1UVFXzjPsMHg/CF4axi5fNb8fg9GZjLnYdZRJq4WTBdM3Y9l:DKzgr/6VF/PsMTw+gSjUfXq1PMI9l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_0589cd6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62"
    family = "unknown"
    file_name = "0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:38:50"
  condition:
    hash.sha256(0, filesize) == "0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62"
}
```

### Sample 41: `942ace2c5dc1a18c`

| Field | Value |
|---|---|
| SHA-256 | `942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9` |
| Family label | `unknown` |
| File name | `942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:28:22` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ae1bc06f0e5d76419d7355ee048dc43d` |
| SHA-1 | `25c778f988779850dda1e5b34ebf8eb3abdfdf09` |
| SHA-256 | `942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9` |
| SHA3-384 | `265cbbfbfb73a2cea1da5de5671efc9760278a8984ec60eeb304421867e99cc21345723a56e71b0d1f63347b1e091847` |
| TLSH | `T1501733D574E70B92FA0B197719DB8CA1406BE403027B95373DFD232BAF90968A75234E` |
| SSDEEP | `393216:ARasSbpkN9gv9Y5DGsDjFONNGV6i4yXZAlfeq0Er:gasS9qIsDjOPi4yXAZh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_942ace2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9"
    family = "unknown"
    file_name = "942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:28:22"
  condition:
    hash.sha256(0, filesize) == "942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9"
}
```

### Sample 42: `43dee4a75c38630f`

| Field | Value |
|---|---|
| SHA-256 | `43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb` |
| Family label | `unknown` |
| File name | `43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:28:01` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d363f65e851fa75ac7ffe6499fcdda34` |
| SHA-1 | `0f4d52de4db775104ed534a1f93331c76a57386c` |
| SHA-256 | `43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb` |
| SHA3-384 | `93ebd0dfb833b063bae24e433e9ab5ca5782b8520a5d5bf5b861314fc67d88f2efccd9910f360695d726d1674e62910f` |
| TLSH | `T18F17333834E7CD31CA29C9FA116A1D8535D2E3829E22DB35339E229D4FA3D947261FD1` |
| SSDEEP | `393216:S0L8RDpVQh2taua5Wd+SxNgdprkB1XcRUeIS7Y+JQYUEU:S48RN2hIazWNxNgdBkB1MKo7AYe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_43dee4a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb"
    family = "unknown"
    file_name = "43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:28:01"
  condition:
    hash.sha256(0, filesize) == "43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb"
}
```

### Sample 43: `34b67219dc7f6e2a`

| Field | Value |
|---|---|
| SHA-256 | `34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325` |
| Family label | `unknown` |
| File name | `34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:27:34` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30431dbecafa4429feac5e28279da495` |
| SHA-1 | `f24692da1a6936abec02127d8b5852c57693e12f` |
| SHA-256 | `34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325` |
| SHA3-384 | `c60dccf71549f299e080620f3ce8c982d6f338ccc15d273dea4044661f2597bc9bcdd6a4d027cacdad033e2fcf8265e3` |
| TLSH | `T199C63377C78AD9B7F40315308C522272AA9C4AF2D5501B7F2DEF444AF2E6A6BD741A0C` |
| SSDEEP | `196608:H5rxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMQ:ZVPyT0kdZ41wgI2hY0o6d1RCo91VZVRD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_34b67219
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325"
    family = "unknown"
    file_name = "34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:27:34"
  condition:
    hash.sha256(0, filesize) == "34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325"
}
```

### Sample 44: `bcc0fa252d10d4af`

| Field | Value |
|---|---|
| SHA-256 | `bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35` |
| Family label | `unknown` |
| File name | `bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:27:20` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e64f9d6cec19a2cdda073c96fdd9ed36` |
| SHA-1 | `8258564ba87317405077753dda736f35dd1ed2cd` |
| SHA-256 | `bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35` |
| SHA3-384 | `76ee7b4e7b21e263b46deb195109238b6cfe65b62dbb724d8e5fb23080a985ce31e53e8559f8c74539d9230ed67bd010` |
| TLSH | `T1B81733A792152A33FA53023A8BAB74A262D1C353AB46AF143DDD50F25F7DD0E4207BC5` |
| SSDEEP | `393216:4fe4Pvt5mF7YRsHpBZZZs2PHmR+/Tkl+jupEEZ:4ddW7LJBL3HmR+5juR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_bcc0fa25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35"
    family = "unknown"
    file_name = "bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:27:20"
  condition:
    hash.sha256(0, filesize) == "bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35"
}
```

### Sample 45: `ab532dcc4dc9be44`

| Field | Value |
|---|---|
| SHA-256 | `ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b` |
| Family label | `unknown` |
| File name | `ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:26:57` |
| Reporter | `tajapps` |
| Tags | `apk, fakeLawsondropper, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e4a1d79ed6dcc73d60f3ffe61d617ae` |
| SHA-1 | `c33be27ed426f2948347a63dec8953737f59b080` |
| SHA-256 | `ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b` |
| SHA3-384 | `516819def7c7c71a98e9610cc44f3fe54cb7fcdef5cf07751be6bbf6efe23a9cab63e7ca316986d4318109028c7810eb` |
| TLSH | `T16C5733CBF906AD7BC83B46FC14B73611162DCA4A93E4865F85E9971C282B1D0A33E4D7` |
| SSDEEP | `786432:72AGfhXIx8NBZGZZ/SRBRtEZpxekcKnPA2/:7/Gux8NBZIZ/uiZpxektnPAI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_ab532dcc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b"
    family = "unknown"
    file_name = "ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:26:57"
  condition:
    hash.sha256(0, filesize) == "ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b"
}
```

### Sample 46: `555ce8d7ec7faf74`

| Field | Value |
|---|---|
| SHA-256 | `555ce8d7ec7faf74b8d8e403c71dfa99f5628861505347b25b8d8fb422960257` |
| Family label | `unknown` |
| File name | `555ce8d7ec7faf74.bin` |
| File type | `exe` |
| First seen | `2026-12-28 05:23:41` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `337f5b53b3013cb6a536d6a421d8da42` |
| SHA-1 | `de2da7a12dbf9cfd0bdfca3fe64f6bc6de21fdfd` |
| SHA-256 | `555ce8d7ec7faf74b8d8e403c71dfa99f5628861505347b25b8d8fb422960257` |
| SHA3-384 | `40de86232937d46858713e8013b6ceae79ebfb38b3d941812e2e1a785338c09c716c036b42e360bb1cfde3433711e4bd` |
| IMPHASH | `36f1c8a3a884bd36ce44b40900f531bf` |
| TLSH | `T1414733A952883758C45AC1B84533FC4972F5932E4EE5A6F872EF37C03FDA828D546B42` |
| SSDEEP | `786432:Va8KKlQPydgEfF/pw+3oMX+AoIzcsihtSTAMvPWVb7+XNms:VpBCmgEfF/msoMlo8EhATAMRA` |
| ICON-DHASH | `928e9edcd89e8e86` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_555ce8d7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "555ce8d7ec7faf74b8d8e403c71dfa99f5628861505347b25b8d8fb422960257"
    family = "unknown"
    file_name = "555ce8d7ec7faf74.bin"
    file_type = "exe"
    first_seen = "2026-12-28 05:23:41"
  condition:
    hash.sha256(0, filesize) == "555ce8d7ec7faf74b8d8e403c71dfa99f5628861505347b25b8d8fb422960257"
}
```

### Sample 47: `7e57214d87c40a3c`

| Field | Value |
|---|---|
| SHA-256 | `7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8` |
| Family label | `unknown` |
| File name | `7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:16:01` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b16969ace1d191cfad1d22670dd754cc` |
| SHA-1 | `16d800c8d5edf1212a8ae6e1d1fa6d7cbd5a0256` |
| SHA-256 | `7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8` |
| SHA3-384 | `09e7481067819f7f042a92ac821b2b2e8ea487bb8b525ebd09c3d64f0b45a8681c0ba6d47d9ce0628c814340148ab320` |
| TLSH | `T13E173310A61D0FA0FAD9E1355D36470AF69881730B23F5A275CF82894FE699ACE17FC4` |
| SSDEEP | `393216:sQ1e7/WJvd3lK3ATva8mlwLjBCcolL1EJXOO6YW1f6UBKe3El:f1e7O9JvalFecn4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_7e57214d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8"
    family = "unknown"
    file_name = "7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:16:01"
  condition:
    hash.sha256(0, filesize) == "7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8"
}
```

### Sample 48: `79868017f807e285`

| Field | Value |
|---|---|
| SHA-256 | `79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae` |
| Family label | `unknown` |
| File name | `79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:15:39` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `abffb5d701f52854f3aa72c2b03dc0c6` |
| SHA-1 | `9a2e5d109748ac23c15cc06822e1d70d8ea7f53b` |
| SHA-256 | `79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae` |
| SHA3-384 | `7edf20cc4af7c8dc901832b83d56eb10d0b24cbd6e4f1194e78527a0a69715450c8e89f3b52cbbd796a040f70b7d9e4a` |
| TLSH | `T1F7C63377C78AD9B7F4031530CD522272A69C8AF2D5501B7F2DEE404AF2E6A6BC741A4C` |
| SSDEEP | `196608:0DrxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLM2:QVPyT0kdZ41wgI2hY0o6d1RCo91VZVRJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_79868017
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae"
    family = "unknown"
    file_name = "79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:15:39"
  condition:
    hash.sha256(0, filesize) == "79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae"
}
```

### Sample 49: `b501e915217ce9ed`

| Field | Value |
|---|---|
| SHA-256 | `b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c` |
| Family label | `unknown` |
| File name | `b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:15:19` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad67b4513219cfda24fdc447d98a39bd` |
| SHA-1 | `d94d71e408b2aff66b0746d63fc71c2785c87c31` |
| SHA-256 | `b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c` |
| SHA3-384 | `c1661196eda614ccd91e045c93e82e7519bac0d87b05b98271ab6a7545edc5ffa8501be56155a2a0065ebd19458f6e5a` |
| TLSH | `T1B7173340B6921D21CE0326FEFE6CB114E496CB8365329D64BB2EBD80C7ED7271AD15B4` |
| SSDEEP | `393216:EMYOtsX9Nuv4Ba9Wpg8tZ8VpWnZJ1MZdGZ0K9JoBTCCkED:EwtgvuKaYKTVOYDiJop` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_b501e915
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c"
    family = "unknown"
    file_name = "b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:15:19"
  condition:
    hash.sha256(0, filesize) == "b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c"
}
```

### Sample 50: `0788e4e160b03882`

| Field | Value |
|---|---|
| SHA-256 | `0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865` |
| Family label | `unknown` |
| File name | `0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:15:03` |
| Reporter | `tajapps` |
| Tags | `apk, fakemParivahandropperFirebaseT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db8c0e2e5174dd010c421916cc801487` |
| SHA-1 | `7e13a91a2da387a5e7ed4c06753978771520c31d` |
| SHA-256 | `0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865` |
| SHA3-384 | `071e531dfcc4b5a5bc81d6ca808426504cb3285166c3c965b17133110b6a7d6786b95a40065744c7a3ed5e470bd27921` |
| TLSH | `T12B1733433028B455EE3326B6A6D3B6027429D1362F5A4E71BDDE203CCF615597FAC8AC` |
| SSDEEP | `393216:6AdERWM9tBoi/lsLPq2eOhiyv4TZxYPng7dAylPsEB:IcMvBoi/SCfO/0yiAylPT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_0788e4e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865"
    family = "unknown"
    file_name = "0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:15:03"
  condition:
    hash.sha256(0, filesize) == "0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865"
}
```

### Sample 51: `4c0c88841e2fa9ea`

| Field | Value |
|---|---|
| SHA-256 | `4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72` |
| Family label | `unknown` |
| File name | `4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:14:47` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ae900b6ebd146789052f0edb222112fb` |
| SHA-1 | `860434d27a7a0904804be22b58f893b20494c3ee` |
| SHA-256 | `4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72` |
| SHA3-384 | `caae9c66c8abc2614729f982e6c6ba52f5065bb225cea62c7c900e8df5f79391629942cbcc39d5a868c0da94e5e30065` |
| TLSH | `T19B17334A68E38227DB275E3A2307D2970877821B2C4633CF3FAE5579EF15DD9129025B` |
| SSDEEP | `393216:1+x5OQEmVN2IxUMjQnw1zOusS00aBypW6oa1ieT4JY4H8S0rEP:1o5OuUQlsSHuypWhaJELcG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_4c0c8884
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72"
    family = "unknown"
    file_name = "4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:14:47"
  condition:
    hash.sha256(0, filesize) == "4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72"
}
```

### Sample 52: `6837f816e09d81dd`

| Field | Value |
|---|---|
| SHA-256 | `6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e` |
| Family label | `unknown` |
| File name | `6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e.exe` |
| File type | `exe` |
| First seen | `2026-12-28 05:11:55` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d2c73ef2adfafd3aa572fffa3812edc` |
| SHA-1 | `d5c0fa6bac93f2dce2bf96eedb09a9313a3d0d01` |
| SHA-256 | `6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e` |
| SHA3-384 | `a00bdc2a6e1f4d21d064a22e96ad7a37cae3115e721a9160e07c7574c73935782857a8382df1340763b39df09015689b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T147241225B95E9A6AC92E1B3F48C0B153077F973A2809C3DE3DD569915AC3307A903F27` |
| SSDEEP | `3072:PZOYlSaFphQtWADQ02NHaX5j81N9ojtkL3OXXgqVQ4VpLJWjQj9Im019Ya9JZ:hOYlSGpOWA3X5O2XdVpLJ99a` |
| ICON-DHASH | `1f3b5353b7f3db19` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_6837f816
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e"
    family = "unknown"
    file_name = "6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e.exe"
    file_type = "exe"
    first_seen = "2026-12-28 05:11:55"
  condition:
    hash.sha256(0, filesize) == "6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e"
}
```

### Sample 53: `f473b367fe1cffc6`

| Field | Value |
|---|---|
| SHA-256 | `f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3` |
| Family label | `Mirai` |
| File name | `f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3` |
| File type | `elf` |
| First seen | `2026-12-28 05:11:23` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, mozi, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a182e02c271df76b4b56e9d4a88439ba` |
| SHA-1 | `3721e41770a23e87cf004331da1134fd364f88dd` |
| SHA-256 | `f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3` |
| SHA3-384 | `938a2246d637eefbf11e1d1ed51ee032a87a086ec5aef6d15bf186fb4168dcfb4f289a6c9770f017d85f5ffbceeb2e03` |
| TLSH | `T179543A8AFD81AE25D5C1267BFE2F428A331317B8D2EB71129D145F2876CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_f473b367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3"
    family = "Mirai"
    file_name = "f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3"
    file_type = "elf"
    first_seen = "2026-12-28 05:11:23"
  condition:
    hash.sha256(0, filesize) == "f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3"
}
```

### Sample 54: `6c36aa6313e9aa20`

| Field | Value |
|---|---|
| SHA-256 | `6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd` |
| Family label | `Mirai` |
| File name | `6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd` |
| File type | `elf` |
| First seen | `2026-12-28 05:10:52` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2bb10a74afe9bfb04481b499d2668ce5` |
| SHA-1 | `9988e2a127c146fdc7eabe9c7bc06cb7d3f49cf4` |
| SHA-256 | `6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd` |
| SHA3-384 | `a5a1ced4838c4e47ea47d09af1aa341ccd99d926b77680a3e98967a74bd8f3c1d03689af5e06a354cb678f48a140ad35` |
| TLSH | `T1CF14188AFC81AF5586C127BBFE2E418A331317B8D2EE71129D145F2477CA94F0E3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKq5:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_6c36aa63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd"
    family = "Mirai"
    file_name = "6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd"
    file_type = "elf"
    first_seen = "2026-12-28 05:10:52"
  condition:
    hash.sha256(0, filesize) == "6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd"
}
```

### Sample 55: `6e383fdd498be27a`

| Field | Value |
|---|---|
| SHA-256 | `6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1` |
| Family label | `Mirai` |
| File name | `6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:49` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2afd2e6727882446908796ab5d44b76d` |
| SHA-1 | `bf670359aa8b0f0a128daf502b304cf1ecf7a347` |
| SHA-256 | `6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1` |
| SHA3-384 | `fa1e360263dd4fd32464a4fe5fd6025bbbdb319c535584b5120cdcc1748a5a3c7ba851194cef2d73cd2ead12f5fd5e5d` |
| TLSH | `T11683F907AA419AFEC085D6B803FB6635C423F83D573772C6B3D8BE5A2A05AD41F1D609` |
| TELFHASH | `t13611bd700a35a625a915caec48dd6362462d8716174aef33df3184ace4090add336d4f` |
| SSDEEP | `1536:PAgksxXgM9iTYGO9qoVE0jhurcc0xgU/A5pY6JA+Zv:YdSXgM9OYGO9qoVrLXqU45a6Jxv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_6e383fdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1"
    family = "Mirai"
    file_name = "6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:49"
  condition:
    hash.sha256(0, filesize) == "6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1"
}
```

### Sample 56: `6483f9f9d2bb61e9`

| Field | Value |
|---|---|
| SHA-256 | `6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5` |
| Family label | `Mirai` |
| File name | `6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:45` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61e977aa5202b5e46502a1031492a3fa` |
| SHA-1 | `6f3cf2fe654fe0cc8c19ca364dc79dec8b4183b3` |
| SHA-256 | `6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5` |
| SHA3-384 | `8ca75568e2d8f3ed9a33c3522f0b637e45874f4b6bc8a7d61db8c6d033366dbe1f49d3692af297b94321df2e577654e8` |
| TLSH | `T1D2833920793D2F27C0D8A57A52F78331B7E5760E1A72920DBD752F8EBB126C0285A375` |
| TELFHASH | `t1aa11ccb00a31a2116a19cbec48ed6722062d8302174aff33de3184aca4094ace33ad4f` |
| SSDEEP | `1536:MQ2zkNQF/p+WsejaR8cR+p1nbM8AvGnTmU1jB5EqABFr:ttNwQC68cRqevGTmK15bATr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_6483f9f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5"
    family = "Mirai"
    file_name = "6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:45"
  condition:
    hash.sha256(0, filesize) == "6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5"
}
```

### Sample 57: `61136fbada7c84d8`

| Field | Value |
|---|---|
| SHA-256 | `61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b` |
| Family label | `Mirai` |
| File name | `61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:41` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8522e0fe4b7da1eba9fcd143c94d332` |
| SHA-1 | `525657df1427242354a9028067f486504e7e9a33` |
| SHA-256 | `61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b` |
| SHA3-384 | `b232ee2270268a52c0773b2ce149953d89f3fecdb11302e5689f1a8e83d1597324ab969bd21ba06045941777559d8c5e` |
| TLSH | `T122737C03B9959F9BC1524AF8679388355723F8094FB71EFAE258EDF54107ACCB408BA1` |
| TELFHASH | `t1eb11ef700b31a2116a15cbec48ed6322122c8302174aff33de3184aca4080bce33ad4f` |
| SSDEEP | `1536:yakkxG/yg8ItKYk4UvpuXZofs3sjlw7vqLVXC9PsiyMEi:yjkUqgtacX6f+s5wTqLVXSzy1i` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_61136fba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b"
    family = "Mirai"
    file_name = "61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:41"
  condition:
    hash.sha256(0, filesize) == "61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b"
}
```

### Sample 58: `232c21d73a23a608`

| Field | Value |
|---|---|
| SHA-256 | `232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d` |
| Family label | `Mirai` |
| File name | `232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:38` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `504a0c83447dbb0b555475d3cbc82a42` |
| SHA-1 | `ae09541cd312af63724d26a0dec63ae3939e0533` |
| SHA-256 | `232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d` |
| SHA3-384 | `ae4cd222d8ffb7e97c81a5b9037eda7d89c8c26dc1ec67da44d0a523f80f099cd11346485c15588f49c145f19dc07712` |
| TLSH | `T1CC732A02735C9F5BE59A5DF028FB1BB047AAFD515AA2A144E80EFF854232FE2180DF54` |
| TELFHASH | `t16611cc700a25a2216a15cbec48ed6722162d8312574aff33de3184aca4090ace33ad4f` |
| SSDEEP | `1536:/m/zj7jn2KVBzzo5n8v4fRKg0/WnQD4Iq2LE6:G7CKXfo5nWIRKg0+ns4d2w6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_232c21d7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d"
    family = "Mirai"
    file_name = "232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:38"
  condition:
    hash.sha256(0, filesize) == "232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d"
}
```

### Sample 59: `98bd8b91be5753e8`

| Field | Value |
|---|---|
| SHA-256 | `98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4` |
| Family label | `Mirai` |
| File name | `98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:34` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6f140da02ed861c6655a1dee518ca16` |
| SHA-1 | `03dee36d67f9844bcfef44ad648453922da291ef` |
| SHA-256 | `98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4` |
| SHA3-384 | `ba887de84e5576a4037712473db0b53f6822442debe55f338360310e8ff4cb2a207d9b7b7eb528bf93a350a9c7ab7ea1` |
| TLSH | `T1D4A3A60D3F319FBEFBA8C53847F79920920437962AA2D5C5D16CFE111E60289782FB65` |
| TELFHASH | `t16f11ef700b31a2116a15cbec48ed6322162c8303174aff33de3184aca4080bce33ad4f` |
| SSDEEP | `1536:Xt2q+aSoWLyUiXgw80vSXGyydtU3JNLUkJk3XiIoXtduN:XQqkq806WyR3JNLUkG3XxKduN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_98bd8b91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4"
    family = "Mirai"
    file_name = "98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:34"
  condition:
    hash.sha256(0, filesize) == "98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4"
}
```

### Sample 60: `16ebf28843e6fb63`

| Field | Value |
|---|---|
| SHA-256 | `16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7` |
| Family label | `Mirai` |
| File name | `16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:31` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d271659c2689915b1014b2f8584e9e37` |
| SHA-1 | `befe11ee43f34ac9dff3d43b7c4928fbb5571b80` |
| SHA-256 | `16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7` |
| SHA3-384 | `773f0f587081f4b76fd5a016e38af2bc0e7284fb75a766178ffb1e96dcff1a81f8df93d5d9260577443a848e581073ef` |
| TLSH | `T182734B917901AE7EE08BE5F940E34B18BA22761185630A27B777FDD37A332D4B816F05` |
| TELFHASH | `t12c11c0700a35a2155915cfec48dd6366552c8302174aff33ee3184aca4084bce336e4f` |
| SSDEEP | `1536:jnkggTcTTcSX7r8SxSG+jQDF8hnhR30J4pa19VYnk8GOBD95i:otVfk59CnQOBDji` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_16ebf288
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7"
    family = "Mirai"
    file_name = "16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:31"
  condition:
    hash.sha256(0, filesize) == "16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7"
}
```

### Sample 61: `0cd9c142a5f37e25`

| Field | Value |
|---|---|
| SHA-256 | `0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d` |
| Family label | `Mirai` |
| File name | `0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:27` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff2ce82c4bfe00f9b52aa526803efaa7` |
| SHA-1 | `3c97880799c9a5585dafe5754129226fb937d50f` |
| SHA-256 | `0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d` |
| SHA3-384 | `ca8818404fbd96eaf4302f714d8cdf61724856018540164d91cb3486c2bd8fedf704f91c8ba5755f87e366a16d4c7b74` |
| TLSH | `T19F832981F98786F7C447097851E7B63E8A31E83A45728B9DEF9EBEB5DB236403101316` |
| TELFHASH | `t13611bd700a35a625a915caec48dd6362462d8716174aef33df3184ace4090add336d4f` |
| SSDEEP | `1536:NIyoZ949186+vQzkA/p4sCOBPTJK6lNafSe0j47hehXk:yyoZ94966sAhNCCLJK6lNaHY470Vk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_061_0cd9c142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d"
    family = "Mirai"
    file_name = "0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:27"
  condition:
    hash.sha256(0, filesize) == "0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d"
}
```

### Sample 62: `7bfd46035a8f80de`

| Field | Value |
|---|---|
| SHA-256 | `7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd` |
| Family label | `Mirai` |
| File name | `7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:24` |
| Reporter | `singulariti` |
| Tags | `elf, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `265be4f4925cd16351b6a59dc7ad0992` |
| SHA-1 | `d0aa91c9a130d9fec57179d7cf90d6ef6ef4ea8d` |
| SHA-256 | `7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd` |
| SHA3-384 | `68d22aa7eed84eb2a73e6f87d8aa070249926a3c5b6b399d6a543721e2406da0a0cc7e3dfc486c0203bc30f5a6c9e8e0` |
| TLSH | `T177E39E87BB0A5DA6D9410BF60BC78B8DABB351008F6BC7D77D0D6A381E625CE5D0A341` |
| TELFHASH | `t1162111219a3596106630deaceceda7a2412987125785af33df22c0dc941e09dd539d4f` |
| SSDEEP | `3072:rl6sup9DVsmA4xCweP4CJ2Bv1/gvqXrWsemWhOI:x6ZA4cP4sOgqisemWhOI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_7bfd4603
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd"
    family = "Mirai"
    file_name = "7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:24"
  condition:
    hash.sha256(0, filesize) == "7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd"
}
```

### Sample 63: `ec0a5777854fe637`

| Field | Value |
|---|---|
| SHA-256 | `ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423` |
| Family label | `Mirai` |
| File name | `ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423` |
| File type | `elf` |
| First seen | `2026-12-28 05:08:20` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d070e9ee8049bbaf2e6c93027d296c82` |
| SHA-1 | `95aee1ba4683284ed183356c23d3b958b33d85a7` |
| SHA-256 | `ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423` |
| SHA3-384 | `af7b41f10d954e5ac3fb1e93c5b8d8f9b082a5dce6eacd191554f28ddb69582262a2f502181c3cff86ebb9fe4b7c321b` |
| TLSH | `T13AD33B86EA409A13C0D61777FADF41493322DB54E3D7730689186FB43FC6A9A4E6360A` |
| TELFHASH | `t1861112711725a2216a24ceec88eda362022947121389ef33df32c4eca4090add636c4f` |
| SSDEEP | `3072:JFRuZucCIKIoLmpMguHcU7VUHalw7WguH0psfC7FrmjXEnUjOAWH40gwCJoF28+g:JFRuZuDIKIoLmpMguHcU7VUHalw7Wguq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_ec0a5777
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423"
    family = "Mirai"
    file_name = "ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:20"
  condition:
    hash.sha256(0, filesize) == "ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423"
}
```

### Sample 64: `de07d4b5daeacc35`

| Field | Value |
|---|---|
| SHA-256 | `de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816` |
| Family label | `unknown` |
| File name | `de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:04:15` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30bfe69b4d269a4d2600e179fbf72877` |
| SHA-1 | `2b6eebdcc5731b92575399610cea6b0fd8e9a161` |
| SHA-256 | `de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816` |
| SHA3-384 | `be1c86ea99085c4c05541004dd44380c59d7a3e7c3421640cc9eca62c2b16965aa815f0c6e4461e445e80d08af6e8da7` |
| TLSH | `T1CE1733BAA1EC1A24F67D127666CF6042DA35D9570E13BB983DDC64E78FF8B0600057E2` |
| SSDEEP | `393216:mIOLIG6Y4NZuRavGuOhcm0DaUGSx5s7BoQx0s2unEe:mIOMGSuRLukcmmavSxq7aw0+/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_de07d4b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816"
    family = "unknown"
    file_name = "de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:04:15"
  condition:
    hash.sha256(0, filesize) == "de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816"
}
```

### Sample 65: `66779a1d46429186`

| Field | Value |
|---|---|
| SHA-256 | `66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4` |
| Family label | `unknown` |
| File name | `66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:03:57` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `99e4bb88d522a958b5b4690535404c14` |
| SHA-1 | `aa89596181078fcf4d0f29fed4f39e2a411dfed1` |
| SHA-256 | `66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4` |
| SHA3-384 | `fd8ebc4d60e02f0d4110d6a1173ad8f7b6081fd72a2fb64acf77bdbcea4b26c9410aee405cf226fbaf1d11de1756762c` |
| TLSH | `T1AB173354A746746FDD8A853B80E8B5DA82B325010D73E22D31DF6E698F4822D43CEF67` |
| SSDEEP | `393216:YEN3TkSqKspLoglPKQt1Bu74tkpZw//qBHR4GZiWNZoL1jS3lyEr:YEVTovplKQtzgvpZg/qBHXNZoA3p` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_66779a1d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4"
    family = "unknown"
    file_name = "66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:03:57"
  condition:
    hash.sha256(0, filesize) == "66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4"
}
```

### Sample 66: `e006285e0ad7486c`

| Field | Value |
|---|---|
| SHA-256 | `e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332` |
| Family label | `unknown` |
| File name | `e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:03:34` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3350a0270862211bdf8a2a767e99a028` |
| SHA-1 | `7c80af20abb7734bfbb984710f78d14dadf6167f` |
| SHA-256 | `e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332` |
| SHA3-384 | `110d6901a9d22e00333c40b9b617e12d4efe16b62917f47946b3648adf6493aa9b25213118a633bd2f34fc5a930625a9` |
| TLSH | `T1A01733295AC00526FE538AFE118BD5B10591E248003E0F29B64F4E6DBFF6CAEED85D71` |
| SSDEEP | `196608:xsxHkHvEpowWA5Dhzlfyb/Xtmatq7zQgahDemcXqsuWoYcAC0jkhzpxJf+xP7bC2:X0oW5WznUElhDemcptRkb/GxTOTBkzEk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_e006285e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332"
    family = "unknown"
    file_name = "e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:03:34"
  condition:
    hash.sha256(0, filesize) == "e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332"
}
```

### Sample 67: `d55eb9bc76912ea2`

| Field | Value |
|---|---|
| SHA-256 | `d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c` |
| Family label | `unknown` |
| File name | `d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:03:15` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74f0e4eaac52f5dbad61beab4d4b98fd` |
| SHA-1 | `1790077fc0d31dc49791224a025313dae88c4e10` |
| SHA-256 | `d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c` |
| SHA3-384 | `14c106a7c5fefbed15f0af96301671afa73783c84cee7bda2bcd7a6a986ed085cc1ff70aea66d5fc22aff5bb278566e0` |
| TLSH | `T14A1733BF9B9B120BC469187C3DB2D8A032A1F22A48C599743BFCF159FFF1145E556888` |
| SSDEEP | `393216:XpLbTg1F726zjKuC00o1SKPG2Txp+6PqA8a+MwUvEJ:501hT30QQ2uAH8tQg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_d55eb9bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c"
    family = "unknown"
    file_name = "d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:03:15"
  condition:
    hash.sha256(0, filesize) == "d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c"
}
```

### Sample 68: `f6b90baccb311f80`

| Field | Value |
|---|---|
| SHA-256 | `f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532` |
| Family label | `unknown` |
| File name | `f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532.apk` |
| File type | `apk` |
| First seen | `2026-12-28 05:02:51` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5239a0c0123ac8a50af6527469d2eaec` |
| SHA-1 | `5b6d896d60b9fcba9f649d02917c512d7530be30` |
| SHA-256 | `f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532` |
| SHA3-384 | `f653a92b96d7336c00c64b992a9520643d8955c72524f4f24f16bc48c472904b3e9880ae86979189174cd5c6060d2e84` |
| TLSH | `T150173347057459B8EF1B247E02DB6558EF9B66C2CA4A80F233AF4F040BB58D51FE096E` |
| SSDEEP | `393216:7BnLLgo4NcFKx41XhiJr6sULB9hIpBIHIhOisshks4TLEY:7BnLko4Nh4biJrmNWDA3Rp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_f6b90bac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532"
    family = "unknown"
    file_name = "f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:02:51"
  condition:
    hash.sha256(0, filesize) == "f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532"
}
```

### Sample 69: `7901710c6cc15c34`

| Field | Value |
|---|---|
| SHA-256 | `7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7` |
| Family label | `unknown` |
| File name | `7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:52:29` |
| Reporter | `tajapps` |
| Tags | `apk, RatHatdropper, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07885fe8be2d73453a468d1e188fbd99` |
| SHA-1 | `ed26951c97c53dbbd25cd200a6c61d6170f43696` |
| SHA-256 | `7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7` |
| SHA3-384 | `f1ec181d98db8f0f4711e5c0d474f3e70ca063d539a83ec64b6955cd9402a28b6ad6f853415f5d5a958d7c1bd0552862` |
| TLSH | `T1EEB60257FF84987AF4F3833648726721E90B9C318B53968B9914323868B76D41F89EDC` |
| SSDEEP | `196608:8gxBZhUtVIK0X2hNPIoviUCjwCLOiAOerwTtm9sOZMsW12R:8gdhUtVIdX2fvZ+yFwTo9sOZMsWAR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_7901710c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7"
    family = "unknown"
    file_name = "7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:52:29"
  condition:
    hash.sha256(0, filesize) == "7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7"
}
```

### Sample 70: `5b66c85cac0de15d`

| Field | Value |
|---|---|
| SHA-256 | `5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c` |
| Family label | `unknown` |
| File name | `5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:52:13` |
| Reporter | `tajapps` |
| Tags | `apk, RatHatdropper, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3f72550b3d63fafa86363b2fc6496a8` |
| SHA-1 | `ece58e3d102c527fbc42727582234a2a1662b739` |
| SHA-256 | `5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c` |
| SHA3-384 | `6416d2c3f02b3521502724590651d21324bede47696d3aa6ae0662b8d6dfd9af07d40eefa10ec4ffc6bab86b276e99f7` |
| TLSH | `T1CCB60297FF88A97AC4F383350876662169079C218B53E2C79914763C68F76D06F89ECC` |
| SSDEEP | `196608:8uO9LHH29BFYhc5A4ZWm+OtOhrBbGEwz8sjlrMArn7xSo80Wrf4zbIb:8umHc2hc5A4ZDNOhrB/k8QlrbzNRUrfz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_5b66c85c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c"
    family = "unknown"
    file_name = "5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:52:13"
  condition:
    hash.sha256(0, filesize) == "5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c"
}
```

### Sample 71: `483b769e8aaef5d1`

| Field | Value |
|---|---|
| SHA-256 | `483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a` |
| Family label | `unknown` |
| File name | `483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:51:51` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1245a9e02cdac5da75ecf6e4457cc14` |
| SHA-1 | `fda1c1ee30416c82b58c3cc9382218a0a1a6d52f` |
| SHA-256 | `483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a` |
| SHA3-384 | `28a739954116fd3b70383495f0bc9557223299518fb12290b93724747866b836dc3cc5c551a835933f725f4250d01f55` |
| TLSH | `T15917336CBA62D991CE2211F9468D352856F583B63F0A259E3F3D609BDF4050E7A03DF8` |
| SSDEEP | `393216:acaKs2s23brOL3tGZVWhMIXmdU4yAO1cOnlvpcvu9iiE4:x5s2ctGZVWhMIWdU4zcllqKN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_483b769e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a"
    family = "unknown"
    file_name = "483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:51:51"
  condition:
    hash.sha256(0, filesize) == "483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a"
}
```

### Sample 72: `41c552c1be3f417e`

| Field | Value |
|---|---|
| SHA-256 | `41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061` |
| Family label | `unknown` |
| File name | `41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:51:29` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96e17f41de6512bd2430fea2b4b4e118` |
| SHA-1 | `a781925657061f478888a4628c60a17f896e49ef` |
| SHA-256 | `41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061` |
| SHA3-384 | `6d4e9dbbe6901a06cbfbc8de5c367a3583e5e7e60ca4aee1075694666baa40ddf4314c3a378e56a0f23567e7b8209034` |
| TLSH | `T1E8C63377C78AD9B7F41315308C5223629A9C8AF2D5501B7F2DEF404AF2E6A6BC741A4C` |
| SSDEEP | `196608:9orxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMO:iVPyT0kdZ41wgI2hY0o6d1RCo91VZVRV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_41c552c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061"
    family = "unknown"
    file_name = "41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:51:29"
  condition:
    hash.sha256(0, filesize) == "41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061"
}
```

### Sample 73: `580a26e19487c38c`

| Field | Value |
|---|---|
| SHA-256 | `580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2` |
| Family label | `unknown` |
| File name | `580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:51:09` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cd436c9b0ba51c22280a81a78d4000d2` |
| SHA-1 | `9e73cd8970e30aa4b8981d3f01d8124003eccaf4` |
| SHA-256 | `580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2` |
| SHA3-384 | `83cb0fc41753612dca6474f7e7ceb19c4c3023881658f252fdf6f2ab8d4eeb8b24ddaead6e20e18a72085e8998e2ef2f` |
| TLSH | `T1501733A4C6AE0740C823997F98ED5F9B412143AA47937E7476AC783FCBD9815FB46308` |
| SSDEEP | `393216:95Qoaxvzn0EWXX79PdREGc7NKSLk/dVFobmt/VieMIIw3qq7qEv:95VaKEWXXJFREGSHwDv/ge93qOz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_580a26e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2"
    family = "unknown"
    file_name = "580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:51:09"
  condition:
    hash.sha256(0, filesize) == "580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2"
}
```

### Sample 74: `51ec8b3cc6a708e6`

| Field | Value |
|---|---|
| SHA-256 | `51ec8b3cc6a708e6fe53f1bf6ce7dd1804af0f05ea1e4c4f51775c762249a976` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-28 04:49:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f374bb9d0a6b645ffdd55d24b5aebd34` |
| SHA-1 | `7e0ed37f1d19b0e3648db71502d4917fd00b5159` |
| SHA-256 | `51ec8b3cc6a708e6fe53f1bf6ce7dd1804af0f05ea1e4c4f51775c762249a976` |
| SHA3-384 | `5a356f8c4b2719be799b44a564f27478d18745f0c50491fabf9bccee54465cef4722ab4d7f1557d1d0a2234065d59683` |
| TLSH | `T106556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSW:SDjxB4m5n8XlaPWi+d+a4TjxQP44` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_51ec8b3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51ec8b3cc6a708e6fe53f1bf6ce7dd1804af0f05ea1e4c4f51775c762249a976"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-28 04:49:04"
  condition:
    hash.sha256(0, filesize) == "51ec8b3cc6a708e6fe53f1bf6ce7dd1804af0f05ea1e4c4f51775c762249a976"
}
```

### Sample 75: `da18baa027fb4afe`

| Field | Value |
|---|---|
| SHA-256 | `da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e` |
| Family label | `Mirai` |
| File name | `da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e` |
| File type | `elf` |
| First seen | `2026-12-28 04:42:49` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `84d4936dc36ad41def14f64937dfe014` |
| SHA-1 | `ff414c560212db9dffb4316e638db74eca6ed8de` |
| SHA-256 | `da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e` |
| SHA3-384 | `ef63c6af7776996a5bbcd4c3a9e7bfea20b227e6bca112309f6cde4e0470a1e9bcba146ee10d3160e290f75a055ecd1f` |
| TLSH | `T1F3543A8AFD80AF25D5C1227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJ:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_da18baa0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e"
    family = "Mirai"
    file_name = "da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e"
    file_type = "elf"
    first_seen = "2026-12-28 04:42:49"
  condition:
    hash.sha256(0, filesize) == "da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e"
}
```

### Sample 76: `bbf3afa48ff6ccf8`

| Field | Value |
|---|---|
| SHA-256 | `bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364` |
| Family label | `Mirai` |
| File name | `bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364` |
| File type | `elf` |
| First seen | `2026-12-28 04:42:21` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `adf0392653061ef0bce2cda57b9005cd` |
| SHA-1 | `3ba431807c4ef5fa891e2859ec93a23455a755ad` |
| SHA-256 | `bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364` |
| SHA3-384 | `7572650f82dff004ad0872e82a8fdca0d367a18019a77a6e2311c48e3ef06713421a653fceba6987ca7ffbbe2276a1b5` |
| TLSH | `T15644398AFD81AF65D5D0227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOf:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_bbf3afa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364"
    family = "Mirai"
    file_name = "bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364"
    file_type = "elf"
    first_seen = "2026-12-28 04:42:21"
  condition:
    hash.sha256(0, filesize) == "bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364"
}
```

### Sample 77: `a91f148d1e985057`

| Field | Value |
|---|---|
| SHA-256 | `a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502` |
| Family label | `Dakkatoni` |
| File name | `a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502` |
| File type | `elf` |
| First seen | `2026-12-28 04:41:51` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, Dakkatoni, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1efb98e9c33c0ff72a017ae323a7fe91` |
| SHA-1 | `0e39813f72c80a4c854875201950edb3355f20b1` |
| SHA-256 | `a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502` |
| SHA3-384 | `de93acbf7bd75e5d99ee09fd91b6710e400472987e5993a5d0f1dde303a1c4c3b763ae0a44a608d0d6eb1a47a4b8b2dc` |
| TLSH | `T13ED3124AEF369C1ECF401EB21ADB4F8E9C6D796B41CBF4A4B9C1818F13A11C97D12114` |
| SSDEEP | `3072:phNlHuBafLeBtfCzpta8xlBIOdVo3/4sxLJ10xia:p3lOYoaja8xzx/0wsxzSia` |

#### Technical Assessment

- The sample is tracked as `Dakkatoni` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Dakkatoni_077_a91f148d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502"
    family = "Dakkatoni"
    file_name = "a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502"
    file_type = "elf"
    first_seen = "2026-12-28 04:41:51"
  condition:
    hash.sha256(0, filesize) == "a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502"
}
```

### Sample 78: `69d7760771426c10`

| Field | Value |
|---|---|
| SHA-256 | `69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6` |
| Family label | `Mirai` |
| File name | `69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6` |
| File type | `elf` |
| First seen | `2026-12-28 04:41:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ebdc04aa3519d3198ae65a17d09eae74` |
| SHA-1 | `2d409bdcae76f70457f56c7ff05dc9c2e412fd15` |
| SHA-256 | `69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6` |
| SHA3-384 | `a79f0d72f6fcfca7d4e8104e73f0ef596802218c365b32ca2207aa41d7d2f5af06b02934000d9724256d237341dee05c` |
| TLSH | `T192543A8AFD81AF25D5C5227BFE2F428A33131BB8D2EB71129D145F24768A94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOJX:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_69d77607
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6"
    family = "Mirai"
    file_name = "69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6"
    file_type = "elf"
    first_seen = "2026-12-28 04:41:20"
  condition:
    hash.sha256(0, filesize) == "69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6"
}
```

### Sample 79: `6db824dc9e16f38d`

| Field | Value |
|---|---|
| SHA-256 | `6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db` |
| Family label | `unknown` |
| File name | `6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:40:42` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f92ebbe81486310cb4ed4c64b967c6f0` |
| SHA-1 | `b0b379b85f20b74d9ab09f4ffebfe293bbd742c2` |
| SHA-256 | `6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db` |
| SHA3-384 | `fd1871779420971c251b390c885df78c6c80eb55a3793ddf4781f296b9f95196caf76099b2e87d83ed9a4d7616ec772e` |
| TLSH | `T16D1733366FB20124E83ACD3D6ED567C1106BC22599865F27BB1F3098CFF9AC5A836D14` |
| SSDEEP | `393216:f7p/TsT2uPd/uZ3CG+8FuhZjD2gSIH/B6G0hO8R02OWE7:f7+CqmZ31FuhpKgHZ6NDRO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_6db824dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db"
    family = "unknown"
    file_name = "6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:40:42"
  condition:
    hash.sha256(0, filesize) == "6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db"
}
```

### Sample 80: `9e689c80a2aa7d15`

| Field | Value |
|---|---|
| SHA-256 | `9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6` |
| Family label | `unknown` |
| File name | `9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:40:12` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `048be5023a68a96325cc27860fe5c396` |
| SHA-1 | `11f2e63f38e96c22c321c84954c494a0495566bd` |
| SHA-256 | `9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6` |
| SHA3-384 | `17b76611b4bf4469ade4d651ba438122071a164ac0d09416cb2d421d34e62da04f02ad990374224c09e897bb0b62c23c` |
| TLSH | `T1311733D6324C1840CA63EEB3139A80421A73403765A2563B3F6EDA95DF91CDBBF597B0` |
| SSDEEP | `393216:qZf5RnuDkiwgN8IH6y02gFWwCqlVfTuM7ynqceRrR4mEC:qZfbnuwAOIay02MfvfTuM7pcSrRZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_9e689c80
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6"
    family = "unknown"
    file_name = "9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:40:12"
  condition:
    hash.sha256(0, filesize) == "9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6"
}
```

### Sample 81: `561aefa69206a118`

| Field | Value |
|---|---|
| SHA-256 | `561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06` |
| Family label | `unknown` |
| File name | `561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:39:40` |
| Reporter | `tajapps` |
| Tags | `apk, BTMOBRATpackeddropper, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f9cc6b00867e4f88da9be796d9ebc8ab` |
| SHA-1 | `89cb9d17f4216a5b376b0f3684e2e76c314ee464` |
| SHA-256 | `561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06` |
| SHA3-384 | `38f45f1605b08af5f2e5c06c74680555f2ccc6af9a9692807069f4094c5b17230d8ff4c570dc53113eec4eea8bd818ca` |
| TLSH | `T1A5A60157FB89997AC4F383320836A721694B9C358B53D2CB9914323C68F76D45E89ECC` |
| SSDEEP | `196608:oUKWCVxY1tfhyAeBvHoE3JrQ8W59x5ALpvmdggzn:wWCE1nybI6rQxrEvtcn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_561aefa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06"
    family = "unknown"
    file_name = "561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:39:40"
  condition:
    hash.sha256(0, filesize) == "561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06"
}
```

### Sample 82: `71508dc42e0c6510`

| Field | Value |
|---|---|
| SHA-256 | `71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd` |
| Family label | `unknown` |
| File name | `71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:39:28` |
| Reporter | `tajapps` |
| Tags | `apk, RatHatdropperpayloadunidentifi, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b90d2ed2db5fc313c34ea9ec9e400ca` |
| SHA-1 | `6f4d50698d07b0f84755ba38c1b62c1aa0190bce` |
| SHA-256 | `71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd` |
| SHA3-384 | `ba4195d7a603e108bf2f8a11987f5284eefe256b9ff5f1b5d3142809ef12aa06cc57134a298bd88854c614a942c294f5` |
| TLSH | `T127B60257FF88A97AF4F2833248725321E90B9C318B5396879914727868F36D51F89ECC` |
| SSDEEP | `196608:9d9F21i4UbqcHQW7lRt12YtC4cLLo/GF++kThuVP77Jw7oF:F2mlwcBAthV9pF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_71508dc4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd"
    family = "unknown"
    file_name = "71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:39:28"
  condition:
    hash.sha256(0, filesize) == "71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd"
}
```

### Sample 83: `22f209d0c6d15e56`

| Field | Value |
|---|---|
| SHA-256 | `22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0` |
| Family label | `unknown` |
| File name | `22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:39:11` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `176dc2245041efd9da2295e0a693156c` |
| SHA-1 | `8ea0da7d43b85db49a4e549d00449de483be9593` |
| SHA-256 | `22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0` |
| SHA3-384 | `5941068dacb3e754f3ba7bfe5012b1131f0a6055160f2feb57129fe475c77f569d681ab7cce37ae355e5ec69e02bf6ec` |
| TLSH | `T1FDD61252FF49483AD8B62475535A133076226DA88BE193C7AA04B71C7DB36D88F7DBC0` |
| SSDEEP | `393216:UD+MQru9+/QBmA0Xx3owTSMpKye1/ESDRdRyQkNPZ:dMQksmmA0RHW6Kye1/EUjRyQaPZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_22f209d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0"
    family = "unknown"
    file_name = "22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:39:11"
  condition:
    hash.sha256(0, filesize) == "22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0"
}
```

### Sample 84: `ac1adf38d546e930`

| Field | Value |
|---|---|
| SHA-256 | `ac1adf38d546e930f2082baf646eb634127b6f19c9e12ad13413756ed84d6f91` |
| Family label | `unknown` |
| File name | `macho_ac1adf38d546.bin` |
| File type | `macho` |
| First seen | `2026-12-28 04:29:33` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fcc35a98e489ec30ee71e4658b4ae790` |
| SHA-1 | `97a8adc19a540926e171a2d8c90101433571d953` |
| SHA-256 | `ac1adf38d546e930f2082baf646eb634127b6f19c9e12ad13413756ed84d6f91` |
| SHA3-384 | `a5c7bd9fe3536775aec5ad06b4f1a45accd836c7529df9402593eab91de40766e7d143886c5f25b1c8887a0cbb858d45` |
| TLSH | `T198061204E7E392BEE9D519325C395F14A830AE850A4CFAFA0274E7772D32E037A97574` |
| SSDEEP | `49152:UP/KLVL4JPv17i3m0qzk//+SxptN8Dmxj7cBKw66IdsHXVlGXP5hDihOySzkd:UPaxptuDmxIBKw66IK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_ac1adf38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac1adf38d546e930f2082baf646eb634127b6f19c9e12ad13413756ed84d6f91"
    family = "unknown"
    file_name = "macho_ac1adf38d546.bin"
    file_type = "macho"
    first_seen = "2026-12-28 04:29:33"
  condition:
    hash.sha256(0, filesize) == "ac1adf38d546e930f2082baf646eb634127b6f19c9e12ad13413756ed84d6f91"
}
```

### Sample 85: `41fa00f9bd3d8cb4`

| Field | Value |
|---|---|
| SHA-256 | `41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f` |
| Family label | `unknown` |
| File name | `41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:28:14` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `432be38080b24a6e5a26e341475fd69b` |
| SHA-1 | `15b09e8f50b915ca02208d744c2eddb43bc141c2` |
| SHA-256 | `41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f` |
| SHA3-384 | `febc4f8fb7277753c2f0181efa8443e6004fedabb98e3a8dfd02d47aab3b5a584f27d06c94d06ffb906e4ef75ff7ee1e` |
| TLSH | `T17717335C21AA1217F468C73BF8E6A98B7EB30A87F29576547D0D20634F89C5FB2F0524` |
| SSDEEP | `393216:MZBGG8AMEE7RBdfa7eH//prbdftK9ndvtwtEXSzV3hbsraEu:UBzdMEh7A//rtandkeORwS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_41fa00f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f"
    family = "unknown"
    file_name = "41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:28:14"
  condition:
    hash.sha256(0, filesize) == "41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f"
}
```

### Sample 86: `5883720b80a755af`

| Field | Value |
|---|---|
| SHA-256 | `5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857` |
| Family label | `unknown` |
| File name | `5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:27:56` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b899e12eacac5cb77a827d5407ba2d0` |
| SHA-1 | `28f8649b034c239573c557cf7f44b23352b045a2` |
| SHA-256 | `5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857` |
| SHA3-384 | `1cf408b6b24b2645b362a9c84c5e35d946739f1bfd6378a048f82f5f8d62939d09275181646acb2b87a460c3c87df7b2` |
| TLSH | `T1C51733BC1B862569DAF220F4938F999A521AA10B0311F19C3E8CB567DFE715FED40F84` |
| SSDEEP | `393216:TY91NnAAawG2VRBt52nnRgnKCBjXXwE7b24CDQTJrYJvj9Ee:qF8wG2Z2nRgV1w54CDQ9Mvp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_5883720b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857"
    family = "unknown"
    file_name = "5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:27:56"
  condition:
    hash.sha256(0, filesize) == "5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857"
}
```

### Sample 87: `a945d1d14d7c226d`

| Field | Value |
|---|---|
| SHA-256 | `a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4` |
| Family label | `unknown` |
| File name | `a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:27:36` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff236e24419eaafb2794083479fb9b58` |
| SHA-1 | `f56f98e5ca1be34889e6e414924a0d60319814c8` |
| SHA-256 | `a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4` |
| SHA3-384 | `ad94c3f980c28c81dbdfedc2d794a81f089779f3ec4caebe665ad66e788831afe5a7491b45a34bb575d8c8b8496baeb4` |
| TLSH | `T13137330E01F63D9CD5A1EEB834E526216B25626C9B8A1C1C7821CB951F73F5CECB8DD8` |
| SSDEEP | `393216:Mz1esa9uCZTg+jmwVog/QChS11A2juFXKEDXVccURtUkKnXcQG4jPHiPvuCjtap:M0rd55FQChS1a2YaAqtxKnMOjPHiPvuN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_a945d1d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4"
    family = "unknown"
    file_name = "a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:27:36"
  condition:
    hash.sha256(0, filesize) == "a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4"
}
```

### Sample 88: `065f78901db0c410`

| Field | Value |
|---|---|
| SHA-256 | `065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc` |
| Family label | `unknown` |
| File name | `065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:27:07` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41c8889c8c1c863ff2aee5deac41a9c6` |
| SHA-1 | `d48f2829577021d2ce9e7ae1adac00316e0cfb82` |
| SHA-256 | `065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc` |
| SHA3-384 | `00f2aa3d3fa7f9a1bc83d434e961ada9c7c24fa1b868be6f62366e133bd9278171f211188a803a1060534fa4b28a6d86` |
| TLSH | `T1E3D61242FF49483AD8B65474671E533072266D988BE293C7A604B31C68F7AD88F7DBD0` |
| SSDEEP | `393216:EDMvywoxwY/DgAuv0gF7ahk/M6FKyQGi/:LKw4wOD08juKyQJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_065f7890
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc"
    family = "unknown"
    file_name = "065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:27:07"
  condition:
    hash.sha256(0, filesize) == "065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc"
}
```

### Sample 89: `0bda897ff59f5a89`

| Field | Value |
|---|---|
| SHA-256 | `0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b` |
| Family label | `unknown` |
| File name | `0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:26:48` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a2ed9116de6c3b2229ffd2a284d3dde0` |
| SHA-1 | `0a28b32279c31ef8d0abb64ee27192cbdfdb8e91` |
| SHA-256 | `0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b` |
| SHA3-384 | `bf79b7953ac0877253e62f12f5f77dcc3d7509cc01157dae5f369aa008ab467ba17248af712335f46042b8e2cd017981` |
| TLSH | `T1CBD61252FF49883AD8B66475531E133172126CA88B9193C7AA04B72C7CB76D88F7DBD0` |
| SSDEEP | `393216:dDziWt2g+IfULBIajCatSiXxOfB7UBrlOyQ7FhjpVZ:rEjC1kYfBG0yQ7vZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_0bda897f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b"
    family = "unknown"
    file_name = "0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:26:48"
  condition:
    hash.sha256(0, filesize) == "0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b"
}
```

### Sample 90: `d7268479bee3b257`

| Field | Value |
|---|---|
| SHA-256 | `d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1` |
| Family label | `unknown` |
| File name | `d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1.exe` |
| File type | `exe` |
| First seen | `2026-12-28 04:18:11` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37adac890c32d24936af20e1ae1e680f` |
| SHA-1 | `8a2a671b10902ab9818c289bd627a7db5dc3ae63` |
| SHA-256 | `d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1` |
| SHA3-384 | `19bc866200118533cf45305a5fee1497db8d85bddab08adde5cb2ef65a6a1d56e9d44ea5a57b9954da82fb4085640c21` |
| IMPHASH | `e3cb25c049393f5f4e65b11d0727d0df` |
| TLSH | `T135E54B43BE8A0DD7DACB67B431D362312338BD5546C9AF2B3648C630BA036D17D5AB46` |
| SSDEEP | `49152:sPAew4OFQ1BsaPEk4wpK+qrkddLAgUmJt5canJ+d0M1Y3lrh:sU9k4wpK+qAddLAQJt5cIJ+d0M1Y3lrh` |
| ICON-DHASH | `70c8aaeaaa92c8f5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_d7268479
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1"
    family = "unknown"
    file_name = "d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:18:11"
  condition:
    hash.sha256(0, filesize) == "d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1"
}
```

### Sample 91: `62f6325a5ea090e6`

| Field | Value |
|---|---|
| SHA-256 | `62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31` |
| Family label | `unknown` |
| File name | `62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31.exe` |
| File type | `exe` |
| First seen | `2026-12-28 04:18:05` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b25f145c3759f3e69eb91623b2a59ea` |
| SHA-1 | `e329197b7489b2f7372b291abcb713a062653289` |
| SHA-256 | `62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31` |
| SHA3-384 | `61c0262d1c7435899982d226a9351a23befedc0fe9da7e9414d0a3fbd4ea218fe1359824873b6127645807ea9226b894` |
| IMPHASH | `8774e88a228b651664c06833175738f5` |
| TLSH | `T16AE55B43BECA0D97DAC767B435D362312338BD5546C9AF2B3648C630BA036D17E4AB46` |
| SSDEEP | `49152:iJ5ZueyOBpwqwpK+q+u0MdLAAgpNa5clORUqqIpGrED/:iDXwqwpK+qyMdLArNa5cQRUqqIpGrED/` |
| ICON-DHASH | `70c8aaeaaa92c8f5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_62f6325a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31"
    family = "unknown"
    file_name = "62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:18:05"
  condition:
    hash.sha256(0, filesize) == "62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31"
}
```

### Sample 92: `4663656f0f0702b2`

| Field | Value |
|---|---|
| SHA-256 | `4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40` |
| Family label | `unknown` |
| File name | `4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40.exe` |
| File type | `exe` |
| First seen | `2026-12-28 04:17:57` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c34a101dffcb1d969c948564d5a1602` |
| SHA-1 | `d91000d6c68277b6b6a0348e571b380c554d3635` |
| SHA-256 | `4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40` |
| SHA3-384 | `0933beb787785f291fa4e0d20ed66638de8cad76849289a30d1cac0e8b1c3f246281017641bd74f7316c4387d00898ef` |
| IMPHASH | `632f3a43f40b70cdadcdef19fc0027fb` |
| TLSH | `T1BAE54C43BE860E97DAC767F435D3A3312338BD4546C9AF2B3548C630BA036D16E5AB46` |
| SSDEEP | `49152:8my8WsjJoVWogdbZtCMdLAcavtC5cZnVO8qqIpQuXUU:23TobiMdLAXtC5c1VbqqIpQuXUU` |
| ICON-DHASH | `c6c0e0e0f0f8ecb4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_4663656f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40"
    family = "unknown"
    file_name = "4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:17:57"
  condition:
    hash.sha256(0, filesize) == "4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40"
}
```

### Sample 93: `c3a8bc1f32c6b924`

| Field | Value |
|---|---|
| SHA-256 | `c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239` |
| Family label | `ConnectWise` |
| File name | `c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239.msi` |
| File type | `msi` |
| First seen | `2026-12-28 04:16:57` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f5069c7be82b51834542f37d20e638c8` |
| SHA-1 | `6486e626a2ca96aff45a49982bb962703e133b18` |
| SHA-256 | `c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239` |
| SHA3-384 | `3f6ce590fe54239c7e2549b1ecc2a3db8c49442e1ef138862000da5812c3bb968006d42c2fd5ca779466aeefc6f65260` |
| TLSH | `T153A6232027F99129F1FA0639EE3992B529767D10DB23C16F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:/MOo/K6Sdr3t5iCFKpj10iMOo/K6Sdr3t+MOo/K6Sdr3tVMOo/K6Sdr3t:/yK6cX1K70iyK6cUyK6cryK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_093_c3a8bc1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239"
    family = "ConnectWise"
    file_name = "c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239.msi"
    file_type = "msi"
    first_seen = "2026-12-28 04:16:57"
  condition:
    hash.sha256(0, filesize) == "c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239"
}
```

### Sample 94: `558105cad4feec28`

| Field | Value |
|---|---|
| SHA-256 | `558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f` |
| Family label | `ConnectWise` |
| File name | `558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f.exe` |
| File type | `exe` |
| First seen | `2026-12-28 04:16:48` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e761b8248cb82598884494fe01a09fb4` |
| SHA-1 | `b19a54788c70dcdf30b839c46fa22ce79fe1d53c` |
| SHA-256 | `558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f` |
| SHA3-384 | `464aa94bd168f8e4293580fa752359b99d752b5a06db6ff296cde6607cabffe707031a76eff61e862def9a6f639df09b` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T168D61211B3EA44B5D2BB0A38D8BA92659631BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:tGYfefPCT8f9haOTmKqssj3T8f9haET8f9habT8f9hal:tRK9hakm9ssbK9haEK9habK9hal` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_094_558105ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f"
    family = "ConnectWise"
    file_name = "558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:16:48"
  condition:
    hash.sha256(0, filesize) == "558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f"
}
```

### Sample 95: `ee28e40ff49e2c11`

| Field | Value |
|---|---|
| SHA-256 | `ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda` |
| Family label | `unknown` |
| File name | `ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:16:32` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58c1d98802e68d3acd3a1b03b25faa66` |
| SHA-1 | `8d6160b202ec8a35f5ebcf10e2cb863f3979ff22` |
| SHA-256 | `ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda` |
| SHA3-384 | `7b756418cce2230feb30a03d6818bd882d051caf9496c05a05f72dc3cc28e1a22d1f33e3622ede925441458373462483` |
| TLSH | `T1B3C63377C78AD9B7F40315308C5222729A9C4AF2D6501B7F2DEF404AF2E6A6BD741A4C` |
| SSDEEP | `196608:IQrxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMG:bVPyT0kdZ41wgI2hY0o6d1RCo91VZVR9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_ee28e40f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda"
    family = "unknown"
    file_name = "ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:16:32"
  condition:
    hash.sha256(0, filesize) == "ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda"
}
```

### Sample 96: `8d4a1106dc5671ba`

| Field | Value |
|---|---|
| SHA-256 | `8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c` |
| Family label | `unknown` |
| File name | `8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:16:13` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `97f0bad46007e0e4e30be05542f7cbb7` |
| SHA-1 | `5c37619abf56eebc65e17c2ee9283be97e2d38c4` |
| SHA-256 | `8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c` |
| SHA3-384 | `b30a5deeffd7f29dae8e4f349b850dd2fb0b12cbb8b622b71ba4cadad8ed761a886431a9d2d8e6298663c7a646001fc6` |
| TLSH | `T1C617339078AA879CDC233EBB32B59242B433C923960B11757D4E551BFFA96C787D2702` |
| SSDEEP | `393216:IWBTtpzvLDlDvf3I/0p9d0g0YMwOhAm6DYi7bb5ysEI:DTtVDxvf350KOumvsbFyC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_8d4a1106
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c"
    family = "unknown"
    file_name = "8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:16:13"
  condition:
    hash.sha256(0, filesize) == "8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c"
}
```

### Sample 97: `5122b143579a77c6`

| Field | Value |
|---|---|
| SHA-256 | `5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf` |
| Family label | `unknown` |
| File name | `5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:15:50` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8110c6b806569584245d05ce36ab3fc` |
| SHA-1 | `66199fcc0c1dd88daacacccce66e1ef3f237fc3c` |
| SHA-256 | `5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf` |
| SHA3-384 | `6499c4172dfed1728b7174f696c594646aac1d925938e72034db1eed6ed3692d5a979371db6048bb0999dc4d43efd94b` |
| TLSH | `T1501733079E70AB09F3E3C33F639C6E0B23A284DB99DF3477BB2C86728B459445581695` |
| SSDEEP | `393216:DrcT0ZGNiMLZHiIcxH4P4lv9Pb8Hp7m8h9QCTrtpnywE9:DrcTxicZHiUymp7Ph9QCtS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_5122b143
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf"
    family = "unknown"
    file_name = "5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:15:50"
  condition:
    hash.sha256(0, filesize) == "5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf"
}
```

### Sample 98: `4470c8f74eba0aa9`

| Field | Value |
|---|---|
| SHA-256 | `4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df` |
| Family label | `unknown` |
| File name | `4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:15:29` |
| Reporter | `tajapps` |
| Tags | `apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7852f5dc0bf43ab87a88545402893e95` |
| SHA-1 | `1ef4357e9279067c779b814b4324fcaf11fa9398` |
| SHA-256 | `4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df` |
| SHA3-384 | `8417bf7f5b9d31e771cc40bc1581e4f08e3ed7e2bf7f44a9a32ff5076326400749de8bd52312284dfeef321171b34d9c` |
| TLSH | `T1F3373342EBC269F6DB0ED4B29BDBC241A2D66B9CDA9CB0FC87160F470C9C5944DF2644` |
| SSDEEP | `393216:uz1ON1Xrhg6XudqymOQO496DV4UU0hL+bidhPfGS2xEX+HXLQYoaSHD+zENMnAvC:u0XXrhmQSaUUyqMH6EX+sYYHQNnAa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_4470c8f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df"
    family = "unknown"
    file_name = "4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:15:29"
  condition:
    hash.sha256(0, filesize) == "4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df"
}
```

### Sample 99: `6443d71729f9e9d1`

| Field | Value |
|---|---|
| SHA-256 | `6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248` |
| Family label | `unknown` |
| File name | `6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248.apk` |
| File type | `apk` |
| First seen | `2026-12-28 04:15:05` |
| Reporter | `tajapps` |
| Tags | `Androiddropper, apk, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eada9b0d85ee67ccc0b6ec100c26bc8e` |
| SHA-1 | `8082d4adb3fa1e99e60ece60302ff52185055e92` |
| SHA-256 | `6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248` |
| SHA3-384 | `82edff6773d81a842e306d64d6a75e8cd7ac7896227805a9ad50ac86a0f8ec87571c30248139ba5fc71fa8a16625e05d` |
| TLSH | `T1B81733DABF226A6FC60022BC2AC79954A383D14B7FB39907BAAC61475F4DC55E141CCC` |
| SSDEEP | `393216:Y7fUNDjawprZGerMmuoD/yEcWS64eVBbOFEQ:ukJpVGkLDlzfi/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_6443d717
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248"
    family = "unknown"
    file_name = "6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:15:05"
  condition:
    hash.sha256(0, filesize) == "6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248"
}
```

### Sample 100: `6c273a0cbbc468ba`

| Field | Value |
|---|---|
| SHA-256 | `6c273a0cbbc468ba7761f61cac5b9ddab15bbcc3e8520eef1e37bdb533017c96` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-28 04:09:26` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9eb09324a07c256468f796c08d73359` |
| SHA-1 | `376e3da8125c2e317a7d94eb293b221a83cd5ded` |
| SHA-256 | `6c273a0cbbc468ba7761f61cac5b9ddab15bbcc3e8520eef1e37bdb533017c96` |
| SHA3-384 | `a8b3a2fed3a07fde2b58ac195fd18677df5e665add9d93691062821a51fc007f5d8c81794870027aed286aa186828117` |
| TLSH | `T16731DEE3BDF28472F45C0CBCA359B14AF99B096F4534AD0164C3A8306E289C7B51DB31` |
| SSDEEP | `24:oPHHcRq7fup56BSQYFF/QSLNaXFFDakJrZC8DVFDtgyM9WgPkW+wFFgWVsxls8vc:oPH8FiinIvDakJr08DvDeN0g3TTVsxly` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_6c273a0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c273a0cbbc468ba7761f61cac5b9ddab15bbcc3e8520eef1e37bdb533017c96"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-28 04:09:26"
  condition:
    hash.sha256(0, filesize) == "6c273a0cbbc468ba7761f61cac5b9ddab15bbcc3e8520eef1e37bdb533017c96"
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
 * Generated: 2026-12-28T06:55:16.144113+00:00
 */

rule MalwareBazaar_unknown_001_303917d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa"
    family = "unknown"
    file_name = "303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:52:17"
  condition:
    hash.sha256(0, filesize) == "303917d991f0a63d59a5ea8593a8bf222f4a88df95ec688ee39e5aa384bd7baa"
}

rule MalwareBazaar_unknown_002_180e2f09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749"
    family = "unknown"
    file_name = "180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:52:01"
  condition:
    hash.sha256(0, filesize) == "180e2f09939e09070d407f12f455ca97db002b003af72828cd9d7faa5a36f749"
}

rule MalwareBazaar_unknown_003_eb29be4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed"
    family = "unknown"
    file_name = "eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:51:31"
  condition:
    hash.sha256(0, filesize) == "eb29be4acbfb8de98fcafc7a27bdc4a25c12be1a946126b27c4b7fefba1959ed"
}

rule MalwareBazaar_unknown_004_66ad763c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4"
    family = "unknown"
    file_name = "66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:51:12"
  condition:
    hash.sha256(0, filesize) == "66ad763cee172705f3525ab5d95b10d7ac33f761b772a60ddaa52051ebd0caa4"
}

rule MalwareBazaar_unknown_005_ce86239c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96"
    family = "unknown"
    file_name = "ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:50:57"
  condition:
    hash.sha256(0, filesize) == "ce86239c7f4efa2c85c565565bf467efe9977b5241a9b2a009a8f2e28dd83b96"
}

rule MalwareBazaar_Mirai_006_38de0816
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19"
    family = "Mirai"
    file_name = "38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19"
    file_type = "elf"
    first_seen = "2026-12-28 06:43:54"
  condition:
    hash.sha256(0, filesize) == "38de0816ec1a3f93df6b9e4541bfb8daa481b7ee98805929e7a6d392526a9d19"
}

rule MalwareBazaar_unknown_007_2ff1768f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ff1768fb2b79c30673569ecf7e272241cd83c8dbabff1ab966d4dc4f4688444"
    family = "unknown"
    file_name = "b6bad7fd455f5abbe9c71c9a67c83ea36320019d1758acbf3ecb69e496bb326a.zip"
    file_type = "zip"
    first_seen = "2026-12-28 06:41:35"
  condition:
    hash.sha256(0, filesize) == "2ff1768fb2b79c30673569ecf7e272241cd83c8dbabff1ab966d4dc4f4688444"
}

rule MalwareBazaar_unknown_008_7af02bcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4"
    family = "unknown"
    file_name = "7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:40:28"
  condition:
    hash.sha256(0, filesize) == "7af02bcfdc70d16141b6cbded4e0f9e9ac44f1651d262b2c6fe0e837762b75f4"
}

rule MalwareBazaar_unknown_009_79ea6045
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1"
    family = "unknown"
    file_name = "79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:40:02"
  condition:
    hash.sha256(0, filesize) == "79ea6045c6d23bc8ca746f1901e9a8c4c8a8ec28fecb64422c307d9cc782b6a1"
}

rule MalwareBazaar_unknown_010_d225243c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e"
    family = "unknown"
    file_name = "d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:39:42"
  condition:
    hash.sha256(0, filesize) == "d225243c6596ed83335c11dabe44c72180292e33e2ec9ac0ad62cc6334fb082e"
}

rule MalwareBazaar_unknown_011_99b5ddb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854"
    family = "unknown"
    file_name = "99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:39:24"
  condition:
    hash.sha256(0, filesize) == "99b5ddb41dd8cbb1f78ed499fcfe58ef67b15c0008361307d91dfaf3a6c57854"
}

rule MalwareBazaar_unknown_012_2477e1bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05"
    family = "unknown"
    file_name = "2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:38:58"
  condition:
    hash.sha256(0, filesize) == "2477e1bd9aa784e4c8b802b3fa6588eb9b61fb064570fc007fe80c78b8da1a05"
}

rule MalwareBazaar_unknown_013_d12135ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb"
    family = "unknown"
    file_name = "d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:28:17"
  condition:
    hash.sha256(0, filesize) == "d12135ff468396fb63af93a20e907384390f44f08c3229d935e8b05449ec42bb"
}

rule MalwareBazaar_unknown_014_fb09808d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e"
    family = "unknown"
    file_name = "fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:27:44"
  condition:
    hash.sha256(0, filesize) == "fb09808d95d492a7f612e607f6f16842510f047d0e878954bdde4174b37cac7e"
}

rule MalwareBazaar_unknown_015_a0dc22da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0"
    family = "unknown"
    file_name = "a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:27:16"
  condition:
    hash.sha256(0, filesize) == "a0dc22da87b78726f71ee16cf21a0622b004fc75ee2c397fba7b3750f94a3eb0"
}

rule MalwareBazaar_unknown_016_e4905c14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2"
    family = "unknown"
    file_name = "e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:26:42"
  condition:
    hash.sha256(0, filesize) == "e4905c14417101077ff56a747abcea72ea8ad5e2ab2d85054380384d140219d2"
}

rule MalwareBazaar_unknown_017_ae7ed5bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93"
    family = "unknown"
    file_name = "ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:26:22"
  condition:
    hash.sha256(0, filesize) == "ae7ed5bdddcaa108cad832cbdca3bd81be4b4006fbc6d7ad71b931f3b9cc2f93"
}

rule MalwareBazaar_RevStealer_018_3bd630eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bd630ebe4eae2e411ee3bd46f334edb1dfe3e31dad15a22d3d7731fe67f8a41"
    family = "RevStealer"
    file_name = "3bd630ebe4eae2e4.bin"
    file_type = "exe"
    first_seen = "2026-12-28 06:24:47"
  condition:
    hash.sha256(0, filesize) == "3bd630ebe4eae2e411ee3bd46f334edb1dfe3e31dad15a22d3d7731fe67f8a41"
}

rule MalwareBazaar_unknown_019_39e1596f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc"
    family = "unknown"
    file_name = "preketredo.exe"
    file_type = "exe"
    first_seen = "2026-12-28 06:15:50"
  condition:
    hash.sha256(0, filesize) == "39e1596fe090c3a71508d15f65b5d486ca980a3e2417e29403ef3b24a51ad9dc"
}

rule MalwareBazaar_unknown_020_0a4d38b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53"
    family = "unknown"
    file_name = "0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:15:44"
  condition:
    hash.sha256(0, filesize) == "0a4d38b693c1e6eb077b43234a149fcd91cc2d4dc5e470b680661f76066c5e53"
}

rule MalwareBazaar_unknown_021_771aef66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25"
    family = "unknown"
    file_name = "771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:15:24"
  condition:
    hash.sha256(0, filesize) == "771aef66b6faf9e8bbad80dcac19c6cfaba017a652b01d238de203a788225a25"
}

rule MalwareBazaar_unknown_022_7154f02b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c"
    family = "unknown"
    file_name = "7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:14:51"
  condition:
    hash.sha256(0, filesize) == "7154f02bc13769a64a72f28f9289e5e7ec401c15848e72bc5314a307e09b289c"
}

rule MalwareBazaar_unknown_023_1b8f6d33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c"
    family = "unknown"
    file_name = "1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:14:32"
  condition:
    hash.sha256(0, filesize) == "1b8f6d338c75f7f62a2701d02618d19c906f930c1c10c18deb7fec675b96539c"
}

rule MalwareBazaar_unknown_024_30f42000
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b"
    family = "unknown"
    file_name = "30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:14:07"
  condition:
    hash.sha256(0, filesize) == "30f42000080d58c2da238907cbe2f3edd4dc3793e42afdfbf78cfa04b572a27b"
}

rule MalwareBazaar_RemcosRAT_025_5db01b81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5db01b81b7f35da2e63f4921071d9cf87c6e9d8b70f19726233a1f442ee9ff6d"
    family = "RemcosRAT"
    file_name = "1C26TYY_00002833.js"
    file_type = "js"
    first_seen = "2026-12-28 06:10:43"
  condition:
    hash.sha256(0, filesize) == "5db01b81b7f35da2e63f4921071d9cf87c6e9d8b70f19726233a1f442ee9ff6d"
}

rule MalwareBazaar_ConnectWise_026_d50dae84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e"
    family = "ConnectWise"
    file_name = "d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e.exe"
    file_type = "exe"
    first_seen = "2026-12-28 06:06:54"
  condition:
    hash.sha256(0, filesize) == "d50dae849329198b6f9911886400ede07b217e553b67091ea9cd3e57d9f5ff0e"
}

rule MalwareBazaar_unknown_027_0146f164
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497"
    family = "unknown"
    file_name = "0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:03:38"
  condition:
    hash.sha256(0, filesize) == "0146f164c3ad1de7bf9e26781a7f12506ad42de7054e235be3c153490270d497"
}

rule MalwareBazaar_unknown_028_14096ea1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179"
    family = "unknown"
    file_name = "14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:03:15"
  condition:
    hash.sha256(0, filesize) == "14096ea17693f46a0f27ffc28030182d200850ab41f64cbbecbc36a3a55e6179"
}

rule MalwareBazaar_unknown_029_1d0f04ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7"
    family = "unknown"
    file_name = "1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:02:55"
  condition:
    hash.sha256(0, filesize) == "1d0f04edcbdde5cd73a8d38018779528f2b1c7518d28ee494fca645f103c25a7"
}

rule MalwareBazaar_unknown_030_16c3650f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38"
    family = "unknown"
    file_name = "16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38.apk"
    file_type = "apk"
    first_seen = "2026-12-28 06:02:31"
  condition:
    hash.sha256(0, filesize) == "16c3650fd62bb5821333dc516ae3cb0083911c9a09fa92629380f0fe0105ad38"
}

rule MalwareBazaar_unknown_031_f047dd58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769"
    family = "unknown"
    file_name = "f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:51:47"
  condition:
    hash.sha256(0, filesize) == "f047dd58f37209b0caeb2834aa1427bc6c6fd2dfa55b5cd3f2ccb5c3ae512769"
}

rule MalwareBazaar_unknown_032_c84fe531
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477"
    family = "unknown"
    file_name = "c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:51:29"
  condition:
    hash.sha256(0, filesize) == "c84fe53114f6ed3ca5b228f039e7d8ac1429430a70f4b8c3ee1b5ded3efe8477"
}

rule MalwareBazaar_unknown_033_90cc86a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c"
    family = "unknown"
    file_name = "90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:51:10"
  condition:
    hash.sha256(0, filesize) == "90cc86a3623dcb9d0c0a64ecdaff47215143b6171676b4e3992c7a089b80685c"
}

rule MalwareBazaar_unknown_034_fa33c977
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426"
    family = "unknown"
    file_name = "fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:50:48"
  condition:
    hash.sha256(0, filesize) == "fa33c977f4c71b79c3311a09607531067ac48b5c5dafe36ac2abe57a8d52b426"
}

rule MalwareBazaar_unknown_035_ed42e7a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b"
    family = "unknown"
    file_name = "ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:50:31"
  condition:
    hash.sha256(0, filesize) == "ed42e7a66fc70be7959d689c161b570c7bf090694cd10c9c78400bb6633bc78b"
}

rule MalwareBazaar_unknown_036_01408c8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d"
    family = "unknown"
    file_name = "01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:40:07"
  condition:
    hash.sha256(0, filesize) == "01408c8d5a31b46042e3ed4d2144b9b6979536679d4c919955701f861c9e631d"
}

rule MalwareBazaar_unknown_037_46314748
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003"
    family = "unknown"
    file_name = "463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:39:46"
  condition:
    hash.sha256(0, filesize) == "463147481ede5145af15acba6fbb564741b65904d9054d2764687a5913da7003"
}

rule MalwareBazaar_unknown_038_43273696
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008"
    family = "unknown"
    file_name = "43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:39:26"
  condition:
    hash.sha256(0, filesize) == "43273696651ba124dd076f9dda6ecae2ae3a8f8abfa1330a89cf27eca6942008"
}

rule MalwareBazaar_unknown_039_2ed4e30f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2"
    family = "unknown"
    file_name = "2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:39:08"
  condition:
    hash.sha256(0, filesize) == "2ed4e30f0c1855b81bc8beed1e1f0598021b3582977ad6b2224b51d59fef25f2"
}

rule MalwareBazaar_unknown_040_0589cd6f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62"
    family = "unknown"
    file_name = "0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:38:50"
  condition:
    hash.sha256(0, filesize) == "0589cd6fcd8738c69e4f685ceca61133f0a31c2d4875e17c44a72af66fa8ca62"
}

rule MalwareBazaar_unknown_041_942ace2c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9"
    family = "unknown"
    file_name = "942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:28:22"
  condition:
    hash.sha256(0, filesize) == "942ace2c5dc1a18c0a4a6040976111d3062cb298af956a129f7d4989baca53f9"
}

rule MalwareBazaar_unknown_042_43dee4a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb"
    family = "unknown"
    file_name = "43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:28:01"
  condition:
    hash.sha256(0, filesize) == "43dee4a75c38630f527da92560e10b8751c3e6ea81eed4635cd7e39a03484afb"
}

rule MalwareBazaar_unknown_043_34b67219
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325"
    family = "unknown"
    file_name = "34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:27:34"
  condition:
    hash.sha256(0, filesize) == "34b67219dc7f6e2aae72a0963803b136656494b250525b640e9771bb58132325"
}

rule MalwareBazaar_unknown_044_bcc0fa25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35"
    family = "unknown"
    file_name = "bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:27:20"
  condition:
    hash.sha256(0, filesize) == "bcc0fa252d10d4afc0833e4c6b1990c93e94cf4c9b8a99b2608e084332f13e35"
}

rule MalwareBazaar_unknown_045_ab532dcc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b"
    family = "unknown"
    file_name = "ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:26:57"
  condition:
    hash.sha256(0, filesize) == "ab532dcc4dc9be442f75eb0b6d4c487fbf9baa3dfe8090acebb605ac4014836b"
}

rule MalwareBazaar_unknown_046_555ce8d7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "555ce8d7ec7faf74b8d8e403c71dfa99f5628861505347b25b8d8fb422960257"
    family = "unknown"
    file_name = "555ce8d7ec7faf74.bin"
    file_type = "exe"
    first_seen = "2026-12-28 05:23:41"
  condition:
    hash.sha256(0, filesize) == "555ce8d7ec7faf74b8d8e403c71dfa99f5628861505347b25b8d8fb422960257"
}

rule MalwareBazaar_unknown_047_7e57214d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8"
    family = "unknown"
    file_name = "7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:16:01"
  condition:
    hash.sha256(0, filesize) == "7e57214d87c40a3c6ffa362cb8490f85ff230cc087eedd160bc202882ae17cb8"
}

rule MalwareBazaar_unknown_048_79868017
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae"
    family = "unknown"
    file_name = "79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:15:39"
  condition:
    hash.sha256(0, filesize) == "79868017f807e285849a3120b322e80118af02030c0cae38867d5801db0061ae"
}

rule MalwareBazaar_unknown_049_b501e915
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c"
    family = "unknown"
    file_name = "b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:15:19"
  condition:
    hash.sha256(0, filesize) == "b501e915217ce9ed00d0530f5de738b527b490d948d786cc7df044cc8738d14c"
}

rule MalwareBazaar_unknown_050_0788e4e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865"
    family = "unknown"
    file_name = "0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:15:03"
  condition:
    hash.sha256(0, filesize) == "0788e4e160b0388237d55e756e0882728da89b6e399a93a12c3e5eba9378d865"
}

rule MalwareBazaar_unknown_051_4c0c8884
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72"
    family = "unknown"
    file_name = "4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:14:47"
  condition:
    hash.sha256(0, filesize) == "4c0c88841e2fa9ea26ef769c998f0f4bccc0fdb82cac527434d8cb55b848ac72"
}

rule MalwareBazaar_unknown_052_6837f816
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e"
    family = "unknown"
    file_name = "6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e.exe"
    file_type = "exe"
    first_seen = "2026-12-28 05:11:55"
  condition:
    hash.sha256(0, filesize) == "6837f816e09d81ddeff0e66a0190bef09cc226a3390b61e0417491cda710222e"
}

rule MalwareBazaar_Mirai_053_f473b367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3"
    family = "Mirai"
    file_name = "f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3"
    file_type = "elf"
    first_seen = "2026-12-28 05:11:23"
  condition:
    hash.sha256(0, filesize) == "f473b367fe1cffc67c5d7bdcc12c81facab1bbb966092a6bd18f721b6223b3d3"
}

rule MalwareBazaar_Mirai_054_6c36aa63
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd"
    family = "Mirai"
    file_name = "6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd"
    file_type = "elf"
    first_seen = "2026-12-28 05:10:52"
  condition:
    hash.sha256(0, filesize) == "6c36aa6313e9aa2058559d6502f4e7705f756735216a11f723d0262c18109dcd"
}

rule MalwareBazaar_Mirai_055_6e383fdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1"
    family = "Mirai"
    file_name = "6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:49"
  condition:
    hash.sha256(0, filesize) == "6e383fdd498be27a621dd34fe30431665ca7e200486e04a504875253ae4452c1"
}

rule MalwareBazaar_Mirai_056_6483f9f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5"
    family = "Mirai"
    file_name = "6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:45"
  condition:
    hash.sha256(0, filesize) == "6483f9f9d2bb61e9f4811e07edde62f86f31702c5402d3f15540578c4c73c3f5"
}

rule MalwareBazaar_Mirai_057_61136fba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b"
    family = "Mirai"
    file_name = "61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:41"
  condition:
    hash.sha256(0, filesize) == "61136fbada7c84d8eb9f70ef16907cdf4533e511430fd56b3b817cd9b5ed168b"
}

rule MalwareBazaar_Mirai_058_232c21d7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d"
    family = "Mirai"
    file_name = "232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:38"
  condition:
    hash.sha256(0, filesize) == "232c21d73a23a60854a87363e089d8346179e6bc109bd48f794dd93bfdd2215d"
}

rule MalwareBazaar_Mirai_059_98bd8b91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4"
    family = "Mirai"
    file_name = "98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:34"
  condition:
    hash.sha256(0, filesize) == "98bd8b91be5753e889184a296165bc9a225613a449b60e3d18f8a006687fbac4"
}

rule MalwareBazaar_Mirai_060_16ebf288
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7"
    family = "Mirai"
    file_name = "16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:31"
  condition:
    hash.sha256(0, filesize) == "16ebf28843e6fb634f9e07edbfa1e4365fa37fdbf02e96411bce470f21cb16c7"
}

rule MalwareBazaar_Mirai_061_0cd9c142
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d"
    family = "Mirai"
    file_name = "0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:27"
  condition:
    hash.sha256(0, filesize) == "0cd9c142a5f37e257fd07bb5097884a9fc3ea9f041a7de496fdd1e9773b6dc5d"
}

rule MalwareBazaar_Mirai_062_7bfd4603
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd"
    family = "Mirai"
    file_name = "7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:24"
  condition:
    hash.sha256(0, filesize) == "7bfd46035a8f80de77d84bf86a763049397bbf5b59d7f8f2a0e6143428806afd"
}

rule MalwareBazaar_Mirai_063_ec0a5777
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423"
    family = "Mirai"
    file_name = "ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423"
    file_type = "elf"
    first_seen = "2026-12-28 05:08:20"
  condition:
    hash.sha256(0, filesize) == "ec0a5777854fe637dd4ce2cbad0672f8607afa80fce2e114268feaaba709e423"
}

rule MalwareBazaar_unknown_064_de07d4b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816"
    family = "unknown"
    file_name = "de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:04:15"
  condition:
    hash.sha256(0, filesize) == "de07d4b5daeacc35702d4f2671e75559965463219bdecf29ab085ed6c28b7816"
}

rule MalwareBazaar_unknown_065_66779a1d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4"
    family = "unknown"
    file_name = "66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:03:57"
  condition:
    hash.sha256(0, filesize) == "66779a1d464291863fafb056ee07b4e159b02b76e518ab49cc5e57f5c14dc8b4"
}

rule MalwareBazaar_unknown_066_e006285e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332"
    family = "unknown"
    file_name = "e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:03:34"
  condition:
    hash.sha256(0, filesize) == "e006285e0ad7486cb75f9cdf6522ea1cd29d3914c768d943bddb13d2780cd332"
}

rule MalwareBazaar_unknown_067_d55eb9bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c"
    family = "unknown"
    file_name = "d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:03:15"
  condition:
    hash.sha256(0, filesize) == "d55eb9bc76912ea2cbc2262b4453d81912f8e4712bc7212d4768636c34678f4c"
}

rule MalwareBazaar_unknown_068_f6b90bac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532"
    family = "unknown"
    file_name = "f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532.apk"
    file_type = "apk"
    first_seen = "2026-12-28 05:02:51"
  condition:
    hash.sha256(0, filesize) == "f6b90baccb311f807d5558340cd15944bb570748f52b373805c46e87fb121532"
}

rule MalwareBazaar_unknown_069_7901710c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7"
    family = "unknown"
    file_name = "7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:52:29"
  condition:
    hash.sha256(0, filesize) == "7901710c6cc15c341e47a156e01d3363771336920b4f34d01deb7a38c471bfb7"
}

rule MalwareBazaar_unknown_070_5b66c85c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c"
    family = "unknown"
    file_name = "5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:52:13"
  condition:
    hash.sha256(0, filesize) == "5b66c85cac0de15d71f872446277cf6d69fc266819c516e6bde1ce802752bc5c"
}

rule MalwareBazaar_unknown_071_483b769e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a"
    family = "unknown"
    file_name = "483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:51:51"
  condition:
    hash.sha256(0, filesize) == "483b769e8aaef5d1e07f02b2fb24e790b8b2e59d84542129260a0216d8550c9a"
}

rule MalwareBazaar_unknown_072_41c552c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061"
    family = "unknown"
    file_name = "41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:51:29"
  condition:
    hash.sha256(0, filesize) == "41c552c1be3f417e67c975f697a582c39fc63207a7373bf01136f9ef826e2061"
}

rule MalwareBazaar_unknown_073_580a26e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2"
    family = "unknown"
    file_name = "580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:51:09"
  condition:
    hash.sha256(0, filesize) == "580a26e19487c38c8427671ded3407316d4f4390cf7d711594483a322e0c28c2"
}

rule MalwareBazaar_Prometei_074_51ec8b3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51ec8b3cc6a708e6fe53f1bf6ce7dd1804af0f05ea1e4c4f51775c762249a976"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-28 04:49:04"
  condition:
    hash.sha256(0, filesize) == "51ec8b3cc6a708e6fe53f1bf6ce7dd1804af0f05ea1e4c4f51775c762249a976"
}

rule MalwareBazaar_Mirai_075_da18baa0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e"
    family = "Mirai"
    file_name = "da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e"
    file_type = "elf"
    first_seen = "2026-12-28 04:42:49"
  condition:
    hash.sha256(0, filesize) == "da18baa027fb4afe0824c884884540cebdeda03bbe6ae421139bb8599beef09e"
}

rule MalwareBazaar_Mirai_076_bbf3afa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364"
    family = "Mirai"
    file_name = "bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364"
    file_type = "elf"
    first_seen = "2026-12-28 04:42:21"
  condition:
    hash.sha256(0, filesize) == "bbf3afa48ff6ccf87bafe95d0c4c152e1a1ab94c00b1838a86c52e1c3617a364"
}

rule MalwareBazaar_Dakkatoni_077_a91f148d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502"
    family = "Dakkatoni"
    file_name = "a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502"
    file_type = "elf"
    first_seen = "2026-12-28 04:41:51"
  condition:
    hash.sha256(0, filesize) == "a91f148d1e98505779172ef63a935d2f0ac390702ec77f6f054ca3302e462502"
}

rule MalwareBazaar_Mirai_078_69d77607
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6"
    family = "Mirai"
    file_name = "69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6"
    file_type = "elf"
    first_seen = "2026-12-28 04:41:20"
  condition:
    hash.sha256(0, filesize) == "69d7760771426c1067ab9ba4ae619d3eed87590761aa3e7eea73d283fb2a80c6"
}

rule MalwareBazaar_unknown_079_6db824dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db"
    family = "unknown"
    file_name = "6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:40:42"
  condition:
    hash.sha256(0, filesize) == "6db824dc9e16f38da9f396e676de6416fffeee22ec8b5014618a64b2c262b8db"
}

rule MalwareBazaar_unknown_080_9e689c80
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6"
    family = "unknown"
    file_name = "9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:40:12"
  condition:
    hash.sha256(0, filesize) == "9e689c80a2aa7d15e7a1ecfb21463285bbaaa2a5796439c498f6c8c1730c24b6"
}

rule MalwareBazaar_unknown_081_561aefa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06"
    family = "unknown"
    file_name = "561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:39:40"
  condition:
    hash.sha256(0, filesize) == "561aefa69206a1187b1ab5d31d940964aa7f377a48b945c0004a1692a20eac06"
}

rule MalwareBazaar_unknown_082_71508dc4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd"
    family = "unknown"
    file_name = "71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:39:28"
  condition:
    hash.sha256(0, filesize) == "71508dc42e0c6510059c408ae9cd1f84da892f95338b65621243e389d329a8dd"
}

rule MalwareBazaar_unknown_083_22f209d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0"
    family = "unknown"
    file_name = "22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:39:11"
  condition:
    hash.sha256(0, filesize) == "22f209d0c6d15e56cb4f309df3e8495b54ce4e621b5c2b6a9bb96a203289aec0"
}

rule MalwareBazaar_unknown_084_ac1adf38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac1adf38d546e930f2082baf646eb634127b6f19c9e12ad13413756ed84d6f91"
    family = "unknown"
    file_name = "macho_ac1adf38d546.bin"
    file_type = "macho"
    first_seen = "2026-12-28 04:29:33"
  condition:
    hash.sha256(0, filesize) == "ac1adf38d546e930f2082baf646eb634127b6f19c9e12ad13413756ed84d6f91"
}

rule MalwareBazaar_unknown_085_41fa00f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f"
    family = "unknown"
    file_name = "41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:28:14"
  condition:
    hash.sha256(0, filesize) == "41fa00f9bd3d8cb4bbc52c6593b9423b48c35aeadd0aa0d5f41b3ff5886fcb2f"
}

rule MalwareBazaar_unknown_086_5883720b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857"
    family = "unknown"
    file_name = "5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:27:56"
  condition:
    hash.sha256(0, filesize) == "5883720b80a755afb436d1ebbd7cde8b95a0693b563d54e2d060f01e382aa857"
}

rule MalwareBazaar_unknown_087_a945d1d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4"
    family = "unknown"
    file_name = "a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:27:36"
  condition:
    hash.sha256(0, filesize) == "a945d1d14d7c226dbc121fdf8606b4b137a881a10b2dc4ebebbc92bdec1f57f4"
}

rule MalwareBazaar_unknown_088_065f7890
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc"
    family = "unknown"
    file_name = "065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:27:07"
  condition:
    hash.sha256(0, filesize) == "065f78901db0c4109162b45e5ad87ceead2201007bdd425cfcb88ff65da481fc"
}

rule MalwareBazaar_unknown_089_0bda897f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b"
    family = "unknown"
    file_name = "0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:26:48"
  condition:
    hash.sha256(0, filesize) == "0bda897ff59f5a89dd2473e818e02aa8ba60a7c891b1ad791f194e008ec7ca8b"
}

rule MalwareBazaar_unknown_090_d7268479
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1"
    family = "unknown"
    file_name = "d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:18:11"
  condition:
    hash.sha256(0, filesize) == "d7268479bee3b25752c8c6f4c2e290b1ecfb5ab4d3a39d3ebf13f0b2abdfc5d1"
}

rule MalwareBazaar_unknown_091_62f6325a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31"
    family = "unknown"
    file_name = "62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:18:05"
  condition:
    hash.sha256(0, filesize) == "62f6325a5ea090e6848f3d25168650b3147de129761a1bcd4756c1c2ba18ef31"
}

rule MalwareBazaar_unknown_092_4663656f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40"
    family = "unknown"
    file_name = "4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:17:57"
  condition:
    hash.sha256(0, filesize) == "4663656f0f0702b22518587ba86685dc4e78bf49ced5e31e0ac2836a0b170d40"
}

rule MalwareBazaar_ConnectWise_093_c3a8bc1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239"
    family = "ConnectWise"
    file_name = "c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239.msi"
    file_type = "msi"
    first_seen = "2026-12-28 04:16:57"
  condition:
    hash.sha256(0, filesize) == "c3a8bc1f32c6b924d412e8bfdbb5c39c7134c3fc28ce151e1c8205826f09d239"
}

rule MalwareBazaar_ConnectWise_094_558105ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f"
    family = "ConnectWise"
    file_name = "558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f.exe"
    file_type = "exe"
    first_seen = "2026-12-28 04:16:48"
  condition:
    hash.sha256(0, filesize) == "558105cad4feec28f4b83039edb2720f7fa2c167da691a69d833bbc61de4cc4f"
}

rule MalwareBazaar_unknown_095_ee28e40f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda"
    family = "unknown"
    file_name = "ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:16:32"
  condition:
    hash.sha256(0, filesize) == "ee28e40ff49e2c11fbbc9137947afb6a7c752df21ce532ca9f6af60058c24dda"
}

rule MalwareBazaar_unknown_096_8d4a1106
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c"
    family = "unknown"
    file_name = "8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:16:13"
  condition:
    hash.sha256(0, filesize) == "8d4a1106dc5671baf0b989256751721c65cf733cc6f7f2c2f40cf3e2ce51509c"
}

rule MalwareBazaar_unknown_097_5122b143
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf"
    family = "unknown"
    file_name = "5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:15:50"
  condition:
    hash.sha256(0, filesize) == "5122b143579a77c6e63f14e79621bd25627367fc7f1ece5571d9ba73063b6baf"
}

rule MalwareBazaar_unknown_098_4470c8f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df"
    family = "unknown"
    file_name = "4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:15:29"
  condition:
    hash.sha256(0, filesize) == "4470c8f74eba0aa94dd5865a533fb31158469b11f07774f26edc111e36b307df"
}

rule MalwareBazaar_unknown_099_6443d717
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248"
    family = "unknown"
    file_name = "6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248.apk"
    file_type = "apk"
    first_seen = "2026-12-28 04:15:05"
  condition:
    hash.sha256(0, filesize) == "6443d71729f9e9d199756af0f02ed64a0fc18afaf191400408d9417835dc3248"
}

rule MalwareBazaar_unknown_100_6c273a0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c273a0cbbc468ba7761f61cac5b9ddab15bbcc3e8520eef1e37bdb533017c96"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-28 04:09:26"
  condition:
    hash.sha256(0, filesize) == "6c273a0cbbc468ba7761f61cac5b9ddab15bbcc3e8520eef1e37bdb533017c96"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
