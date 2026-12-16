# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-16

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 652 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 652 |
| Unique family labels | 10 |
| Unique file types | 8 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 49 |
| Mirai | 37 |
| RemcosRAT | 4 |
| WARDENStealer | 3 |
| Ransomware.WannaCry | 2 |
| CoinMiner | 1 |
| AdaptixC2 | 1 |
| Vidar | 1 |
| XWorm | 1 |
| RustyStealer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 63 |
| exe | 9 |
| sh | 9 |
| jar | 9 |
| zip | 4 |
| hta | 2 |
| xls | 2 |
| cmd | 2 |

## Per-Sample Analysis

### Sample 1: `4cf33b6022172ede`

| Field | Value |
|---|---|
| SHA-256 | `4cf33b6022172ede76c2d203f932b285c28d23892f3733e22b84a6fc2c245f67` |
| Family label | `unknown` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-16 11:47:49` |
| Reporter | `anonymous` |
| Tags | `elf, golang, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8113f1ce0920b9cdb2a1d9e73854a1c` |
| SHA-1 | `072672d866c3cc5ec6857819f99f106f3200ff68` |
| SHA-256 | `4cf33b6022172ede76c2d203f932b285c28d23892f3733e22b84a6fc2c245f67` |
| SHA3-384 | `be37a5f8ffa9e652df59e01b6c75fff5ad4bbc5a14331a54d04afbf24c5b26a9d5765d5031ea7246de26b351f7005e94` |
| TLSH | `T1EA364B47EC9545E9C0EED6358A629253BA717C485B3123D32F60F7382F76BD0AAB9304` |
| TELFHASH | `t1f312477119bd7470b696da207363b9b4a6771de162f838f05122a890efc5f802ce6c77` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:QhSYhrzoTt0s/YHqpkVJPCW6aiA3GQ1ulDxgAlW5ELRGkKxMHXwlGq7:ZdTt0a1hA3n1uPYELBHAD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_4cf33b60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4cf33b6022172ede76c2d203f932b285c28d23892f3733e22b84a6fc2c245f67"
    family = "unknown"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-16 11:47:49"
  condition:
    hash.sha256(0, filesize) == "4cf33b6022172ede76c2d203f932b285c28d23892f3733e22b84a6fc2c245f67"
}
```

### Sample 2: `c4f5c430dc33f56f`

| Field | Value |
|---|---|
| SHA-256 | `c4f5c430dc33f56f88f83aeb6210b20d996387e27701872b689160b9fc202e47` |
| Family label | `unknown` |
| File name | `k.mipsel` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:42` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18010b1511aaf567169dc5ee35454faf` |
| SHA-1 | `925ae4ae392a7d1c0296bbb0b39b0b84ed2e1ccb` |
| SHA-256 | `c4f5c430dc33f56f88f83aeb6210b20d996387e27701872b689160b9fc202e47` |
| SHA3-384 | `dadfb89f46789f9cf8011b92d97ea3e2eb1c9bb69d62a10d3cfae86e24b3f562e2d342da86faa0e78b6cd2a253669d30` |
| TLSH | `T135D37246FE49EEC9C43C4EB0AF1DC72230647085E696B72BB7B4B7DDA3593101A964C8` |
| SSDEEP | `3072:8sLNeNd7jhXvQ8naspvBCAfI+UGnt5Od7:8SNExjtvQ8naUvBCxuQd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_c4f5c430
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4f5c430dc33f56f88f83aeb6210b20d996387e27701872b689160b9fc202e47"
    family = "unknown"
    file_name = "k.mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:42"
  condition:
    hash.sha256(0, filesize) == "c4f5c430dc33f56f88f83aeb6210b20d996387e27701872b689160b9fc202e47"
}
```

### Sample 3: `df27880efb071603`

| Field | Value |
|---|---|
| SHA-256 | `df27880efb07160314bc9d77d7694a66746f848f2e3369cd487a86f6864b4db9` |
| Family label | `unknown` |
| File name | `k.armv7l` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:39` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `321c1f0767f9bc6730ebff6ed18b1595` |
| SHA-1 | `9082c78ad87f7804b3f8622d71ab1f72973b8003` |
| SHA-256 | `df27880efb07160314bc9d77d7694a66746f848f2e3369cd487a86f6864b4db9` |
| SHA3-384 | `6fee10a69c3584619108f4dd9c90dc90cc8c08b7b2e67c9864ca7fdbd4103c51ee9f0eb9e8f95dbceeec0c437627f290` |
| TLSH | `T1BA73F7A6B8829891C4E465FEFB5E84CD334747A8C2C93702AF15CA3525CF85D4E7EAC1` |
| TELFHASH | `t1e741f056fbaa1d9d97d885c4c2e714256bf8318a1b182416cb0da71f9d83ec2b53dc03` |
| SSDEEP | `1536:o+TIrNoVEmwqcbeYtk7erVYTikScpTu4y2g4oj0EU:oZDrrkSsS4g4JEU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_df27880e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df27880efb07160314bc9d77d7694a66746f848f2e3369cd487a86f6864b4db9"
    family = "unknown"
    file_name = "k.armv7l"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:39"
  condition:
    hash.sha256(0, filesize) == "df27880efb07160314bc9d77d7694a66746f848f2e3369cd487a86f6864b4db9"
}
```

### Sample 4: `58d9728a3edbcc81`

| Field | Value |
|---|---|
| SHA-256 | `58d9728a3edbcc81dbbfab4c9c277b8283af76d616338eddee6fe01f27d69c13` |
| Family label | `unknown` |
| File name | `k.sparc` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:37` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4efd9788d005c30dfacac34e8038cc8c` |
| SHA-1 | `53c6494873e85d246aeda707cc7c7fd7ddd75067` |
| SHA-256 | `58d9728a3edbcc81dbbfab4c9c277b8283af76d616338eddee6fe01f27d69c13` |
| SHA3-384 | `ab908bdef8aef9a8ef838caea118977947a572f749c48670d731b35a9b207056676bc53074be57935d247ebbe514bb07` |
| TLSH | `T1A3D3D7227A674E27C4C274F672F30331F6B6AF9A18BC8A167E615DCC6F6528031137A5` |
| SSDEEP | `1536:mGTIQ1PDyTmnDE5ubuQ7lNk58yn7ht0xj7vqWtiUfnI:m67uTmnDEn6lNU+j7PDfI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_58d9728a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58d9728a3edbcc81dbbfab4c9c277b8283af76d616338eddee6fe01f27d69c13"
    family = "unknown"
    file_name = "k.sparc"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:37"
  condition:
    hash.sha256(0, filesize) == "58d9728a3edbcc81dbbfab4c9c277b8283af76d616338eddee6fe01f27d69c13"
}
```

### Sample 5: `091e6d45606098f6`

| Field | Value |
|---|---|
| SHA-256 | `091e6d45606098f6dd13aff81345e673a43f326c8a06495a31d49e3c221a5aab` |
| Family label | `unknown` |
| File name | `k.mips64` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:34` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad6c742910ac41bbfdb0890ecc61665e` |
| SHA-1 | `46fe401242dcf9a0af4bc0c2e4480c0d8882ab3c` |
| SHA-256 | `091e6d45606098f6dd13aff81345e673a43f326c8a06495a31d49e3c221a5aab` |
| SHA3-384 | `2a2c8d39bda9939d0bf40e20b5a135d875e01d7106243b004c783bb213bdb6b1c379087fe3c16b724f300adc3b7d1634` |
| TLSH | `T1C5D3E652FF56B16AD0950F316FF2C621E3D5669471EA803BC1753A8C8BA12309DFAEC4` |
| SSDEEP | `1536:0ZrqAYSpgzhgcD3Fc73k6UztjZbnVKnYpjPlnI2Ue9uZowYod7p1f8ggfpd7fSBN:09qA+9T0U6UzHbnQYd98sdO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_091e6d45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "091e6d45606098f6dd13aff81345e673a43f326c8a06495a31d49e3c221a5aab"
    family = "unknown"
    file_name = "k.mips64"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:34"
  condition:
    hash.sha256(0, filesize) == "091e6d45606098f6dd13aff81345e673a43f326c8a06495a31d49e3c221a5aab"
}
```

### Sample 6: `121c41b2a3523492`

| Field | Value |
|---|---|
| SHA-256 | `121c41b2a35234927010fe15c1f7cd3b9d1053cc12f44cb4ef4a5c82f2a6043e` |
| Family label | `unknown` |
| File name | `k.powerpc-440fp` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:31` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1debb1d9648eb14e1a55204d386d6ab` |
| SHA-1 | `d58cda7d410c1c44dfd7f4dbfcd3d62538535083` |
| SHA-256 | `121c41b2a35234927010fe15c1f7cd3b9d1053cc12f44cb4ef4a5c82f2a6043e` |
| SHA3-384 | `3b95804a33fa8295d9ba79393f3c4c1671a922b7a3b0c81e5076146199d850bab074da9a139aeadf90a17733c6bb357b` |
| TLSH | `T11EC36D10BB1C4D13E5AE6FF05A3F0764F3E52AA301D4D475492DDB8A223193627C6FAA` |
| SSDEEP | `1536:nY8r0p3uSr2FYYu3kWZzGCuhKneYSDN0+GMAkhWJreTEWbVU9ZBthaawIMQmqc2Y:nYUun4iLu1YoljAWr8BKawIMEXWZsm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_121c41b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "121c41b2a35234927010fe15c1f7cd3b9d1053cc12f44cb4ef4a5c82f2a6043e"
    family = "unknown"
    file_name = "k.powerpc-440fp"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:31"
  condition:
    hash.sha256(0, filesize) == "121c41b2a35234927010fe15c1f7cd3b9d1053cc12f44cb4ef4a5c82f2a6043e"
}
```

### Sample 7: `c78a79a38838ef67`

| Field | Value |
|---|---|
| SHA-256 | `c78a79a38838ef67e3e4263902d2f13414547df6bf68865d0e7f1c7fb62561e2` |
| Family label | `unknown` |
| File name | `k.mips64el` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:29` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30230189d957d60899165229374e05e0` |
| SHA-1 | `7e2754fda6b5993136f099283a363f55f879947f` |
| SHA-256 | `c78a79a38838ef67e3e4263902d2f13414547df6bf68865d0e7f1c7fb62561e2` |
| SHA3-384 | `8900c19a7afc2df2fcbaaf2f50c4bfb3c9239ea3d3d9d921ecda9d8bd304ee412fc3b173fdf5f98422cfe973ffe71ead` |
| TLSH | `T161D3F892EE893AA6C06D4F30A71EC212478905D072E6537BC17C79DDEB5A3540FEAD8C` |
| SSDEEP | `1536:Xxr5oFo2aXmL0GcCyBRfpLNtOlJ9W2TNEqbnTC0D5enX7cTjLCc3Yyx/eIAYjEwl:Xl68/MqOWoNEwC2WDfYjJu4Md4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_c78a79a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c78a79a38838ef67e3e4263902d2f13414547df6bf68865d0e7f1c7fb62561e2"
    family = "unknown"
    file_name = "k.mips64el"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:29"
  condition:
    hash.sha256(0, filesize) == "c78a79a38838ef67e3e4263902d2f13414547df6bf68865d0e7f1c7fb62561e2"
}
```

### Sample 8: `71cbed5be5865dd0`

| Field | Value |
|---|---|
| SHA-256 | `71cbed5be5865dd084fe2c20c28cc808ff7cbb7fc049f302297276a1f07c9ef8` |
| Family label | `unknown` |
| File name | `k.armv4l` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:26` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d19f26a0c8b9c5c01db2ed1f4fdba09c` |
| SHA-1 | `5e95436bd466a0636c0a0beb56d3d5de62e40f61` |
| SHA-256 | `71cbed5be5865dd084fe2c20c28cc808ff7cbb7fc049f302297276a1f07c9ef8` |
| SHA3-384 | `8cdf36ad4b71546c117fc43b97c6cbc9dd22f7bed4e9ad8b63e46381d4b7d7f88b40b01bdffd5953fbe3ee50e19a572d` |
| TLSH | `T1688309ABB9429910C1D029B6F65E90C933031BBDE3DA7707DD04CA3026CF9994E3F696` |
| TELFHASH | `t1f3f059b0ebe42afdb2d2c3c4866400246afc34af9b0020b6822c77ba9d439d0610a803` |
| SSDEEP | `1536:zdkqrNKau6O04OQ8oBLpZp0JBGfSQ4F4UNZtsOljGOeP+b89NbW5HwAxVQ6m4:zNA6O0X3myJDQENZbjo08fbWe+e` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_71cbed5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71cbed5be5865dd084fe2c20c28cc808ff7cbb7fc049f302297276a1f07c9ef8"
    family = "unknown"
    file_name = "k.armv4l"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:26"
  condition:
    hash.sha256(0, filesize) == "71cbed5be5865dd084fe2c20c28cc808ff7cbb7fc049f302297276a1f07c9ef8"
}
```

### Sample 9: `bc9e87df2583986f`

| Field | Value |
|---|---|
| SHA-256 | `bc9e87df2583986f33333325b5c5055cb8b1e21c87e03cc12b3c74938cf535a3` |
| Family label | `unknown` |
| File name | `k.mips` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:24` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e8d8dc8c6310cd0c062180414ba6c8e` |
| SHA-1 | `bb79cfd30067cc0f5627c6da5ee236602f73501e` |
| SHA-256 | `bc9e87df2583986f33333325b5c5055cb8b1e21c87e03cc12b3c74938cf535a3` |
| SHA3-384 | `99ed0ee53eb2441b6d2ae4d21719367b3259deb1bce213374cef4cffb4141626720015ed11a661181ec75253aca3d43c` |
| TLSH | `T14DD3917AFE52EEEDC016CA306F31C6A042812DB12D525A313375F79DAB342587B9B6D0` |
| SSDEEP | `1536:mUrq8rUJpMCMwNH+3PYlBURFy3wj4oK9VKWI1CKLOLypfKheT+yyYLzbhKo:m8qDMwB+3PYBUPygjkaF/5+yyevV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_bc9e87df
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bc9e87df2583986f33333325b5c5055cb8b1e21c87e03cc12b3c74938cf535a3"
    family = "unknown"
    file_name = "k.mips"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:24"
  condition:
    hash.sha256(0, filesize) == "bc9e87df2583986f33333325b5c5055cb8b1e21c87e03cc12b3c74938cf535a3"
}
```

### Sample 10: `4ddc285b699e24e6`

| Field | Value |
|---|---|
| SHA-256 | `4ddc285b699e24e622c9fc6518679f937532d592483a6f337ad1a42c459857d9` |
| Family label | `unknown` |
| File name | `k.armv6l` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:21` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b87e1f8dd608b0974f69e63de9e0f0ed` |
| SHA-1 | `035b205ad5d257e1ea7caf03bea80e782d194f4e` |
| SHA-256 | `4ddc285b699e24e622c9fc6518679f937532d592483a6f337ad1a42c459857d9` |
| SHA3-384 | `d52e231961b2c6cb8bde51670f4d3e34e502a2c07b806ae4d596d449d864bef85cf65a9bd4b877d6d66a93af65292ac2` |
| TLSH | `T1FA73F6A9BC429450C1E068FAF66ED1DC335357B8C3D976069E18CB3125CF98E4E7A6C2` |
| TELFHASH | `t158f0592ac7102adc7be4c381c3e2b00adae436aa97021197d90403464623781726f01b` |
| SSDEEP | `1536:GrNyQn6EKyDHIFFvzon5AYCBQfQdK6k5iFdN7fIT:O8gDA3ByQIfV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_4ddc285b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ddc285b699e24e622c9fc6518679f937532d592483a6f337ad1a42c459857d9"
    family = "unknown"
    file_name = "k.armv6l"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:21"
  condition:
    hash.sha256(0, filesize) == "4ddc285b699e24e622c9fc6518679f937532d592483a6f337ad1a42c459857d9"
}
```

### Sample 11: `d08d6f05cd835fef`

| Field | Value |
|---|---|
| SHA-256 | `d08d6f05cd835fef45f598d520cac788e4b1b0f456bffce8e5a389153045dded` |
| Family label | `unknown` |
| File name | `k.powerpc` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:19` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e18b025507d5ee66cd23965d175f7c7d` |
| SHA-1 | `c5b736d7554b241c331718e5f23b80f10011e736` |
| SHA-256 | `d08d6f05cd835fef45f598d520cac788e4b1b0f456bffce8e5a389153045dded` |
| SHA3-384 | `9f084e79b8214e45dfd9ae47726a8ba70ccd28650bef6215be5e939d059d3c1b4bf5191dcc8195e985a464cda839a9e0` |
| TLSH | `T10AD36C00BB1C8D13E5AE6FF01A3F0769F3E626A301D0C475482DEA8917719776787EA9` |
| SSDEEP | `3072:nYUun4ii68kd8HMCyjlpt8/WmO4w812W+E5p6UrN07dhBw3b0JDkyYoYIHvrtoLQ:Junni62srlpmWQ2N` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_d08d6f05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d08d6f05cd835fef45f598d520cac788e4b1b0f456bffce8e5a389153045dded"
    family = "unknown"
    file_name = "k.powerpc"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:19"
  condition:
    hash.sha256(0, filesize) == "d08d6f05cd835fef45f598d520cac788e4b1b0f456bffce8e5a389153045dded"
}
```

### Sample 12: `c7948d3bd20c1ce7`

| Field | Value |
|---|---|
| SHA-256 | `c7948d3bd20c1ce7eed17cd319e39dc3c4c9ecc24510ae1823a18487819de971` |
| Family label | `unknown` |
| File name | `k.sh4` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:16` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bec5de146654ddf2f7553c98a968e88` |
| SHA-1 | `53977c310a9abd4ca575f12aaaf3f60bfcf23435` |
| SHA-256 | `c7948d3bd20c1ce7eed17cd319e39dc3c4c9ecc24510ae1823a18487819de971` |
| SHA3-384 | `6edd92e9d7befea752a1ef6cb891a897b1c1c9de283b83c4ec2cff6ec98ac374bfffc50a4ab5626c6556612be0249c07` |
| TLSH | `T194B30763DD129F1AC116E1F4B1F18E791B02BD6688570EF9A972EAB44183CCEF5053B8` |
| SSDEEP | `1536:1zWJlIwbnDdGQe6tCMKD/44L3N7XtOU1WCRnFe3++/1:1zChe6tCDHNL11WYnu++/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_c7948d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7948d3bd20c1ce7eed17cd319e39dc3c4c9ecc24510ae1823a18487819de971"
    family = "unknown"
    file_name = "k.sh4"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:16"
  condition:
    hash.sha256(0, filesize) == "c7948d3bd20c1ce7eed17cd319e39dc3c4c9ecc24510ae1823a18487819de971"
}
```

### Sample 13: `209150eae4d3d237`

| Field | Value |
|---|---|
| SHA-256 | `209150eae4d3d237653f84166e2a546afcfcaa9e1c856fc364b83e2df542856d` |
| Family label | `unknown` |
| File name | `k.x86_64` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:14` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8919e87ce21ab9cfe47ed1be57e9e07` |
| SHA-1 | `19b6a8f3f9da9c41267c433b8b64c950c963f56a` |
| SHA-256 | `209150eae4d3d237653f84166e2a546afcfcaa9e1c856fc364b83e2df542856d` |
| SHA3-384 | `317fba2627677f3b552bf9bfe38d797ca82a59defc4eb7af95f5c33b0b3abe52355c16d51a5ea1aee0341f30dacc936a` |
| TLSH | `T1C0834B07B661A5ACD58AC07807DF82B2D7ECB071131A36AB2FD7C5313E62DD22E58725` |
| TELFHASH | `t1a23104ced3cc1ab58bb68282a5097c6b399720cb17899986425cfb012c6ffd23790133` |
| SSDEEP | `1536:frNF5ok7ah5DaXTlsc44R+CfGM5dWFVSyd610k7oLzzcO82Nhq3k+39F0SLKXKca:TnezDaXBsJCOKdWbSo65izzB823q0sEt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_209150ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "209150eae4d3d237653f84166e2a546afcfcaa9e1c856fc364b83e2df542856d"
    family = "unknown"
    file_name = "k.x86_64"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:14"
  condition:
    hash.sha256(0, filesize) == "209150eae4d3d237653f84166e2a546afcfcaa9e1c856fc364b83e2df542856d"
}
```

### Sample 14: `d998458cbbf6e05f`

| Field | Value |
|---|---|
| SHA-256 | `d998458cbbf6e05f38d447704a1a0ef412d957f1e7a3cb6f08d8ca01d23576f8` |
| Family label | `unknown` |
| File name | `k.i586` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5017a1aa657e5d53c1d966c8eb0d2829` |
| SHA-1 | `7294e777624f2bcd288eef957ca080f297487c93` |
| SHA-256 | `d998458cbbf6e05f38d447704a1a0ef412d957f1e7a3cb6f08d8ca01d23576f8` |
| SHA3-384 | `ab602ed2b4232f5c7f15766a1229b46d25e6248f32ae127efc4f881d581e5cd30f5538199d8c8d9db71ed5faa5a8cc2e` |
| TLSH | `T11C730945F810CE65D172B1B1A18EE336D934D839231385CBDF5AEE70B95A2C04B6E39E` |
| TELFHASH | `t169212363eb211b6abff1c461dab0a859b9bd3b45b7423870960c17a66fc1f83251d843` |
| SSDEEP | `1536:srN8kGXT+9jpiVJNnfBsLhUEx9ZJoJDa8KJ+dgTYWi:ElGj+9AVng1x9ZGJZs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_d998458c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d998458cbbf6e05f38d447704a1a0ef412d957f1e7a3cb6f08d8ca01d23576f8"
    family = "unknown"
    file_name = "k.i586"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:11"
  condition:
    hash.sha256(0, filesize) == "d998458cbbf6e05f38d447704a1a0ef412d957f1e7a3cb6f08d8ca01d23576f8"
}
```

### Sample 15: `d66d437cf7976d78`

| Field | Value |
|---|---|
| SHA-256 | `d66d437cf7976d7898a15aa745acc26e8618df7cfc73dbf593588019c636969e` |
| Family label | `unknown` |
| File name | `k.i686` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d7cf91e81cca039cb61e7bd507adb134` |
| SHA-1 | `a42cd9272b1de2550c44fd6bb4fe02f6796be896` |
| SHA-256 | `d66d437cf7976d7898a15aa745acc26e8618df7cfc73dbf593588019c636969e` |
| SHA3-384 | `9863087e32ee5ed44609d0f562f63f15d9df7734564c702ed0be7512a9a74135cb3aa47ef9e67dd215cf8e79be791545` |
| TLSH | `T12F734A46FC00EA64D1B2B17151DFD336E9349438230359DBDF8A6E70BA1A6C04BAE74E` |
| TELFHASH | `t1fd21fe57f72067ca7ff8c1e0d4f6903479f82362d7809d29d2484b53ad55e56113e053` |
| SSDEEP | `1536:qrNin8c8zDBGuU+kU6n0bXbljV2uHMEJNIDVc8Vz:Sg8zNjHh7hhtsIsW8V` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_d66d437c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d66d437cf7976d7898a15aa745acc26e8618df7cfc73dbf593588019c636969e"
    family = "unknown"
    file_name = "k.i686"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:09"
  condition:
    hash.sha256(0, filesize) == "d66d437cf7976d7898a15aa745acc26e8618df7cfc73dbf593588019c636969e"
}
```

### Sample 16: `964ba23c48953d6e`

| Field | Value |
|---|---|
| SHA-256 | `964ba23c48953d6e6a996628a105483832f91c8d06178a5c1db70f445428d891` |
| Family label | `unknown` |
| File name | `k.m68k` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a99c42f45844b2351308c2b2089cb794` |
| SHA-1 | `5e3ebf420a11614c166edd065748194bea537751` |
| SHA-256 | `964ba23c48953d6e6a996628a105483832f91c8d06178a5c1db70f445428d891` |
| SHA3-384 | `91892cf3d1df113b9e82b2f8b61de2def42ddf92a89b0c71f5107cd9e6aa6dd633948f970d97d9ef4035bff6deac8afa` |
| TLSH | `T125E3F7C7FE01DEB7F40AE37244A308057530BBA60D625A73726778AAED3A1D41467F86` |
| SSDEEP | `3072:gigGvDWXlZ23yMtbe6o8zQmoeDV5jbiHLl1rulvWlG:lfKXPeyMFe6o89oeMLGJW4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_964ba23c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "964ba23c48953d6e6a996628a105483832f91c8d06178a5c1db70f445428d891"
    family = "unknown"
    file_name = "k.m68k"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:06"
  condition:
    hash.sha256(0, filesize) == "964ba23c48953d6e6a996628a105483832f91c8d06178a5c1db70f445428d891"
}
```

### Sample 17: `6b201f1b5419ec7f`

| Field | Value |
|---|---|
| SHA-256 | `6b201f1b5419ec7fdec4b94c15e2e5cdaf7eccafed5064b884420353a903a11f` |
| Family label | `unknown` |
| File name | `k.i486` |
| File type | `elf` |
| First seen | `2026-12-16 11:46:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f3124ebeb433305942dc3c54a953c66` |
| SHA-1 | `7c4e3b6c39aaec24e6aa16afba81411f5d5bd672` |
| SHA-256 | `6b201f1b5419ec7fdec4b94c15e2e5cdaf7eccafed5064b884420353a903a11f` |
| SHA3-384 | `38166dd710c02e03d9daefe0252e0cd3d4e52152c4e0c2be136441847e75c649b099a0a567e1b48cda7945265bd9d11f` |
| TLSH | `T17E730945F810CE65D172B1B1A18EE336D934D839231385CBDF5AEE70B95A2C04B6E39E` |
| TELFHASH | `t169212363eb211b6abff1c461dab0a859b9bd3b45b7423870960c17a66fc1f83251d843` |
| SSDEEP | `1536:/rN8kGXT+9jpiVJNnfBsLhUEx9ZJoJDa8KJ+dgTYWi:zlGj+9AVng1x9ZGJZs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_6b201f1b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b201f1b5419ec7fdec4b94c15e2e5cdaf7eccafed5064b884420353a903a11f"
    family = "unknown"
    file_name = "k.i486"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:04"
  condition:
    hash.sha256(0, filesize) == "6b201f1b5419ec7fdec4b94c15e2e5cdaf7eccafed5064b884420353a903a11f"
}
```

### Sample 18: `36f5ad86c13a04bd`

| Field | Value |
|---|---|
| SHA-256 | `36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e` |
| Family label | `unknown` |
| File name | `36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e` |
| File type | `elf` |
| First seen | `2026-12-16 11:42:43` |
| Reporter | `tc033` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f55845dac2f16f5ba6413fce47261f45` |
| SHA-1 | `ea9e998574ff0b91145600f3b7ac69a0d0e8539a` |
| SHA-256 | `36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e` |
| SHA3-384 | `a181bfb7f78bfa91e89ceba1076eb5f7b8b240ef5dc4775722a427b6ddbd71527f69d0d0ffe49ecd3a90026e763673f4` |
| TLSH | `T19AE0263A3F000DB3E062CD395655435013CD1097B03ED7C83A60FE94BA5E94A17E1534` |
| SSDEEP | `6:Btk/tKXogIl08GppktknDT1lejl9+Nvnr2CilYvelbZQnvhEj86lA12kHY6mCHfH:B/ogIl0/ktknDT1Yl9yvnr2/lYWlbCnj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_36f5ad86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e"
    family = "unknown"
    file_name = "36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e"
    file_type = "elf"
    first_seen = "2026-12-16 11:42:43"
  condition:
    hash.sha256(0, filesize) == "36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e"
}
```

### Sample 19: `0a3f76c018cabba2`

| Field | Value |
|---|---|
| SHA-256 | `0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1` |
| Family label | `unknown` |
| File name | `0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1` |
| File type | `elf` |
| First seen | `2026-12-16 11:42:30` |
| Reporter | `tc033` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `286d939e348af1f81b6a155b558fd510` |
| SHA-1 | `a6947c9aa71ddeda5fd0ab9b3a4eed09565e8c37` |
| SHA-256 | `0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1` |
| SHA3-384 | `e6f65ccdcf9cf36fea4633218c7d8fd0171f459d3aad1adc66115b6afc40060d672a7ee535b82e1e80ee666cc0853419` |
| TLSH | `T1F221F11E6F500E33D9A6CC37529A136129CC442B712A57997370DA54BA2FA0AA3C38EC` |
| SSDEEP | `24:RmpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLC2:R2MpnuDW3l6df9HOScTLmPkOTlFn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_0a3f76c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1"
    family = "unknown"
    file_name = "0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1"
    file_type = "elf"
    first_seen = "2026-12-16 11:42:30"
  condition:
    hash.sha256(0, filesize) == "0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1"
}
```

### Sample 20: `39832beecff6f34c`

| Field | Value |
|---|---|
| SHA-256 | `39832beecff6f34c71104a4e6f2a6aa322c6d8e0b9980d3bfbc1345caa29da12` |
| Family label | `Mirai` |
| File name | `636d52223866.elf` |
| File type | `elf` |
| First seen | `2026-12-16 11:36:32` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a28a49b13e9c12d5146e3b1184db172` |
| SHA-1 | `878c9f076f90a66c188bf5b683d329fa2b34b1f7` |
| SHA-256 | `39832beecff6f34c71104a4e6f2a6aa322c6d8e0b9980d3bfbc1345caa29da12` |
| SHA3-384 | `be0d190bf450dae4aa78c9aaebcbfdb240743a64a4a6d98df33539b441a90dd7cf221d1fd972fe38ca8423de580de7a4` |
| TLSH | `T10621A8E127E09EBDC8F051BE9E5B0250B3785F00E1C77122831CB3699C26E3DAC2B01A` |
| SSDEEP | `24:uTcRKGpa7Urz/jlfDZXK1hZVbBBuLlC9g:uARKGpa7UrLZKLBuU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_39832bee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39832beecff6f34c71104a4e6f2a6aa322c6d8e0b9980d3bfbc1345caa29da12"
    family = "Mirai"
    file_name = "636d52223866.elf"
    file_type = "elf"
    first_seen = "2026-12-16 11:36:32"
  condition:
    hash.sha256(0, filesize) == "39832beecff6f34c71104a4e6f2a6aa322c6d8e0b9980d3bfbc1345caa29da12"
}
```

### Sample 21: `7294ef15dc773fed`

| Field | Value |
|---|---|
| SHA-256 | `7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9` |
| Family label | `unknown` |
| File name | `Affinity-2027-86.64.7-latest-win-x64.exe` |
| File type | `exe` |
| First seen | `2026-12-16 11:29:42` |
| Reporter | `SquiblydooBlog` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6d25ff6f1f93bf29a0d5800cb1bb42b` |
| SHA-1 | `d56f58ed124f199699a066169d3055fefb0c1811` |
| SHA-256 | `7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9` |
| SHA3-384 | `d58f4f21a951b33a4ced3b902c46a031c1e8732a6fc5bd804713ef35865c8c8902c768cfbd3d50cb953539058122c81a` |
| IMPHASH | `88016fcdef7f227c62171d0afad9aae4` |
| TLSH | `T1F158335FE34F242DE0359337BA76E410453F6B61951B4E0A9BF4889CFF6A0B0493D29A` |
| SSDEEP | `3145728:LUOFDliv+UIFvT501RQqx+x0htP7Nky1DPojr2Z4816DZ6JH:LlFhY+UIFlAQqQQLPojr2Z4cmZA` |
| ICON-DHASH | `01fefefefee8e8f0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_7294ef15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9"
    family = "unknown"
    file_name = "Affinity-2027-86.64.7-latest-win-x64.exe"
    file_type = "exe"
    first_seen = "2026-12-16 11:29:42"
  condition:
    hash.sha256(0, filesize) == "7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9"
}
```

### Sample 22: `2e7ebb0501e223b3`

| Field | Value |
|---|---|
| SHA-256 | `2e7ebb0501e223b342a09ce4c8081c76105ab58f3ce80b898baaef76d337efe3` |
| Family label | `unknown` |
| File name | `install.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:14:05` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b08b6aaa42644c8864a668efb6883519` |
| SHA-1 | `ab8ba4996cced30fb72cdc681630b21a27e38822` |
| SHA-256 | `2e7ebb0501e223b342a09ce4c8081c76105ab58f3ce80b898baaef76d337efe3` |
| SHA3-384 | `022c530af74dd50e376410cc9b87f34d4d522590692c26795223faf42cc59727ace8cd7360b5da30e8c9877dfe675774` |
| TLSH | `T18C518ED961505B707CABDB63F7ED5889B280949A6CD1FEA8D8EC3CF4EC9ED043045682` |
| SSDEEP | `48:vIsU5hAUnUfaUk0UGUH1UPjkUHUiUMUlUrUcyUpQU8UMUsn:vIsUbAUnUfaUk0UGUH1UwUHUiUMUlUro` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_2e7ebb05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e7ebb0501e223b342a09ce4c8081c76105ab58f3ce80b898baaef76d337efe3"
    family = "unknown"
    file_name = "install.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:14:05"
  condition:
    hash.sha256(0, filesize) == "2e7ebb0501e223b342a09ce4c8081c76105ab58f3ce80b898baaef76d337efe3"
}
```

### Sample 23: `5a27b6f08db819c8`

| Field | Value |
|---|---|
| SHA-256 | `5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132` |
| Family label | `unknown` |
| File name | `5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132` |
| File type | `elf` |
| First seen | `2026-12-16 11:12:39` |
| Reporter | `tc033` |
| Tags | `arm, cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c0fb1341f098fad72f67e04e4bad822` |
| SHA-1 | `0e16d35aff0cf25c121ee437257479e9c1ab22a4` |
| SHA-256 | `5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132` |
| SHA3-384 | `5eebb8d17451df9923b14954f28e45dd2ad647e50cf77c0a1759b18b648c877103bcdba49879b5c3dd9f1ba10023ec21` |
| TLSH | `T1B8E01246C7C3BC57CC70027686034F751290CCD40710C7039A72182C2C173451D460ED` |
| SSDEEP | `6:BtkHlgLyaYX4ll0tfQXlaMFuilKl0NN1ZrIilKl0NN1Zz:BrLyxX4llMQvy0N7rS0N7z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_5a27b6f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132"
    family = "unknown"
    file_name = "5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132"
    file_type = "elf"
    first_seen = "2026-12-16 11:12:39"
  condition:
    hash.sha256(0, filesize) == "5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132"
}
```

### Sample 24: `de8d3e01c6d3dc7a`

| Field | Value |
|---|---|
| SHA-256 | `de8d3e01c6d3dc7aea8d40f2550b7d67c17f966ae44882812414fc2a0ba2ea57` |
| Family label | `Mirai` |
| File name | `de8d3e01c6d3.elf` |
| File type | `elf` |
| First seen | `2026-12-16 11:10:09` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8854195ee05cdb32ba18cdac1f965f42` |
| SHA-1 | `ffce209afad9257a0cad5b4a520469e0773e3ed3` |
| SHA-256 | `de8d3e01c6d3dc7aea8d40f2550b7d67c17f966ae44882812414fc2a0ba2ea57` |
| SHA3-384 | `6b61c564be368c3af9a41444df36aa221ed2a96d63c56f09c0d7a8dd6f104683c3e946b2b9127987c63474444b1a9791` |
| TLSH | `T19E31241E6F800F37DD66CC37025B53613ACC802B716A63966334E964BD2F606A7D38AC` |
| SSDEEP | `24:p/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLCdXZkt:tf2MpnuDW3l6df9HOScTLmPkOTlFSXZM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_024_de8d3e01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de8d3e01c6d3dc7aea8d40f2550b7d67c17f966ae44882812414fc2a0ba2ea57"
    family = "Mirai"
    file_name = "de8d3e01c6d3.elf"
    file_type = "elf"
    first_seen = "2026-12-16 11:10:09"
  condition:
    hash.sha256(0, filesize) == "de8d3e01c6d3dc7aea8d40f2550b7d67c17f966ae44882812414fc2a0ba2ea57"
}
```

### Sample 25: `44776e625db652a8`

| Field | Value |
|---|---|
| SHA-256 | `44776e625db652a804b3b3a8efdb990ba2761abafc4cdc2eb74cf9a3f89c4436` |
| Family label | `unknown` |
| File name | `44776e625db6.elf` |
| File type | `elf` |
| First seen | `2026-12-16 11:09:58` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e2d7e80bbbbb3ab3b757c95b0f46913` |
| SHA-1 | `d5fa3fdf89e80062fa78566a3c7b808320fa8021` |
| SHA-256 | `44776e625db652a804b3b3a8efdb990ba2761abafc4cdc2eb74cf9a3f89c4436` |
| SHA3-384 | `c9c51085c683ada3c8ab0f452971486d6f2932811cd1baec596ad04b3f2b4b51b304cb55c900c62a494c8e1526402704` |
| TLSH | `T13F21E21A6F800F67DEA2CC33019A27512ACC406B712A77D46674E954B92FA4993D38F8` |
| SSDEEP | `24:p/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UT6:tf2MpnuDW3l6df9HOScT6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_44776e62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44776e625db652a804b3b3a8efdb990ba2761abafc4cdc2eb74cf9a3f89c4436"
    family = "unknown"
    file_name = "44776e625db6.elf"
    file_type = "elf"
    first_seen = "2026-12-16 11:09:58"
  condition:
    hash.sha256(0, filesize) == "44776e625db652a804b3b3a8efdb990ba2761abafc4cdc2eb74cf9a3f89c4436"
}
```

### Sample 26: `8a881d4fe876a3d7`

| Field | Value |
|---|---|
| SHA-256 | `8a881d4fe876a3d73ee5a2cd02a94c3f1edf15cad0dd28d8ff0d103993b7b768` |
| Family label | `unknown` |
| File name | `deploy_all.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:02:13` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2359754df8f189221ecc3ab7ed9e96b2` |
| SHA-1 | `9e010ff7f9e77b91a07a7b105c23696a75868a83` |
| SHA-256 | `8a881d4fe876a3d73ee5a2cd02a94c3f1edf15cad0dd28d8ff0d103993b7b768` |
| SHA3-384 | `109fcae0f7e702c63b7fe03666f40aaf88f50896a8b3adee4169e4c45b0d97d8d217fa88e13af3e8bb4b2ebf2344ba46` |
| TLSH | `T107315E69324A6FB4ACC8C67E914FE181E58F004F1E42BC9AB2EFA0A53F94188F635115` |
| SSDEEP | `48:pqUlS4/REC5Zx/LBfuIB/gDEC6DyoltF+:QKSUECNLBn4gCwj3+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_8a881d4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a881d4fe876a3d73ee5a2cd02a94c3f1edf15cad0dd28d8ff0d103993b7b768"
    family = "unknown"
    file_name = "deploy_all.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:13"
  condition:
    hash.sha256(0, filesize) == "8a881d4fe876a3d73ee5a2cd02a94c3f1edf15cad0dd28d8ff0d103993b7b768"
}
```

### Sample 27: `6d69e20953b0ab36`

| Field | Value |
|---|---|
| SHA-256 | `6d69e20953b0ab36f30260d5a510dd473d1078f4cd9f328e3cfb93ba6bfae2b7` |
| Family label | `CoinMiner` |
| File name | `.rr.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:02:11` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `403bfcc7243c934928f1a45e7f67a127` |
| SHA-1 | `05006f5564bfc0f180261c97fa9d5cd097d2b7cd` |
| SHA-256 | `6d69e20953b0ab36f30260d5a510dd473d1078f4cd9f328e3cfb93ba6bfae2b7` |
| SHA3-384 | `2b09778a0159c75e51044cd0706c4f6cca7a96f1f00dfec21241557496fdb6acfbb125345ff679b17aaed580c8d60497` |
| TLSH | `T1227185FBF920C8B0B9884071BE9CB65CA4434B1F8DB2BCA5F09B6468273C065B55E124` |
| SSDEEP | `96:rdfvdBqZEhA86KqG4Nd9xBae2LwRW6lMMR1Jy:RvqZEh/6zxZJ2LwaMR1Jy` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_027_6d69e209
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d69e20953b0ab36f30260d5a510dd473d1078f4cd9f328e3cfb93ba6bfae2b7"
    family = "CoinMiner"
    file_name = ".rr.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:11"
  condition:
    hash.sha256(0, filesize) == "6d69e20953b0ab36f30260d5a510dd473d1078f4cd9f328e3cfb93ba6bfae2b7"
}
```

### Sample 28: `6066dd7f96b6a6c2`

| Field | Value |
|---|---|
| SHA-256 | `6066dd7f96b6a6c20384d08b7c2fc3430685bda18044c69ab5d5ebb9dca04a74` |
| Family label | `unknown` |
| File name | `deploy_enc.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:02:08` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dfb2c5fe4916ffd57ea86799eed77ec1` |
| SHA-1 | `c4c88a2a006957c56bcb184b891e359206ce46e0` |
| SHA-256 | `6066dd7f96b6a6c20384d08b7c2fc3430685bda18044c69ab5d5ebb9dca04a74` |
| SHA3-384 | `0f56129f496971cf84f7188fa67aee19403f14dd4379c8cccabba571a5880352f2e1535d802e07d6483a1ac852719728` |
| TLSH | `T1432130C0E0A4D1BDCC95892A978EA9902427A89B9E6025E4B1F8FDDC1F8D25ED1CD384` |
| SSDEEP | `24:BvyR7ZserbsoBa4CZCk1K2oMjk5cJjXEk5qi9HNpEk5cCYNiwLF5:p8Fsery4CZCk1KDcPq0cCg/F5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_6066dd7f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6066dd7f96b6a6c20384d08b7c2fc3430685bda18044c69ab5d5ebb9dca04a74"
    family = "unknown"
    file_name = "deploy_enc.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:08"
  condition:
    hash.sha256(0, filesize) == "6066dd7f96b6a6c20384d08b7c2fc3430685bda18044c69ab5d5ebb9dca04a74"
}
```

### Sample 29: `32ddadec78c8444d`

| Field | Value |
|---|---|
| SHA-256 | `32ddadec78c8444dc7bb95f84a09d86a2decdc8f7202194f6218959b814fb4de` |
| Family label | `unknown` |
| File name | `deploy_nemeiss.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:02:05` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0277439b781152f20e08c5d7c4192a10` |
| SHA-1 | `a31f0924791cec0026f1b30ebc7dea48e67612e8` |
| SHA-256 | `32ddadec78c8444dc7bb95f84a09d86a2decdc8f7202194f6218959b814fb4de` |
| SHA3-384 | `54020171154be0def2e9b1b0761da2f765cfde6c4114f859ef7455db8d29b174384a3a869af4e9dc96a676616beaab08` |
| TLSH | `T157E0C08AE34AF9F47588C6B4F60157F6240D70C58D62080CB8A2C7496A49589E14D600` |
| SSDEEP | `6:ZDLxn3S06vav/j20Dj0GKAmmLRjgu1uGJ18SF7VU3OXEpr:B1n396voRDjCGUu1JJ18krXEpr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_32ddadec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32ddadec78c8444dc7bb95f84a09d86a2decdc8f7202194f6218959b814fb4de"
    family = "unknown"
    file_name = "deploy_nemeiss.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:05"
  condition:
    hash.sha256(0, filesize) == "32ddadec78c8444dc7bb95f84a09d86a2decdc8f7202194f6218959b814fb4de"
}
```

### Sample 30: `8e5fa602c1bb1e7c`

| Field | Value |
|---|---|
| SHA-256 | `8e5fa602c1bb1e7ca1bbb1234354c317445dfc346c9ffd0d66269a31a5768451` |
| Family label | `Mirai` |
| File name | `xmrig-x86` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:57` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0bf9b715754d6ae5bb3cd028490233f9` |
| SHA-1 | `9ef5c68fb30a077b6778a06b9cdf2e921bd62144` |
| SHA-256 | `8e5fa602c1bb1e7ca1bbb1234354c317445dfc346c9ffd0d66269a31a5768451` |
| SHA3-384 | `139418b53af6ead176409015d5eeda840cce78a8d65a56a5eb8da921e4670d516c221f881eaa576e0ec3a9ec00bf12db` |
| TLSH | `T144467D84F793E4F0F20348F0125AEBBB6420252A6013F5F7FF856B66B077B916B15269` |
| TELFHASH | `t1e1c27fb30488a4f5b7e0440783ab71b4cbe1e4f72ad07df15af57ce19ab2cc26516968` |
| SSDEEP | `98304:w9WHRe+FY9hYG0LwBgXBQMat5PSVDJBIht1hxJnpjalP:aWHRxY9hYBGMabPSVNBWJal` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_8e5fa602
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e5fa602c1bb1e7ca1bbb1234354c317445dfc346c9ffd0d66269a31a5768451"
    family = "Mirai"
    file_name = "xmrig-x86"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:57"
  condition:
    hash.sha256(0, filesize) == "8e5fa602c1bb1e7ca1bbb1234354c317445dfc346c9ffd0d66269a31a5768451"
}
```

### Sample 31: `d6c52031b48d0434`

| Field | Value |
|---|---|
| SHA-256 | `d6c52031b48d04346186fe6fbaed80bb8698d178a2c825d5a56241b7f3fb38b0` |
| Family label | `Mirai` |
| File name | `xmrig-mips` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:54` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cfbcc55f0ab90262903365f926fd37bc` |
| SHA-1 | `3494f4d338fa70da8f689794740bdf2a1505a345` |
| SHA-256 | `d6c52031b48d04346186fe6fbaed80bb8698d178a2c825d5a56241b7f3fb38b0` |
| SHA3-384 | `c975f7fb20d13060fc595e9f16cce5cc99b0a921705c54307ca9eeab707564388bc059355ca97d673f2a8a020cc86516` |
| TLSH | `T122164D173B21CF6DF364D27004B3C96157E521A32AE5909CE27CD318BE61A1E295FEE8` |
| TELFHASH | `t19a01c899ac381374b2d48d1e05dcef34dca6b8d796725c278d80d86a9b69d826e00c2c` |
| SSDEEP | `49152:evedqeOpAQs/QDzhanDzNasFdcOHrHS40D+s3VVdu2rQMBB3f:eve2EFFdEP3/P` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_d6c52031
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c52031b48d04346186fe6fbaed80bb8698d178a2c825d5a56241b7f3fb38b0"
    family = "Mirai"
    file_name = "xmrig-mips"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:54"
  condition:
    hash.sha256(0, filesize) == "d6c52031b48d04346186fe6fbaed80bb8698d178a2c825d5a56241b7f3fb38b0"
}
```

### Sample 32: `413d34f9344e6231`

| Field | Value |
|---|---|
| SHA-256 | `413d34f9344e62310da2013b1a5bb9562433339e112995153e5d5586a23411e6` |
| Family label | `Mirai` |
| File name | `flutter.arm8` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:50` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5434641a87b14966b2da021043622f27` |
| SHA-1 | `6dd3caaed0eceb16a6e8e17e8610d3aadf89e727` |
| SHA-256 | `413d34f9344e62310da2013b1a5bb9562433339e112995153e5d5586a23411e6` |
| SHA3-384 | `0e2d1aa6a1c78170db46fa99670cf05597e6f2d31ec9d5b7bc20a47477c1009eceb4065d49e4645ddc89668b8981e7a2` |
| TLSH | `T156249D405C2EFC63C6CA983C8C4E1E68B2BA7CB41775E23A1C51657F89C5648AFB1F61` |
| SSDEEP | `3072:9dW1OEK0jMP6K+VZxB+dbRIcjvmDyiUxSZwF8qt0tEquoQ:yFy6vLxBcHEMSKF8qpquo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_032_413d34f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "413d34f9344e62310da2013b1a5bb9562433339e112995153e5d5586a23411e6"
    family = "Mirai"
    file_name = "flutter.arm8"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:50"
  condition:
    hash.sha256(0, filesize) == "413d34f9344e62310da2013b1a5bb9562433339e112995153e5d5586a23411e6"
}
```

### Sample 33: `825d29d535448782`

| Field | Value |
|---|---|
| SHA-256 | `825d29d535448782af67069ba0bd382c3895c23233ef63614b6781eb25a6e776` |
| Family label | `Mirai` |
| File name | `qv3-bot.powerpc-440fp` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:45` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40f11c20236cd83eb9785a8d1f0eb621` |
| SHA-1 | `dc5500043ad0bc3a4ae9c0dda8b3eb8b9790a841` |
| SHA-256 | `825d29d535448782af67069ba0bd382c3895c23233ef63614b6781eb25a6e776` |
| SHA3-384 | `6adfd10f3f7e6667bc9077438eb729748a7855c928a54b062be0b91a82f8834c0607d51b4c265b3dfedf0752e781fb37` |
| TLSH | `T102244B02770D4A43D1472DF036F757F183A7A9512AE7E644F21EFE885772AB0A40AF89` |
| TELFHASH | `t10a813059943c09d9de232c29a8ac6bf35847e52632e6bf18ff26ddc0144e429f148d1f` |
| SSDEEP | `6144:X1ZSLIZ1x1XuPskTYSyhTDpsdZeLXUtk/70ePVlYWu6S:XnyI/XgyhpsdZeLXUtk/70ePVlYWu6S` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_825d29d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "825d29d535448782af67069ba0bd382c3895c23233ef63614b6781eb25a6e776"
    family = "Mirai"
    file_name = "qv3-bot.powerpc-440fp"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:45"
  condition:
    hash.sha256(0, filesize) == "825d29d535448782af67069ba0bd382c3895c23233ef63614b6781eb25a6e776"
}
```

### Sample 34: `bb963272dd146c3c`

| Field | Value |
|---|---|
| SHA-256 | `bb963272dd146c3cf35d89e78d6498dce98429034f547774287c58726a0f6576` |
| Family label | `Mirai` |
| File name | `qv3-bot.i686` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ae2e81cbf4fe460c0571168ff5ec9ec` |
| SHA-1 | `a15dc7f51afc05b73347d0abe488feef1c34b624` |
| SHA-256 | `bb963272dd146c3cf35d89e78d6498dce98429034f547774287c58726a0f6576` |
| SHA3-384 | `79a135b0de95ff73a2cabfd860a409563c6166d802ba2289d68403e530b290e2afb019c8762134f135977ca3ce0327d7` |
| TLSH | `T1AD145B417646C9F3D4830FF512A79B354632E82A5B2F9A45F36DBDF88E074C9B20A358` |
| TELFHASH | `t102814259943c09dd9e232c28a8ac6bf35847e52a32e67f18ff16ddc0144e429f548d1f` |
| SSDEEP | `6144:qws4zFJbWn5al9WETnG+0QA05jbf/D0MKclzWciA:qwdzFJIYnG+TA05jbf/D0MKclzWciA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_bb963272
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb963272dd146c3cf35d89e78d6498dce98429034f547774287c58726a0f6576"
    family = "Mirai"
    file_name = "qv3-bot.i686"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:42"
  condition:
    hash.sha256(0, filesize) == "bb963272dd146c3cf35d89e78d6498dce98429034f547774287c58726a0f6576"
}
```

### Sample 35: `3376d20ba2493e50`

| Field | Value |
|---|---|
| SHA-256 | `3376d20ba2493e50ef5fab3ebcaf2fd27ad78e6e5d567c3701b4d70a30e5bd78` |
| Family label | `Mirai` |
| File name | `qv3-bot.m68k` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aabfb56c15fef4246b92f6ec084068b3` |
| SHA-1 | `bab309b57b0bed6221865b8054be0de8ad1916ca` |
| SHA-256 | `3376d20ba2493e50ef5fab3ebcaf2fd27ad78e6e5d567c3701b4d70a30e5bd78` |
| SHA3-384 | `9faa611264a57c20f3a07080cad5cd42ac7d071cac3ad3c00cf614f006117beb4249b83cb5d915c42aa7904343611369` |
| TLSH | `T172341A83F905DEB7F40EE77304D307257271FB6249531A26B21779BAAA3A3C4242AF45` |
| TELFHASH | `t1ed812059943c09d9ee232c29a8ac6bf35847e52632e6bf28ff16ddc0144e429f158d1f` |
| SSDEEP | `6144:CueMi+eynLIJkYHwmaIZ2Ljjp+6/YgwXjtk/70TPVzYWUiS:CueMDlmcjp+6/LwXjtk/70TPVzYWUiS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_3376d20b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3376d20ba2493e50ef5fab3ebcaf2fd27ad78e6e5d567c3701b4d70a30e5bd78"
    family = "Mirai"
    file_name = "qv3-bot.m68k"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:39"
  condition:
    hash.sha256(0, filesize) == "3376d20ba2493e50ef5fab3ebcaf2fd27ad78e6e5d567c3701b4d70a30e5bd78"
}
```

### Sample 36: `38731bf78e33e582`

| Field | Value |
|---|---|
| SHA-256 | `38731bf78e33e582aba4bd37ed0e00969897c95f0929eea3930b249ebdc94699` |
| Family label | `Mirai` |
| File name | `qv3-bot.mips` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41c3f0a24aa23b8bed36a0fc2c65f535` |
| SHA-1 | `bb5e8961643c3ff8f80190fc52bb28848cb21acf` |
| SHA-256 | `38731bf78e33e582aba4bd37ed0e00969897c95f0929eea3930b249ebdc94699` |
| SHA3-384 | `5e0a018faf0d1e6ea6907f77a07b01a6d53d51d07b4a800cab4979d9fc22e7b3c277ebd81cf55be4bce83cc1e9c7f6b2` |
| TLSH | `T19E54C91A3E21DF7FF568873047B3CA2086D976D626D19756F25CD71C1E2028E680FBA8` |
| TELFHASH | `t140812059943c09d9de232c29a9ac6bf35847e52632e6bf18ff16ddc0144e429f148d1f` |
| SSDEEP | `6144:5NlnlCSsbD3a0X43f6ugqCeOzGJoZgCz6YjuUe6uapv:DfsXRgAGJoZgCz6YjuUe6uapv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_38731bf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38731bf78e33e582aba4bd37ed0e00969897c95f0929eea3930b249ebdc94699"
    family = "Mirai"
    file_name = "qv3-bot.mips"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:37"
  condition:
    hash.sha256(0, filesize) == "38731bf78e33e582aba4bd37ed0e00969897c95f0929eea3930b249ebdc94699"
}
```

### Sample 37: `f636c0d2cd47201f`

| Field | Value |
|---|---|
| SHA-256 | `f636c0d2cd47201f38dc1e7b1b310b1b314ac001f1d41be58f44ce5340041506` |
| Family label | `Mirai` |
| File name | `qv3-bot.i586` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `86dc9c755bea420bdb629150e8769e79` |
| SHA-1 | `b9672e9877b90b1726efa3e5087c9194671bdedf` |
| SHA-256 | `f636c0d2cd47201f38dc1e7b1b310b1b314ac001f1d41be58f44ce5340041506` |
| SHA3-384 | `2e07ef0c1df1a8c0f287d16f465ad6ed210832d5e24e25ac3780928c819fc1e228cc1401f77a7fbc7d4edf12f256755e` |
| TLSH | `T1FF144A42A652CAB3D4C31FB512A787610633E83A1B2FDA85F76DBCB45E551C8F50A32C` |
| TELFHASH | `t102814259943c09dd9e232c28a8ac6bf35847e52a32e67f18ff16ddc0144e429f548d1f` |
| SSDEEP | `3072:vW77W6D2TqmMYWZ3bIk5jN7sW8+SUtzpmGQsTwdyhfAQ5jbf/D0MKclzWciA:vW77WomYc+7sb+SUPmGQ0fAQ5jbf/D02` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_f636c0d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f636c0d2cd47201f38dc1e7b1b310b1b314ac001f1d41be58f44ce5340041506"
    family = "Mirai"
    file_name = "qv3-bot.i586"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:33"
  condition:
    hash.sha256(0, filesize) == "f636c0d2cd47201f38dc1e7b1b310b1b314ac001f1d41be58f44ce5340041506"
}
```

### Sample 38: `3e0ddb67529f8753`

| Field | Value |
|---|---|
| SHA-256 | `3e0ddb67529f8753b252acfb438d4275de38eeb035314e0c0ee4c74ee48ca773` |
| Family label | `Mirai` |
| File name | `qv3-bot.powerpc` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `03a9d7c788f9231fa7829cd196ca88cd` |
| SHA-1 | `c8337612a19980a400d6dfe5cc46ed7c2c74aae8` |
| SHA-256 | `3e0ddb67529f8753b252acfb438d4275de38eeb035314e0c0ee4c74ee48ca773` |
| SHA3-384 | `081a5171c1d5f8eaeac1847629ad01a1ea6a81a7edf6e70b38bb820cee0b04d76da8614dfd01aece2be98e08579fed03` |
| TLSH | `T126245B02731C0E43D1572EF026F727F183ABED512AA3A644F61EFE845376AB16449F89` |
| TELFHASH | `t10a813059943c09d9de232c29a8ac6bf35847e52632e6bf18ff26ddc0144e429f148d1f` |
| SSDEEP | `6144:qXzWBjxVvvYCYVZg/9TeLXUtk/70ePVlYWu6S:xzPmK/9TeLXUtk/70ePVlYWu6S` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_3e0ddb67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e0ddb67529f8753b252acfb438d4275de38eeb035314e0c0ee4c74ee48ca773"
    family = "Mirai"
    file_name = "qv3-bot.powerpc"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:30"
  condition:
    hash.sha256(0, filesize) == "3e0ddb67529f8753b252acfb438d4275de38eeb035314e0c0ee4c74ee48ca773"
}
```

### Sample 39: `6236e871a82ece7c`

| Field | Value |
|---|---|
| SHA-256 | `6236e871a82ece7cc62d06b71c81ba5fe92a706df53aced29b278136b7344aa9` |
| Family label | `unknown` |
| File name | `crypter-bot` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:27` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `377b5ba4df53a525e1e764546d9ae415` |
| SHA-1 | `3b08f73dd90470281b45a1e766c45289517c21a3` |
| SHA-256 | `6236e871a82ece7cc62d06b71c81ba5fe92a706df53aced29b278136b7344aa9` |
| SHA3-384 | `59ed1cbd25c34d9c51828de0ee3285e3f1aaea7562d1678ac7255301fa38f5e7a56c9a3bbb1734081b64a478bcf7e68f` |
| TLSH | `T156E67C13FA1204DADA6ECC32852EA52FA7B07206630166F72E8C5F162F45FD54F3A785` |
| TELFHASH | `t1ae21ce4968380aeae0f25a505c302892c657d52c7d218714ff30ded24fae448f622e4f` |
| SSDEEP | `98304:y3LnaMT+7zFBnGBhbUpa9FZ8gtdm45ybJdi6ghkyNvXOKq3:odEzTo/l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_6236e871
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6236e871a82ece7cc62d06b71c81ba5fe92a706df53aced29b278136b7344aa9"
    family = "unknown"
    file_name = "crypter-bot"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:27"
  condition:
    hash.sha256(0, filesize) == "6236e871a82ece7cc62d06b71c81ba5fe92a706df53aced29b278136b7344aa9"
}
```

### Sample 40: `87978dec0ab97046`

| Field | Value |
|---|---|
| SHA-256 | `87978dec0ab9704602af429a28f0f50c8bca7bcf7c99190f903f2debfc7f4471` |
| Family label | `Mirai` |
| File name | `flutter.x86` |
| File type | `elf` |
| First seen | `2026-12-16 11:01:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87e584dcff39369316a371bd24340e1a` |
| SHA-1 | `bf816203613886c89b0cbfa1c244c656c9bfac06` |
| SHA-256 | `87978dec0ab9704602af429a28f0f50c8bca7bcf7c99190f903f2debfc7f4471` |
| SHA3-384 | `0d82495fc0a558b0c728de02b86b32b879f94784ce11405a1753bd85a43cf4a8d6309d3534c2d7ef884e26e99afdead0` |
| TLSH | `T1C1247C41F79AEBF4F80244F1815FA339AD750C3970309ADBEF826BB2D4612515F6B229` |
| TELFHASH | `t1c63151094a702cfaf3571dc12292541b553d0d4883e77de10ad37ebaad92e800560c39` |
| SSDEEP | `6144:mCqJiA+aDMJUwMnp+MrwV0Z9oopz+VRLELkUUzG8Y:HqJiA+aDMJUwMnp+kwqXnKj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_87978dec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87978dec0ab9704602af429a28f0f50c8bca7bcf7c99190f903f2debfc7f4471"
    family = "Mirai"
    file_name = "flutter.x86"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:19"
  condition:
    hash.sha256(0, filesize) == "87978dec0ab9704602af429a28f0f50c8bca7bcf7c99190f903f2debfc7f4471"
}
```

### Sample 41: `b82089e7ec2b53e5`

| Field | Value |
|---|---|
| SHA-256 | `b82089e7ec2b53e5e34c6e534ad72fd8ae66c8e5ad1a73bc0cbf22c640d44064` |
| Family label | `unknown` |
| File name | `.r.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:01:00` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `349adba5c88dfe0741e6f877cad4592f` |
| SHA-1 | `0eaa6ed05574c5d505fe5191fd5f833a719d02b8` |
| SHA-256 | `b82089e7ec2b53e5e34c6e534ad72fd8ae66c8e5ad1a73bc0cbf22c640d44064` |
| SHA3-384 | `917d4e69dcc43d60629aa0865b16dd902aafdd28661a916c13241e7b49e2c1665ac93b5a63c5d7c014b8270230841878` |
| TLSH | `T101E07D723B6448382989C1287D697415F6424D032D5F6CF0709191007915640B974970` |
| SSDEEP | `6:hzu5QoLaSyDa6cKXULaQFzsxqMQVGDJ0lIvJJKtiqBgv1r+2PJwXcDF2:wbA5ShaQVG10yJaW1y2Pej` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_b82089e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b82089e7ec2b53e5e34c6e534ad72fd8ae66c8e5ad1a73bc0cbf22c640d44064"
    family = "unknown"
    file_name = ".r.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:01:00"
  condition:
    hash.sha256(0, filesize) == "b82089e7ec2b53e5e34c6e534ad72fd8ae66c8e5ad1a73bc0cbf22c640d44064"
}
```

### Sample 42: `839090cc1aac6617`

| Field | Value |
|---|---|
| SHA-256 | `839090cc1aac6617c01525096f846aeb51514b024593a9d6678cfc710998c35f` |
| Family label | `unknown` |
| File name | `start.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:00:58` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74d32ba420d0e57d5197a8c2b39abe72` |
| SHA-1 | `e75ee02e0defa8f7b8a6a9fbc3884df8f5308759` |
| SHA-256 | `839090cc1aac6617c01525096f846aeb51514b024593a9d6678cfc710998c35f` |
| SHA3-384 | `a3588aebd4c0cde4f8ad3a772aa1357687bc9bbbb8f3624124cac55cab8797ab00f1169c20e2cc0b774fd3378b4da389` |
| TLSH | `T1FCB02B8520089AA10608C1083C140CB57AAB95AF3D017C8E8080C65421301C05CE9781` |
| SSDEEP | `3:TKH/E7W6+uv6LXxDL3SIVKe1EFGtooBPdyQiXWRma:z7z/v2BLCoh1EFGt/ZdyQka` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_839090cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "839090cc1aac6617c01525096f846aeb51514b024593a9d6678cfc710998c35f"
    family = "unknown"
    file_name = "start.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:00:58"
  condition:
    hash.sha256(0, filesize) == "839090cc1aac6617c01525096f846aeb51514b024593a9d6678cfc710998c35f"
}
```

### Sample 43: `2ea9a9f255b2764f`

| Field | Value |
|---|---|
| SHA-256 | `2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185` |
| Family label | `unknown` |
| File name | `2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:00:55` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83f47d9626f6551826f419a72b96c5e5` |
| SHA-1 | `b0ff5c4bf401541cfa7b3b6fae6f53968e9a2aff` |
| SHA-256 | `2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185` |
| SHA3-384 | `54f4fa123dcd27e9d8507646f7899fd5ed10afcf6276caf2ed2400ebfd049301207334ea7290f4dbdc5deff4f2921f90` |
| TLSH | `T1365155E4F93CDC78772DC1F8DB1A4569B4C3585F8421B90C90C38C39AA88DD83A9E653` |
| SSDEEP | `48:AvvxY+zqLlyvxoJvsTnaqwVMOxDZI8MOxDZIg/bC/DZIeKKB4MLNWBB:wvaRLEJo+aqwSOFuZOFugUuWcB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_2ea9a9f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185"
    family = "unknown"
    file_name = "2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:00:55"
  condition:
    hash.sha256(0, filesize) == "2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185"
}
```

### Sample 44: `0ae85b17f77bad3f`

| Field | Value |
|---|---|
| SHA-256 | `0ae85b17f77bad3f94ccf01b51e2445ef9b403d4ce03e5d71b1baa475afad8be` |
| Family label | `Mirai` |
| File name | `ARM-SABLONLARI.sh` |
| File type | `sh` |
| First seen | `2026-12-16 11:00:53` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4059abfdc86f25eb68134e8be499b8dd` |
| SHA-1 | `57166b75be31c1683fac4aacfb0189afc1bca6e5` |
| SHA-256 | `0ae85b17f77bad3f94ccf01b51e2445ef9b403d4ce03e5d71b1baa475afad8be` |
| SHA3-384 | `759b129371d5043ee5a4b173335becac561f9f489b8048a664094842eec74b6d86ec03d594ab9259df9fd91aacb042f5` |
| TLSH | `T1307106EE80215F355982564D3253F8D0F833C45A4AD2FE1EBD6C02F8DBBAA706E1991D` |
| SSDEEP | `96:2KBKfKaD4KHKeK8piK1WKbKeK1Qj/K4KuKKKFKYKy3KSKWKo+1j:2uUQKHrpiyW0vqQ/fhtmjLbRcj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_0ae85b17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ae85b17f77bad3f94ccf01b51e2445ef9b403d4ce03e5d71b1baa475afad8be"
    family = "Mirai"
    file_name = "ARM-SABLONLARI.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:00:53"
  condition:
    hash.sha256(0, filesize) == "0ae85b17f77bad3f94ccf01b51e2445ef9b403d4ce03e5d71b1baa475afad8be"
}
```

### Sample 45: `b65e0a6bd3739343`

| Field | Value |
|---|---|
| SHA-256 | `b65e0a6bd3739343c6bc6ad897c83789bcdd4967dbb11977ca34b63743a0abb9` |
| Family label | `unknown` |
| File name | `boot.hta` |
| File type | `hta` |
| First seen | `2026-12-16 11:00:49` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d33be2deba17626a9aa0a47186dbc75` |
| SHA-1 | `93b68a8c955637c7dd455e2aebdbd71ff4e7abbf` |
| SHA-256 | `b65e0a6bd3739343c6bc6ad897c83789bcdd4967dbb11977ca34b63743a0abb9` |
| SHA3-384 | `2d9fcc02eef39f4a6352c658cb3807700779bb8e319469b248e3c8acb687141863369fbc173c55da1ccbd61565a28240` |
| TLSH | `T117311D886CCAA108A22BF3AA5B9F610CF442D05A365DDD55318CE680FF05B38A15D7DB` |
| SSDEEP | `48:VUq7dknqJW5nV/QYFh0KQlJly4lHIYpNM:V37d9YdHFhClyioCM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_b65e0a6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b65e0a6bd3739343c6bc6ad897c83789bcdd4967dbb11977ca34b63743a0abb9"
    family = "unknown"
    file_name = "boot.hta"
    file_type = "hta"
    first_seen = "2026-12-16 11:00:49"
  condition:
    hash.sha256(0, filesize) == "b65e0a6bd3739343c6bc6ad897c83789bcdd4967dbb11977ca34b63743a0abb9"
}
```

### Sample 46: `9a9e914524aa48d0`

| Field | Value |
|---|---|
| SHA-256 | `9a9e914524aa48d0af65a9e476be4a116ff1b82b8a8504e819ea8d427234208f` |
| Family label | `unknown` |
| File name | `descarga.hta` |
| File type | `hta` |
| First seen | `2026-12-16 11:00:46` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `19dedec23c026e147392b89982ece6fd` |
| SHA-1 | `bd8ed53468391209719b4d7cb74b27797524af3f` |
| SHA-256 | `9a9e914524aa48d0af65a9e476be4a116ff1b82b8a8504e819ea8d427234208f` |
| SHA3-384 | `d2e79bcca81d6f4a55aecb074838bfa878fe52ef77c4f93b9bf6aecd083b4775c103f7583937c3152212bde0fef5afa5` |
| TLSH | `T100F0900BEE30E22C020BCAB350F5E8183EC3014321004F46FECCC4A28F10B228A212EB` |
| SSDEEP | `12:hYMFoF2x2gvN2hZFTqYGaTAxgn8fb1FOR1xwfh8G8VohZIr4Nbx4IQL:hYM+Ax2qNUZFThGaMxgwbO1WmZhr4NW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_9a9e9145
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a9e914524aa48d0af65a9e476be4a116ff1b82b8a8504e819ea8d427234208f"
    family = "unknown"
    file_name = "descarga.hta"
    file_type = "hta"
    first_seen = "2026-12-16 11:00:46"
  condition:
    hash.sha256(0, filesize) == "9a9e914524aa48d0af65a9e476be4a116ff1b82b8a8504e819ea8d427234208f"
}
```

### Sample 47: `07da3ec51d48de62`

| Field | Value |
|---|---|
| SHA-256 | `07da3ec51d48de62e11d27000630ba22e2ecefe9284483cdfd1402805772c8b2` |
| Family label | `Mirai` |
| File name | `flutter.arm6` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a03c80b3215e496c2d5b7c3e723af543` |
| SHA-1 | `efe7cdb4a63a920d3a1a1afcbfa3c96db95043ee` |
| SHA-256 | `07da3ec51d48de62e11d27000630ba22e2ecefe9284483cdfd1402805772c8b2` |
| SHA3-384 | `ce9316f8547d0b751abf5bc0c05ad0e99d971c8223e5a4d960efc9a5ea5846bcc17c763d267c3a1a1468a0f991537b3b` |
| TLSH | `T1492406AAFC42E591C5D429BEF96E51CC334303A9D6EB7102DC05CB2575DF98A0E3EA42` |
| SSDEEP | `6144:oABpsZiP5I0GD4rcRAje8obP/6a0XnDzptg7:7BpsZiZlrboWa03Dt` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_07da3ec5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07da3ec51d48de62e11d27000630ba22e2ecefe9284483cdfd1402805772c8b2"
    family = "Mirai"
    file_name = "flutter.arm6"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:42"
  condition:
    hash.sha256(0, filesize) == "07da3ec51d48de62e11d27000630ba22e2ecefe9284483cdfd1402805772c8b2"
}
```

### Sample 48: `c41686c8050bf758`

| Field | Value |
|---|---|
| SHA-256 | `c41686c8050bf7581a44ac6a4207006415173b749068f6152314cdd009179b26` |
| Family label | `Mirai` |
| File name | `qv3-bot.x86_64.static` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `059e760fa51f98d2d01e617f8efa4332` |
| SHA-1 | `4a600cf8fd2c49f2a116db2a1975dcfaf6a6fccc` |
| SHA-256 | `c41686c8050bf7581a44ac6a4207006415173b749068f6152314cdd009179b26` |
| SHA3-384 | `7421138bdeccc52c56ecbc551f9d15e1649cde61e5fe586d692569422820b63a3b24b2fd7b850dd7b71302a479ce6deb` |
| TLSH | `T139557D56B2F374BEC067C030839BDB72A935F46542322D7B65C4DA342EA2E601B19F67` |
| TELFHASH | `t165017dae457c7e094a137874afec51b2640b4877df2a0f2199218335311d1d2c9498bb` |
| SSDEEP | `24576:j1oLPK45hC4l5mUC3vo7zkWhAi98ZPuXnuZi6CB:jizK45Q4lIUC3Q7zkWhRySnuZg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_c41686c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c41686c8050bf7581a44ac6a4207006415173b749068f6152314cdd009179b26"
    family = "Mirai"
    file_name = "qv3-bot.x86_64.static"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:39"
  condition:
    hash.sha256(0, filesize) == "c41686c8050bf7581a44ac6a4207006415173b749068f6152314cdd009179b26"
}
```

### Sample 49: `15685826a477b825`

| Field | Value |
|---|---|
| SHA-256 | `15685826a477b825d6621048aef20c7f0145415cfc47a7d2e31bc14e590f34f0` |
| Family label | `Mirai` |
| File name | `qv3-bot.sh4` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d3c671b76a0b596411f8ea71c72fd799` |
| SHA-1 | `e468858ad3ae3b782522f2f21fc05e62659360ad` |
| SHA-256 | `15685826a477b825d6621048aef20c7f0145415cfc47a7d2e31bc14e590f34f0` |
| SHA3-384 | `95421d8ef40fc851049319157aca7a54aaf374548204581e72d8199b96c7a5b790119714d97ec5ea841e75de3c90e0f1` |
| TLSH | `T196145C13ADA95F97C5866FB961A34B740753E8110B470FBAB52AEAF44603DCCF9093B0` |
| TELFHASH | `t1e0812059943c09d9de232c29a9ac6bf35847e52a32e6bf18ff16dec0144e429f148d1f` |
| SSDEEP | `6144:Yr5lwhmsTn/3sWi8ElUtZ/7toP/lYW1ie:k5lvsT/Pi8ElUtZ/7toP/lYW1ie` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_15685826
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15685826a477b825d6621048aef20c7f0145415cfc47a7d2e31bc14e590f34f0"
    family = "Mirai"
    file_name = "qv3-bot.sh4"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:36"
  condition:
    hash.sha256(0, filesize) == "15685826a477b825d6621048aef20c7f0145415cfc47a7d2e31bc14e590f34f0"
}
```

### Sample 50: `fad1d5d1bf62a5c5`

| Field | Value |
|---|---|
| SHA-256 | `fad1d5d1bf62a5c5ec5050487629db930fd7db8a56295d8562652956544a66fd` |
| Family label | `Mirai` |
| File name | `qv3-bot.armv7l` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9ede54a601f3a20a1ae1eb8d5611d34f` |
| SHA-1 | `d366887af82ce85713cfddd7d76d99d91a68924f` |
| SHA-256 | `fad1d5d1bf62a5c5ec5050487629db930fd7db8a56295d8562652956544a66fd` |
| SHA3-384 | `7a281b9e177ba1d49251f5cbcdf18644822455135f6dea015b93080a704f20a567fe010f6492cacd4ae8ca84ffa2eae5` |
| TLSH | `T105343B05AA408F53C0D72BBAFB9F425533339764E7E773059624ABB43B8779A4F26102` |
| TELFHASH | `t121410e4a547c4a5a5a623c28de6c6bb2140b8b23a7626f31ff15da94641e042e858c7b` |
| SSDEEP | `6144:ZkGJyRHR4yD+9akP8e77RV6j6qJx8p1u/SM1dV/OUbmVoKYnQp:ZkGUViyD+9akh77REWUx8p1w1T/VmVoC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_fad1d5d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fad1d5d1bf62a5c5ec5050487629db930fd7db8a56295d8562652956544a66fd"
    family = "Mirai"
    file_name = "qv3-bot.armv7l"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:33"
  condition:
    hash.sha256(0, filesize) == "fad1d5d1bf62a5c5ec5050487629db930fd7db8a56295d8562652956544a66fd"
}
```

### Sample 51: `636999ffffeb73a7`

| Field | Value |
|---|---|
| SHA-256 | `636999ffffeb73a7c65184f668fcb375dbfe0a2be0cff25889a2e4b28ed46a04` |
| Family label | `AdaptixC2` |
| File name | `crond` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:28` |
| Reporter | `abuse_ch` |
| Tags | `AdaptixC2, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `93974aaaab64d63704abbb099f3a5c0f` |
| SHA-1 | `284af28c06f897de00195fc508c414074d8aeada` |
| SHA-256 | `636999ffffeb73a7c65184f668fcb375dbfe0a2be0cff25889a2e4b28ed46a04` |
| SHA3-384 | `20ade9c28859bcfcea4e06a30d967756cfb3ff1edde3281265150bb297da8cb453021ffbf32d49544d6e23f9c1a4512b` |
| TLSH | `T141563903EC9155E9C0ADE6308A669253BA717C495B3023D72FA0F7382F77BD0AA79750` |
| TELFHASH | `t1e83258715ebd3474b6a9d911b363b4b4aa771da522f838f01123a994ffc5e801ce2837` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Ngp2+dphdzWEiPVpth1JPHbNlvhOar0oBn7/7JUMagT7+EoT7PVPlLHK2KDKnkqa:NkhJG1oarNzAgW79ZBB3E9` |

#### Technical Assessment

- The sample is tracked as `AdaptixC2` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AdaptixC2_051_636999ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "636999ffffeb73a7c65184f668fcb375dbfe0a2be0cff25889a2e4b28ed46a04"
    family = "AdaptixC2"
    file_name = "crond"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:28"
  condition:
    hash.sha256(0, filesize) == "636999ffffeb73a7c65184f668fcb375dbfe0a2be0cff25889a2e4b28ed46a04"
}
```

### Sample 52: `7fb2252beefc9d65`

| Field | Value |
|---|---|
| SHA-256 | `7fb2252beefc9d6532ceb1474a59c6ed27ecc99577b362a7623dd96741c86740` |
| Family label | `Mirai` |
| File name | `stager_full.bin` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b104ca7a27c565a36a679d2fe0617c71` |
| SHA-1 | `bd5f631decdd3b61bcc53d3465811c335e533053` |
| SHA-256 | `7fb2252beefc9d6532ceb1474a59c6ed27ecc99577b362a7623dd96741c86740` |
| SHA3-384 | `739a39aefbc7708ec602e9bde8dea0e7c5c7c3f686fa7ee03fd490d5637611ea8bf4ec596c13abd6c4b12570209230bb` |
| TLSH | `T1B6A63A17E8AA05A8C0AEC235CA769623BB717C494B3123D72F50F7242F77BD069B9354` |
| TELFHASH | `t1d782ca754abc75b5a2a6c960f37274f4e5331cb167f434b01023a892efe1e851caac67` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:bKg7XsEcOz99KpN8pO5aBMMSh/4ApkiAofV8CaBE7:b7cEP9GPjh3kC7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_7fb2252b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7fb2252beefc9d6532ceb1474a59c6ed27ecc99577b362a7623dd96741c86740"
    family = "Mirai"
    file_name = "stager_full.bin"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:23"
  condition:
    hash.sha256(0, filesize) == "7fb2252beefc9d6532ceb1474a59c6ed27ecc99577b362a7623dd96741c86740"
}
```

### Sample 53: `86193496f3d87f00`

| Field | Value |
|---|---|
| SHA-256 | `86193496f3d87f0034fd63c05bc24c3970d3765e88939b377e96506e0c0ccd5f` |
| Family label | `Mirai` |
| File name | `flutter.x86_64` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bcfb17002272757600da9a3359b1f3c6` |
| SHA-1 | `7c840afb1c24cb7bd85cb45e4bccf44a9eb5b49b` |
| SHA-256 | `86193496f3d87f0034fd63c05bc24c3970d3765e88939b377e96506e0c0ccd5f` |
| SHA3-384 | `11a52e94045be7a99a2ccda78bd23401e5a6387a93e2ed490920db6a4f0eb36f1d97fe79aa0fe2445852cdd6601eb75c` |
| TLSH | `T1AA247C03B4A255E8D875C834C71EE767E338788AA336A65B6BD97F213C66B406F0D344` |
| TELFHASH | `t1204115056ba9395b2ba41b038bc96d3f2c8b20e2d55b1dd887d94ac7247cfc62a60437` |
| SSDEEP | `6144:YoH+a96nPaDggrZ/dgoDs406BG+2ndVig:Tb96nPLKZFDsAG+2ndVi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_86193496
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86193496f3d87f0034fd63c05bc24c3970d3765e88939b377e96506e0c0ccd5f"
    family = "Mirai"
    file_name = "flutter.x86_64"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:17"
  condition:
    hash.sha256(0, filesize) == "86193496f3d87f0034fd63c05bc24c3970d3765e88939b377e96506e0c0ccd5f"
}
```

### Sample 54: `91d6aad5030f1606`

| Field | Value |
|---|---|
| SHA-256 | `91d6aad5030f16061793d64d3c19cc9b258e29bca5ebb11ceedffd61f87176ac` |
| Family label | `unknown` |
| File name | `ensresolve` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:14` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5aa8c4ab9820663d03ed2148929b3327` |
| SHA-1 | `0a833499461fb1d798c2ae40822806f94a10e3ba` |
| SHA-256 | `91d6aad5030f16061793d64d3c19cc9b258e29bca5ebb11ceedffd61f87176ac` |
| SHA3-384 | `3d74cd77a8278c36e36a6722ead9576a4ac0dea6a5ff71c0bf14586721989c74fe01bbde06bf83ce3a387b3428af7705` |
| TLSH | `T190968D03EC9515E9C1EAD23189629253BB71BC496B3123D33BA0F3386F76BC46A79354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:iqgZqwegqsv0gpLjmnX3+7gj2WEVDZQo8aT6j6pCouB4lXe9:iqVZsMgpLwXz2TVOolT6jzaC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_91d6aad5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91d6aad5030f16061793d64d3c19cc9b258e29bca5ebb11ceedffd61f87176ac"
    family = "unknown"
    file_name = "ensresolve"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:14"
  condition:
    hash.sha256(0, filesize) == "91d6aad5030f16061793d64d3c19cc9b258e29bca5ebb11ceedffd61f87176ac"
}
```

### Sample 55: `9c8a74ddb126fbd0`

| Field | Value |
|---|---|
| SHA-256 | `9c8a74ddb126fbd036fd4dea7cb26cca73d0a406fa90f60004487054b1bec5ab` |
| Family label | `Mirai` |
| File name | `qv3-bot.arc` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3c0dd8ecb04f887c4e8adc9a5dfba6b` |
| SHA-1 | `d6aebc6b51998d4479da85a9cbfa7c35ef4ccfe5` |
| SHA-256 | `9c8a74ddb126fbd036fd4dea7cb26cca73d0a406fa90f60004487054b1bec5ab` |
| SHA3-384 | `11f2086b96c1d132b980d29e005d00ed4ae19aa596a5b979500fa7560626c1e651195a4d2a41a0d4aa55edd1c245bca7` |
| TLSH | `T185649D67EB069C66C19206F94ECB075C1333C0014F1BDBDB7A2C6A387E57A9EAD56780` |
| TELFHASH | `t16841645a943c4a1d5a623c38ed6c6ff2500b8b22a7526f20ff29c6d4642e006f85cd7f` |
| SSDEEP | `6144:gALJN/ImK3oaa9VCC9U+oGgqaddfMwvmiuJpJQ:gAVCAbbGkg1rmiuJpJQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_9c8a74dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c8a74ddb126fbd036fd4dea7cb26cca73d0a406fa90f60004487054b1bec5ab"
    family = "Mirai"
    file_name = "qv3-bot.arc"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:10"
  condition:
    hash.sha256(0, filesize) == "9c8a74ddb126fbd036fd4dea7cb26cca73d0a406fa90f60004487054b1bec5ab"
}
```

### Sample 56: `7aed763ff05cc75f`

| Field | Value |
|---|---|
| SHA-256 | `7aed763ff05cc75f9da0f89b9555e779ac12b6061ed64e11eef47add9d5f4a95` |
| Family label | `unknown` |
| File name | `server` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `678c3622c5859a4df26e1666f891dedf` |
| SHA-1 | `06781e7c65bcb5016588141d343a906c1986902e` |
| SHA-256 | `7aed763ff05cc75f9da0f89b9555e779ac12b6061ed64e11eef47add9d5f4a95` |
| SHA3-384 | `cfa7089240fd27fcb47fee1ae86de814966cc9cbd280787e41aff1dcad97e77793dd7f6686f5eb5601b72cf8794073db` |
| TLSH | `T18987F10276A0D05CE56EC1796B8BC175C1B8B0F5131A74FF2B5A97603EA9CE23B3C661` |
| TELFHASH | `t1af5184098a3c0bdb95a22c28dc159fc3405bca292064eb04ff65cdc45eaf846f22cd8f` |
| SSDEEP | `786432:r5eONSoJjacaBbEda+2Y/9JFw6S9TbTz5f9mAS0XPkcT:B9VBajo1LS93TNf9P5kcT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_7aed763f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7aed763ff05cc75f9da0f89b9555e779ac12b6061ed64e11eef47add9d5f4a95"
    family = "unknown"
    file_name = "server"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:07"
  condition:
    hash.sha256(0, filesize) == "7aed763ff05cc75f9da0f89b9555e779ac12b6061ed64e11eef47add9d5f4a95"
}
```

### Sample 57: `c9b638adffd6b05f`

| Field | Value |
|---|---|
| SHA-256 | `c9b638adffd6b05f74993b5423f5a37aab1f6e0d65d20e5992c0acb32a7a68ce` |
| Family label | `Mirai` |
| File name | `qv3-bot.x86_64` |
| File type | `elf` |
| First seen | `2026-12-16 11:00:00` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95f43ad3fee11a7f0d4c90676e04bf5f` |
| SHA-1 | `2a730fb625e3c5dcda66674a55304e3238d582de` |
| SHA-256 | `c9b638adffd6b05f74993b5423f5a37aab1f6e0d65d20e5992c0acb32a7a68ce` |
| SHA3-384 | `3e2514d0f3b36f61f3fa9f82ac24b607d83af542bdf1c4d025c7f313734a0bf0e4c0bfccd22d871190a32f32dafa55aa` |
| TLSH | `T185244B0379D18DFBC4D6CEB517DB91218923F8291B22320BB394FDA52F4DE98AE0D654` |
| TELFHASH | `t130812259943c09d99e232c29a8ac6bf35847e52a32e66b18ff16ddc0144e429f548d1f` |
| SSDEEP | `6144:Ks3rcNj2p4osavSKkQRrJ095j4SachJKEzVWbip:brcNj64oNzkI095j4SachJKEzVWbip` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_c9b638ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9b638adffd6b05f74993b5423f5a37aab1f6e0d65d20e5992c0acb32a7a68ce"
    family = "Mirai"
    file_name = "qv3-bot.x86_64"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:00"
  condition:
    hash.sha256(0, filesize) == "c9b638adffd6b05f74993b5423f5a37aab1f6e0d65d20e5992c0acb32a7a68ce"
}
```

### Sample 58: `a3608e11515b3c9b`

| Field | Value |
|---|---|
| SHA-256 | `a3608e11515b3c9bd30834312052f2f47d74acbc33e5428f052051e355ef0b25` |
| Family label | `Mirai` |
| File name | `qv3-bot.armv5l` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:58` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46b82311154f44ede321fc4a1c8e6bb2` |
| SHA-1 | `c39d38725a4fcf62ac89a2177ba7043b7d6b2644` |
| SHA-256 | `a3608e11515b3c9bd30834312052f2f47d74acbc33e5428f052051e355ef0b25` |
| SHA3-384 | `23fb4abe64c5dfdc265e2d20d691cd678a6fad5718bd2a6968521d9eaa9845cf6ce459db81347c51982241d5478ddb3f` |
| TLSH | `T1B6240A4179158F53C1C32BBBF79F42993736672897EB3302EA14BEB42F4668D1E2A111` |
| TELFHASH | `t140812059943c09d9de232c29a9ac6bf35847e52632e6bf18ff16ddc0144e429f148d1f` |
| SSDEEP | `6144:Wr8g8eYqL94tpTyR+G1eOOcskyr+W9xlRbXjIkoCQGPaVUgAvS:WrP7R4/G4fnkyrdlRbXjIkoCQGPaVUgR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_a3608e11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3608e11515b3c9bd30834312052f2f47d74acbc33e5428f052051e355ef0b25"
    family = "Mirai"
    file_name = "qv3-bot.armv5l"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:58"
  condition:
    hash.sha256(0, filesize) == "a3608e11515b3c9bd30834312052f2f47d74acbc33e5428f052051e355ef0b25"
}
```

### Sample 59: `155242610f4c4db7`

| Field | Value |
|---|---|
| SHA-256 | `155242610f4c4db70c01449194c94aa1ab4e5dd6145dc03c160da8bd5a0dd029` |
| Family label | `Mirai` |
| File name | `xmrig-mipsel` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:55` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f2bb53a344a395bd6d361a1df1076844` |
| SHA-1 | `abb798d78855c3a25f215e53c1a7e5c5a3efd208` |
| SHA-256 | `155242610f4c4db70c01449194c94aa1ab4e5dd6145dc03c160da8bd5a0dd029` |
| SHA3-384 | `30d7fd02da1ea65ca4c600622707e7252f837e37cd6e5ac6908658d8c163c1d9b1864cd17f813020beb106c8d0d92781` |
| TLSH | `T15E164B12AF446EFBC4EBCC31093DC31304DD6DC7519D663A79B88A8CBA5A24A4ED749C` |
| SSDEEP | `49152:u9dPUzdPUdezhpWbysvDGxNvuuJvA/z1ZsuBwWWrlwAgyP25:u9dPUzdPUdAWbEm/z1XwWWrlwAgyP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_15524261
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "155242610f4c4db70c01449194c94aa1ab4e5dd6145dc03c160da8bd5a0dd029"
    family = "Mirai"
    file_name = "xmrig-mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:55"
  condition:
    hash.sha256(0, filesize) == "155242610f4c4db70c01449194c94aa1ab4e5dd6145dc03c160da8bd5a0dd029"
}
```

### Sample 60: `fee38fe40ad8a5cc`

| Field | Value |
|---|---|
| SHA-256 | `fee38fe40ad8a5ccc479b788ca495012568d753014b0d3b00c5e89855f1f970d` |
| Family label | `Mirai` |
| File name | `flutter.mips` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:51` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e39aa7b7cd7764242537eb713e4f0435` |
| SHA-1 | `5201930c2452a1616a33f72e194c317c6bbe9c4b` |
| SHA-256 | `fee38fe40ad8a5ccc479b788ca495012568d753014b0d3b00c5e89855f1f970d` |
| SHA3-384 | `79331864cbce77587f484c3e58c3a9e5b5b5160255d0ba4ccd3507b17884e68c20eab7f81d66aaca8e6b7cc813f57a48` |
| TLSH | `T142445CA7EA55DF6FC00E93704DB3C6605AC62D712EE14A6B2354E76C6E342790F0B6E0` |
| SSDEEP | `6144:6TgGVMaLA4AONUAMjvvEvx7PfTD5k4Jc9eO3rH+1j1mUmx:OgLaLAbOjMjEp7PLDOHiJO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_fee38fe4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fee38fe40ad8a5ccc479b788ca495012568d753014b0d3b00c5e89855f1f970d"
    family = "Mirai"
    file_name = "flutter.mips"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:51"
  condition:
    hash.sha256(0, filesize) == "fee38fe40ad8a5ccc479b788ca495012568d753014b0d3b00c5e89855f1f970d"
}
```

### Sample 61: `31d898d86adebf38`

| Field | Value |
|---|---|
| SHA-256 | `31d898d86adebf381b73d84402ad49e56cfbaa342b8034c200c9a08ab0577a53` |
| Family label | `Mirai` |
| File name | `flutter.arm7` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:45` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d7181aa56373af17dad400e99c4aba8b` |
| SHA-1 | `aa30a1d54996d6b6a6b3e1d655090fc3e8bd0472` |
| SHA-256 | `31d898d86adebf381b73d84402ad49e56cfbaa342b8034c200c9a08ab0577a53` |
| SHA3-384 | `2ffdbf3bc159b8748ddffa2d463f52adeb2388e4e1a4c34cb3d084d6f5c6d5250637cc8d94ad4e2cd8dc0dd32829d918` |
| TLSH | `T17714F8AABD42E541C9D419FAFD6E80CC334313A8D2EB7111DD05CB2565DFA8E4E3AE42` |
| TELFHASH | `t1951112e65a6acaecf3d7d4d4ce58980b04bc364e670129f369566b0f5c434d128e3d17` |
| SSDEEP | `3072:xdWkN4TIqqyB2ikJYQimqx2GOIXY6bSGXy7fPprIF/jxURyQ4o2dJAY7:7qIkEikJYd1ZOuY67C7HxOKgQv2df7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_061_31d898d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31d898d86adebf381b73d84402ad49e56cfbaa342b8034c200c9a08ab0577a53"
    family = "Mirai"
    file_name = "flutter.arm7"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:45"
  condition:
    hash.sha256(0, filesize) == "31d898d86adebf381b73d84402ad49e56cfbaa342b8034c200c9a08ab0577a53"
}
```

### Sample 62: `a40d1a961f6926bd`

| Field | Value |
|---|---|
| SHA-256 | `a40d1a961f6926bda6f50b3b523ed39a4e45a1a51c75a8dfb7c34f270ee30322` |
| Family label | `Mirai` |
| File name | `xmrig-aarch64` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c9e09b4ed3067ac18282585730a9258` |
| SHA-1 | `3112d604dd7082c3904891d582e80a01533c8239` |
| SHA-256 | `a40d1a961f6926bda6f50b3b523ed39a4e45a1a51c75a8dfb7c34f270ee30322` |
| SHA3-384 | `76b4e388e338ac519dde6a20677ab9436137ed23a30228a01d44777087d7e1308029e4a68ee5fca3f13044aa2b004333` |
| TLSH | `T1CF066C65F91F3C52F3DBF27C9F8A93A1762B71D0D32780B27A524249C1C7AD4C9A1A21` |
| SSDEEP | `98304:8l1yiOhUzAlhlgj5w0llRD6ERYuGnRevq:8qJY2hlgj5w0llRD6QPGRevq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_a40d1a96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a40d1a961f6926bda6f50b3b523ed39a4e45a1a51c75a8dfb7c34f270ee30322"
    family = "Mirai"
    file_name = "xmrig-aarch64"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:43"
  condition:
    hash.sha256(0, filesize) == "a40d1a961f6926bda6f50b3b523ed39a4e45a1a51c75a8dfb7c34f270ee30322"
}
```

### Sample 63: `f7237409a7cd9744`

| Field | Value |
|---|---|
| SHA-256 | `f7237409a7cd97440b667b088d8513d47308a96e2bed5357d44c643935b187e4` |
| Family label | `Mirai` |
| File name | `xmrig-ppc64` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:41` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `347c95bd9672c045f3e12149a7f2c916` |
| SHA-1 | `6b464d5d909a23f5fb0f9a1ec57ffed436ec83aa` |
| SHA-256 | `f7237409a7cd97440b667b088d8513d47308a96e2bed5357d44c643935b187e4` |
| SHA3-384 | `4ab405b05516a7894b3635978d6e9fed93909e9dbe56a291f0873d8b95b52233ec512749df5c43c608d116251642452b` |
| TLSH | `T197164905FF1C4823CA471EF0193F83DAF3157A8380F5A12A6B0F6B472665E36A597399` |
| SSDEEP | `98304:X/gKiOcmTlNMacb4ciVMbhG40DLRuat3x+y4W/nCG0kQyourmMQRozI5O94a1HW9:UbOxawmXC+7h7lKM1kXSWcNB1f9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_f7237409
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7237409a7cd97440b667b088d8513d47308a96e2bed5357d44c643935b187e4"
    family = "Mirai"
    file_name = "xmrig-ppc64"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:41"
  condition:
    hash.sha256(0, filesize) == "f7237409a7cd97440b667b088d8513d47308a96e2bed5357d44c643935b187e4"
}
```

### Sample 64: `2b01f9d534fdefa3`

| Field | Value |
|---|---|
| SHA-256 | `2b01f9d534fdefa346f543e22a56801115510828f2af628f076fc4432dc54852` |
| Family label | `Mirai` |
| File name | `qv3-bot.armv4l` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a0f824f30a931ff622426fcbffd73be` |
| SHA-1 | `cc250b8629d3377e38b3514a607dbc5733359164` |
| SHA-256 | `2b01f9d534fdefa346f543e22a56801115510828f2af628f076fc4432dc54852` |
| SHA3-384 | `cbd2b25e280f3d358b8bd54fced208127e28d9ab06b1e6a9d47d8d741257e1f57a27c767bd065e56d5768ed753c9f1d0` |
| TLSH | `T189241C0169154F53C5C31BBBB79F429937326B28D7EB3302AA18BFB42F4769D1E2A111` |
| TELFHASH | `t140812059943c09d9de232c29a9ac6bf35847e52632e6bf18ff16ddc0144e429f148d1f` |
| SSDEEP | `6144:u48ZWsEN27oNO7w4Uzys8MGe0Pxo9TgWvl1NHRmXju7FGnhBlo5f/yS:u4GcPO84qrMATx1xRmXju7FGnhBlo5fV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_2b01f9d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b01f9d534fdefa346f543e22a56801115510828f2af628f076fc4432dc54852"
    family = "Mirai"
    file_name = "qv3-bot.armv4l"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:38"
  condition:
    hash.sha256(0, filesize) == "2b01f9d534fdefa346f543e22a56801115510828f2af628f076fc4432dc54852"
}
```

### Sample 65: `ffcf381ae82f4be9`

| Field | Value |
|---|---|
| SHA-256 | `ffcf381ae82f4be9b516037106a529567963144879349d944e46ee13263782d0` |
| Family label | `Mirai` |
| File name | `flutter.arm5` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01f3ecfe2220eb9b927177d0669f135e` |
| SHA-1 | `aac2457b993365ee1777270f22392e076761b3e1` |
| SHA-256 | `ffcf381ae82f4be9b516037106a529567963144879349d944e46ee13263782d0` |
| SHA3-384 | `d51dd71cd0c7a62ff09cbad7fcb6f1c3b3aa5f35001636fc07e15b1383ac1b1f606ab8367fdfc3522d7a506d0999a743` |
| TLSH | `T13F2407AAFD43E651C4D425BAF96E40C8338313A9D2EB7112DC05CB2535DF9CA0E3EA56` |
| SSDEEP | `3072:MjdWkNvYe/ssoj/SNlPYgc/UoYsxn4iH8YoCYhanNSRHsPiXDLBggg9vUVHEkk7:WKYslj/S7AggUJWXH8FwNQ1a9ukkk7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_ffcf381a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffcf381ae82f4be9b516037106a529567963144879349d944e46ee13263782d0"
    family = "Mirai"
    file_name = "flutter.arm5"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:36"
  condition:
    hash.sha256(0, filesize) == "ffcf381ae82f4be9b516037106a529567963144879349d944e46ee13263782d0"
}
```

### Sample 66: `c7a75587ac9e1c05`

| Field | Value |
|---|---|
| SHA-256 | `c7a75587ac9e1c054272c6551a8d9e954205302171127d46fe37b90ea66e7fe3` |
| Family label | `Mirai` |
| File name | `flutter.mipsel` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9a90a9286e36a7a345013ad059cabe1f` |
| SHA-1 | `15f3cf1ac856a727c5e6ae4f2df64e7cc3463295` |
| SHA-256 | `c7a75587ac9e1c054272c6551a8d9e954205302171127d46fe37b90ea66e7fe3` |
| SHA3-384 | `953e4d08c0b9361d9af3c204daced457372e98f4b7689dc643d3669463ad992a2fe8fd4b2cc6e2febd93839a4ed15966` |
| TLSH | `T178445C06BF14EF9BC02C8F70CADED71A018454C221E2A27EB6644BEDB9792651F539DC` |
| SSDEEP | `6144:RPPDwf7KHHVjH4VCemPnM4rLrT1e2THmh:NPormPnPQ2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_c7a75587
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7a75587ac9e1c054272c6551a8d9e954205302171127d46fe37b90ea66e7fe3"
    family = "Mirai"
    file_name = "flutter.mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:33"
  condition:
    hash.sha256(0, filesize) == "c7a75587ac9e1c054272c6551a8d9e954205302171127d46fe37b90ea66e7fe3"
}
```

### Sample 67: `0ae05f927fce9fb4`

| Field | Value |
|---|---|
| SHA-256 | `0ae05f927fce9fb4f841c94f2016690a5fb24a93ad693b9c273cbbb4cd8329bd` |
| Family label | `Mirai` |
| File name | `flutter.arm` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `820f3c22c4900736d9193e3daf3a3cbe` |
| SHA-1 | `7f897497e4b603eddf48143ff4fb62640f166a56` |
| SHA-256 | `0ae05f927fce9fb4f841c94f2016690a5fb24a93ad693b9c273cbbb4cd8329bd` |
| SHA3-384 | `4568ee82b6d8da7c569093bf4a36ec1748093b27c28a802e76616229220965238f87e4e5c806b6fdded4b2abcbe013e5` |
| TLSH | `T1DB2407AAFD82E541C4D429BBFA6E80CC334703A8D2EB7111DD05CB2565DF98A4E3EE45` |
| SSDEEP | `6144:1kfyzxTjRh4VBOd8cqkAIeVgmuCdoddo7:1B8szAZ2muoE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_0ae05f92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ae05f927fce9fb4f841c94f2016690a5fb24a93ad693b9c273cbbb4cd8329bd"
    family = "Mirai"
    file_name = "flutter.arm"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:30"
  condition:
    hash.sha256(0, filesize) == "0ae05f927fce9fb4f841c94f2016690a5fb24a93ad693b9c273cbbb4cd8329bd"
}
```

### Sample 68: `9cee3efe15deb1a8`

| Field | Value |
|---|---|
| SHA-256 | `9cee3efe15deb1a845dd55771d77e43864ffdb7225ee5ae12b6c5de2c4873a11` |
| Family label | `unknown` |
| File name | `p` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:26` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `03877771dd036b77f5ef9227141ddb13` |
| SHA-1 | `e11ba22a408ce16ef03f781ee759e1a10928f474` |
| SHA-256 | `9cee3efe15deb1a845dd55771d77e43864ffdb7225ee5ae12b6c5de2c4873a11` |
| SHA3-384 | `340453c45ec245a155367ef666bf0772fa24204f7538500be79ec96335e0493bc496827e7f10d1b79a07b306c948e4dc` |
| TLSH | `T1209265C3FB9394F3C45889787A9BCF6470B7D0B91606D643116DD36808931CE9EE9B1A` |
| SSDEEP | `384:yPY5d8uIY5555F5555glCjlSSSSScrrjrrOrrjrB6OJ:yPSdGvfJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_9cee3efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cee3efe15deb1a845dd55771d77e43864ffdb7225ee5ae12b6c5de2c4873a11"
    family = "unknown"
    file_name = "p"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:26"
  condition:
    hash.sha256(0, filesize) == "9cee3efe15deb1a845dd55771d77e43864ffdb7225ee5ae12b6c5de2c4873a11"
}
```

### Sample 69: `e60bbaa90a8b5160`

| Field | Value |
|---|---|
| SHA-256 | `e60bbaa90a8b51608b1d886b184334fc5fe2f7f8940de86f88eb5c4b178107b5` |
| Family label | `Mirai` |
| File name | `qv3-bot.i486` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06774a72b2f2af7ba6b8548e070a6629` |
| SHA-1 | `0ccbf9dff2c833d3d375dcdc541c279ce9466408` |
| SHA-256 | `e60bbaa90a8b51608b1d886b184334fc5fe2f7f8940de86f88eb5c4b178107b5` |
| SHA3-384 | `1c56a55e4404fe4450e21c6b569688474f46be49251a137a84b61d980ddd442c92349ac85a169961fa668580406040c4` |
| TLSH | `T16DD37C86E353D4B6D44307B013ABD7758631ECB207268E26E768FEF46E226C1B14972D` |
| TELFHASH | `t138312e8d993d0e196aa33534ecbc1bb0e90a8d62fd761f21cf29c350556e099d209e7f` |
| SSDEEP | `3072:6/HfTgSLFLp5l1yr3Ul9No1R2tuMFd8WJ:6/HVLFroCU/2MMFd8WJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_e60bbaa9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e60bbaa90a8b51608b1d886b184334fc5fe2f7f8940de86f88eb5c4b178107b5"
    family = "Mirai"
    file_name = "qv3-bot.i486"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:21"
  condition:
    hash.sha256(0, filesize) == "e60bbaa90a8b51608b1d886b184334fc5fe2f7f8940de86f88eb5c4b178107b5"
}
```

### Sample 70: `e68ccd29a81b78dd`

| Field | Value |
|---|---|
| SHA-256 | `e68ccd29a81b78dde6bc8f06f5ac78aed457e25cb9e1df6b61414d0b347d2a9f` |
| Family label | `Mirai` |
| File name | `qv3-bot-host` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `103a984449da1a65b52e71d5cf254599` |
| SHA-1 | `35d9618b2171ab9bea85e1a14b8b84d91abc3994` |
| SHA-256 | `e68ccd29a81b78dde6bc8f06f5ac78aed457e25cb9e1df6b61414d0b347d2a9f` |
| SHA3-384 | `7e24cbeee7b4383a4a99a9929b6480705edf762ff9fadd44689ed732457cc57cfeca62510edc3d70fb8c685b4aba2be3` |
| TLSH | `T166733C0BF5514CBDC0E4D434865F86329770F4B85B311B2F2A84A7763D9BB682F29B62` |
| TELFHASH | `t102e0ab49eab90b0dc7e31630ec6c0ba0a103aa1380524f20efa8d9c0c43f15cf208d5f` |
| SSDEEP | `768:BQLDq2o+WuGe2Om+WuGe25BpxZhJR5BpxZhJR5BpxZhJR5BpxZhJRMU8Es0ckMUA:BQLDqsDvWbGGPZ6KYZvsjkkJ0B` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_e68ccd29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e68ccd29a81b78dde6bc8f06f5ac78aed457e25cb9e1df6b61414d0b347d2a9f"
    family = "Mirai"
    file_name = "qv3-bot-host"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:17"
  condition:
    hash.sha256(0, filesize) == "e68ccd29a81b78dde6bc8f06f5ac78aed457e25cb9e1df6b61414d0b347d2a9f"
}
```

### Sample 71: `7045464cd67e3d6d`

| Field | Value |
|---|---|
| SHA-256 | `7045464cd67e3d6ddaa829d06c0e1fc62b9543397bda7e182b7ad678096f6560` |
| Family label | `Mirai` |
| File name | `flutter.ppc` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `14f1b6c762848c2d97e43dfc0839456a` |
| SHA-1 | `82ee723d6bbdd1c454fd1f9f2d8463511bbeda38` |
| SHA-256 | `7045464cd67e3d6ddaa829d06c0e1fc62b9543397bda7e182b7ad678096f6560` |
| SHA3-384 | `61c01535705a66fb8d81a6cad24fff08a38b3a9629e5550ae38436e55bb08152b762f7961a67a54a9d239554e0cb3ccb` |
| TLSH | `T181346D50A7540A37C4F76CB4063F0329F7DA9A8641D8981A191DEF074770E73AB8EEDA` |
| SSDEEP | `6144:ktLiQ5W2o1kOC8quUe9thoB4YDZcWcwzAkct1yl5Vjm:kpiQI2oJquUeRoBfDZcWcw8kAc5V6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_7045464c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7045464cd67e3d6ddaa829d06c0e1fc62b9543397bda7e182b7ad678096f6560"
    family = "Mirai"
    file_name = "flutter.ppc"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:15"
  condition:
    hash.sha256(0, filesize) == "7045464cd67e3d6ddaa829d06c0e1fc62b9543397bda7e182b7ad678096f6560"
}
```

### Sample 72: `496505a9a0bcbbdf`

| Field | Value |
|---|---|
| SHA-256 | `496505a9a0bcbbdf382284497942240e4c469f6cf7cb79d64da8e9f522d23524` |
| Family label | `Mirai` |
| File name | `qv3-bot.mipsel` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a43e2db0180ebdc50e9dc711aedbb396` |
| SHA-1 | `61a970538e9742b731ef559150be01650eb3bfca` |
| SHA-256 | `496505a9a0bcbbdf382284497942240e4c469f6cf7cb79d64da8e9f522d23524` |
| SHA3-384 | `dfdb2722c77a7a40dd4ab6f18aef32f4fe4baa2636ff96b76302faaa70bb69dd2f4dedc79e0a69638c4cd8aacf49191b` |
| TLSH | `T1CC54F80A7B518EF7C89BCE3306F68B1124CDF44721657B2B7634EA5C7A0A94F49D38A4` |
| TELFHASH | `t140812059943c09d9de232c29a9ac6bf35847e52632e6bf18ff16ddc0144e429f148d1f` |
| SSDEEP | `6144:ubo1U12MjF8zhQhFHFKHGeoZgCz6YjuUe6uapv:7e9KkHWGeoZgCz6YjuUe6uapv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_496505a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "496505a9a0bcbbdf382284497942240e4c469f6cf7cb79d64da8e9f522d23524"
    family = "Mirai"
    file_name = "qv3-bot.mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:12"
  condition:
    hash.sha256(0, filesize) == "496505a9a0bcbbdf382284497942240e4c469f6cf7cb79d64da8e9f522d23524"
}
```

### Sample 73: `56630e38a338ff35`

| Field | Value |
|---|---|
| SHA-256 | `56630e38a338ff353f6a196f031a0f3cfb982f7f7a1dc0bcb1bae9e6440064c5` |
| Family label | `Mirai` |
| File name | `xmrig-arm` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7c99d63cd1c4ffe615fc76a9fa10cdfc` |
| SHA-1 | `5ff58c37dcfdba1b083ef12f91fc0e75ea55633d` |
| SHA-256 | `56630e38a338ff353f6a196f031a0f3cfb982f7f7a1dc0bcb1bae9e6440064c5` |
| SHA3-384 | `02e08b0494fcbc618485ccb2d5278a7939217a66422888fa7db5b1d2dca6e187829057ebeed12295d9842a4472349485` |
| TLSH | `T1FDC5F05CF3532CD4C4DD943E908AE7482F91EC5725AA86873F32147BB47E2218B6BB64` |
| SSDEEP | `49152:QuY5NjQ//gwefWnYgAdYJEHKSS9ZiMAc5ucAl:t//gtI0dYyql9jAXll` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_56630e38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56630e38a338ff353f6a196f031a0f3cfb982f7f7a1dc0bcb1bae9e6440064c5"
    family = "Mirai"
    file_name = "xmrig-arm"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:08"
  condition:
    hash.sha256(0, filesize) == "56630e38a338ff353f6a196f031a0f3cfb982f7f7a1dc0bcb1bae9e6440064c5"
}
```

### Sample 74: `422af4600907bf69`

| Field | Value |
|---|---|
| SHA-256 | `422af4600907bf692c66504da856602a915ee2c88181719109bd66c6037eed93` |
| Family label | `Mirai` |
| File name | `qv3-bot.armv6l` |
| File type | `elf` |
| First seen | `2026-12-16 10:59:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a24b46c86be821d9e41ced25eddc589a` |
| SHA-1 | `a79625ea51e28b21954f8b3f1b7342cd140dacf4` |
| SHA-256 | `422af4600907bf692c66504da856602a915ee2c88181719109bd66c6037eed93` |
| SHA3-384 | `c16f4b014b675fa6c02119829094f783c3716c4f14e4bdba056a6e9c979d3b5e66bff1ef6b5cda85591ca4a6a4064592` |
| TLSH | `T1A7341A0295518F53C1C61B7ABBAF425537336B74D3DB3302AA18BFB42F466AE0E2E511` |
| TELFHASH | `t1e7813059943c09d9de232c28acac6bf35847e52632a6af28ff26ddc4044e429f548d1f` |
| SSDEEP | `6144:BfmQzWp2jXjuBNaPnYpZsJnzFIGlB6S4n5myo2AZMliUJaRjd:BfmvsjX6NaPnFVzFIGf65myo2AZMliUw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_422af460
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "422af4600907bf692c66504da856602a915ee2c88181719109bd66c6037eed93"
    family = "Mirai"
    file_name = "qv3-bot.armv6l"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:04"
  condition:
    hash.sha256(0, filesize) == "422af4600907bf692c66504da856602a915ee2c88181719109bd66c6037eed93"
}
```

### Sample 75: `753325a66c7cfdaa`

| Field | Value |
|---|---|
| SHA-256 | `753325a66c7cfdaa1893f798b4cb9eea67b1a9fead60daeb416432710254aa67` |
| Family label | `unknown` |
| File name | `c363b0179cbd542865af005d2cc861525e5a5fdb2cd955eeb45741e99690be45.zip` |
| File type | `zip` |
| First seen | `2026-12-16 10:56:34` |
| Reporter | `DarkDataLabs` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ae52bd4e245c912b5a4f5843c382357e` |
| SHA-1 | `44c07fb49f675eec0f95e8844cd12055b56a77a6` |
| SHA-256 | `753325a66c7cfdaa1893f798b4cb9eea67b1a9fead60daeb416432710254aa67` |
| SHA3-384 | `501eef2af44d15e285c3e286d21d79b12a850f2bad31d17e413fd72cd0ad966a6e0fa275b59f29fc92e38e4451a2dc45` |
| TLSH | `T1B131D73F381C740190C825F571CBBCC13AEFAB8C058B246446C89816B9344C36BE959E` |
| SSDEEP | `24:2/ZcHE9OezRJQKwUdD5vaQ/T21a/79Ig4heOZOZ/xDCncGNKg6HEq7qKe7hFKJct:k2kQewKwaaQ/T21uBIlTU/Cf8BHEfTF3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_753325a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "753325a66c7cfdaa1893f798b4cb9eea67b1a9fead60daeb416432710254aa67"
    family = "unknown"
    file_name = "c363b0179cbd542865af005d2cc861525e5a5fdb2cd955eeb45741e99690be45.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:56:34"
  condition:
    hash.sha256(0, filesize) == "753325a66c7cfdaa1893f798b4cb9eea67b1a9fead60daeb416432710254aa67"
}
```

### Sample 76: `c9c5546ad781287c`

| Field | Value |
|---|---|
| SHA-256 | `c9c5546ad781287c724744e8cab2233dbaf39c3bb1c5856f50ba3610fc56ae20` |
| Family label | `Ransomware.WannaCry` |
| File name | `9ce656f2fdeef73ccf15b8589b150d2a5e3d22b03c1947d7e2f65e69e4909488.zip` |
| File type | `zip` |
| First seen | `2026-12-16 10:55:34` |
| Reporter | `DarkDataLabs` |
| Tags | `Ransomware.WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `828bc3b6e745c2c6a17dd6d0e6ca3fee` |
| SHA-1 | `dd65fa8e0de97fd88328b6671edebebfb8738565` |
| SHA-256 | `c9c5546ad781287c724744e8cab2233dbaf39c3bb1c5856f50ba3610fc56ae20` |
| SHA3-384 | `a92d86970a45d1333c496962f48c4214e5ac381e0fd89734720ce743a9cde5956e1aa9f9b9f60e51a41876e2f3ee6966` |
| TLSH | `T1DAF533C49D0412627F40729A471D479A8FFF85298256AE32169B6C3CAF909CCF1DDECB` |
| SSDEEP | `98304:l8wc+8xCLlZrcxuz94okooUTm86Uvtb34TmLa:Cwc+8ALlFcx6+oyUBb34TmW` |

#### Technical Assessment

- The sample is tracked as `Ransomware.WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Ransomware_WannaCry_076_c9c5546a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9c5546ad781287c724744e8cab2233dbaf39c3bb1c5856f50ba3610fc56ae20"
    family = "Ransomware.WannaCry"
    file_name = "9ce656f2fdeef73ccf15b8589b150d2a5e3d22b03c1947d7e2f65e69e4909488.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:55:34"
  condition:
    hash.sha256(0, filesize) == "c9c5546ad781287c724744e8cab2233dbaf39c3bb1c5856f50ba3610fc56ae20"
}
```

### Sample 77: `170c8d92a331ae9f`

| Field | Value |
|---|---|
| SHA-256 | `170c8d92a331ae9f8eaada8f2b92ed4947863ad49dd9a42152c143a35992fd6c` |
| Family label | `Ransomware.WannaCry` |
| File name | `7d8644271eb48be35e35f1d4c06649ba6878b4672f3d57bdea1f2ff9074bc434.zip` |
| File type | `zip` |
| First seen | `2026-12-16 10:54:37` |
| Reporter | `DarkDataLabs` |
| Tags | `Ransomware.WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `70616c856b6716ed2c30b382a43bd2ea` |
| SHA-1 | `ca3d3a77adc4c2b812f7cc6cd42a4ebcdab54774` |
| SHA-256 | `170c8d92a331ae9f8eaada8f2b92ed4947863ad49dd9a42152c143a35992fd6c` |
| SHA3-384 | `41a440bec87838a94f0773f40e63e377c2190df7f4d91136287feb2f43bb73d742a77bfba7581f2460fcecf766eaf0c5` |
| TLSH | `T1A1A5332B3E98EDCA7FB4F6F760B4C191E60C75C54DD209DFCB8188ABDA51074A689281` |
| SSDEEP | `49152:AGqt3/LdPLArfqUjTbwSiNTp1aVaVTTmJIhqJrT9Ij0AzZVluN6B:VqRZz++Ny2TmJIwJrT9Ij0aZVcN6B` |

#### Technical Assessment

- The sample is tracked as `Ransomware.WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Ransomware_WannaCry_077_170c8d92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "170c8d92a331ae9f8eaada8f2b92ed4947863ad49dd9a42152c143a35992fd6c"
    family = "Ransomware.WannaCry"
    file_name = "7d8644271eb48be35e35f1d4c06649ba6878b4672f3d57bdea1f2ff9074bc434.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:54:37"
  condition:
    hash.sha256(0, filesize) == "170c8d92a331ae9f8eaada8f2b92ed4947863ad49dd9a42152c143a35992fd6c"
}
```

### Sample 78: `d1708d4882a65e62`

| Field | Value |
|---|---|
| SHA-256 | `d1708d4882a65e62a88fd6929ab6232e9a07e3f59ceabce7ec70a742ad08a60f` |
| Family label | `RemcosRAT` |
| File name | `BestellungXR14049606.xls` |
| File type | `xls` |
| First seen | `2026-12-16 10:48:21` |
| Reporter | `lowmal3` |
| Tags | `CVE-2017-0199, RemcosRAT, xls` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `afa50799bbcc479d83ab63f4230f9114` |
| SHA-1 | `6cc6a827aacc9766097f8ee896ffedee857427b8` |
| SHA-256 | `d1708d4882a65e62a88fd6929ab6232e9a07e3f59ceabce7ec70a742ad08a60f` |
| SHA3-384 | `325f710bb703dce25209455b85671180547dfd6ffa9a5895f6c34fe04c9c5202de2d6449889506e7657e41aeb113ab59` |
| TLSH | `T1A9E41225FE968D1FD183487622C391D28628BC475A15DD8F2644B73F3C33BA5DDB48A2` |
| SSDEEP | `12288:/d0qHpNgdQRBdSO5jufzTB6Hw3E5KR8iG50KlbHTJ2UDqGJz+4XY0k+GM/z4:S61LdVyzT3EsRKJlbz8ULJ5fG` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `xls`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_078_d1708d48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1708d4882a65e62a88fd6929ab6232e9a07e3f59ceabce7ec70a742ad08a60f"
    family = "RemcosRAT"
    file_name = "BestellungXR14049606.xls"
    file_type = "xls"
    first_seen = "2026-12-16 10:48:21"
  condition:
    hash.sha256(0, filesize) == "d1708d4882a65e62a88fd6929ab6232e9a07e3f59ceabce7ec70a742ad08a60f"
}
```

### Sample 79: `f3190e9f767bb7fb`

| Field | Value |
|---|---|
| SHA-256 | `f3190e9f767bb7fb0d9f108603df7c82e3d7f26dc9ad6a524b570d5baa78d0dd` |
| Family label | `RemcosRAT` |
| File name | `Sipariş_2026_5052_001.xls` |
| File type | `xls` |
| First seen | `2026-12-16 10:47:48` |
| Reporter | `lowmal3` |
| Tags | `CVE-2017-0199, RemcosRAT, xls` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7482159c4bd2a1f77baf521914948056` |
| SHA-1 | `4f2599682d68e55be37bcef651b39499bb4e80ea` |
| SHA-256 | `f3190e9f767bb7fb0d9f108603df7c82e3d7f26dc9ad6a524b570d5baa78d0dd` |
| SHA3-384 | `e6af19bc318513f190c4c069ff24edec47a7cb72be5e4d948d48c2d7ba42c1d00750334e5b53056458bf428a36ddfb18` |
| TLSH | `T1ACE42239FE85DD0BD063443923C3A6E5A2587C53AA00FC4F6684777E2D337A9D8B59A0` |
| SSDEEP | `12288:Rd0qHpNgdQRBdSO5ju9XQzTB6Hw3E5KR8iGgVHYS5tj27IlPraR99IVNEewl:861LdV4QzT3EsRL1F5QEm99RXl` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `xls`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_079_f3190e9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3190e9f767bb7fb0d9f108603df7c82e3d7f26dc9ad6a524b570d5baa78d0dd"
    family = "RemcosRAT"
    file_name = "Sipariş_2026_5052_001.xls"
    file_type = "xls"
    first_seen = "2026-12-16 10:47:48"
  condition:
    hash.sha256(0, filesize) == "f3190e9f767bb7fb0d9f108603df7c82e3d7f26dc9ad6a524b570d5baa78d0dd"
}
```

### Sample 80: `f479a2b09a427de9`

| Field | Value |
|---|---|
| SHA-256 | `f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940` |
| Family label | `unknown` |
| File name | `f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940` |
| File type | `elf` |
| First seen | `2026-12-16 10:42:52` |
| Reporter | `tc033` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96343281c54a56df54bd0c2e01404635` |
| SHA-1 | `abc189e5d2838ceb004172127d3a5d5108fae1c8` |
| SHA-256 | `f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940` |
| SHA3-384 | `6647749f22b89154873288d3ef49614dbb0ee59242b0c6229da738547a476adbe697e0839f61a01718d19b064a6fdaef` |
| TLSH | `T14811700FAFE04D71CD69CC368647933236C9D81E5596D78B5334E8759D2E106AED388C` |
| SSDEEP | `24:9GpeIgO/qM+UTK8mKUlu/OTWwFLCdXZkt:9HOScTLmPkOTlFSXZM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_f479a2b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940"
    family = "unknown"
    file_name = "f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940"
    file_type = "elf"
    first_seen = "2026-12-16 10:42:52"
  condition:
    hash.sha256(0, filesize) == "f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940"
}
```

### Sample 81: `551b013104918124`

| Field | Value |
|---|---|
| SHA-256 | `551b013104918124972ca5cc12391624ba13afaeeb59aff156735e6398319678` |
| Family label | `unknown` |
| File name | `44854d5d6e33b0405b4276f8b59e0ca8933eb75a54cd6a21d676c7aa2624d70a.zip` |
| File type | `zip` |
| First seen | `2026-12-16 10:42:04` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, telnet, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6be529cb4819a82375f364230bcf16a` |
| SHA-1 | `4783b76357750794e994f2cae932bec9f312a768` |
| SHA-256 | `551b013104918124972ca5cc12391624ba13afaeeb59aff156735e6398319678` |
| SHA3-384 | `64d74438b943364ea44573adea778f49e01a009bdf362962f09d52c67a551fa84db33b9d627c4bf95db57507c44e8883` |
| TLSH | `T12DD2E1653F67D484D17C1EF4F88E43A1AB7BA738EC87D85422184917E1C9E048E366F9` |
| SSDEEP | `768:rkmWRUWFJB+O3Pg8lJPpQBQVvEXZc1j2AWHkD21WZf:rkhRUWFJB+sPg6JP+BQCZc5oI21WZf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_551b0131
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551b013104918124972ca5cc12391624ba13afaeeb59aff156735e6398319678"
    family = "unknown"
    file_name = "44854d5d6e33b0405b4276f8b59e0ca8933eb75a54cd6a21d676c7aa2624d70a.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:42:04"
  condition:
    hash.sha256(0, filesize) == "551b013104918124972ca5cc12391624ba13afaeeb59aff156735e6398319678"
}
```

### Sample 82: `8ddc26e3d526ef75`

| Field | Value |
|---|---|
| SHA-256 | `8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c` |
| Family label | `unknown` |
| File name | `8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c.exe` |
| File type | `exe` |
| First seen | `2026-12-16 10:32:00` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9dd6f92b5eb5d966c2d38231f0a491aa` |
| SHA-1 | `329051c53e36455cdc3c5c77a8aed53912582314` |
| SHA-256 | `8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c` |
| SHA3-384 | `9b55ddb2394874827d721051f78cfe50595358ab0694d035cafcbe9ea07f8808d647de513147585895d2d11fe4d7b854` |
| IMPHASH | `d951e00c83600ad2f376f34a5ca5db5b` |
| TLSH | `T1379603D169CC01FFD0B78BB44A654937F33BA4270629168A0D52F9191FBABD039A7E43` |
| SSDEEP | `196608:RFTiptp77cwX4yoZBZ7IG+CV4yW3lwxhcdmdTXOilgX:Tmptp8NUn/+7pDqX` |
| ICON-DHASH | `002ed8d8d8d82c00` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_8ddc26e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c"
    family = "unknown"
    file_name = "8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:32:00"
  condition:
    hash.sha256(0, filesize) == "8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c"
}
```

### Sample 83: `2f20930e8f48252e`

| Field | Value |
|---|---|
| SHA-256 | `2f20930e8f48252e988cbddb84ca61c074c8e0d18e2cc4b98d0e8edda54c22cd` |
| Family label | `WARDENStealer` |
| File name | `sample.dll` |
| File type | `exe` |
| First seen | `2026-12-16 10:25:18` |
| Reporter | `anonymous` |
| Tags | `exe, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de7c8772d446085542feb8e7f9091136` |
| SHA-1 | `47cc6e2c34f5c580f1440882e0b7f91d618f52a7` |
| SHA-256 | `2f20930e8f48252e988cbddb84ca61c074c8e0d18e2cc4b98d0e8edda54c22cd` |
| SHA3-384 | `dad5403870f408c95cb53ec2fb27240696251f653b350dd9e9903d8a3f6ab360e7e93e272d59a219034d3c743fc67b24` |
| IMPHASH | `25073f876586dfd87b7ff65281fbc845` |
| TLSH | `T134F41247F3ED01ABD1668738C4171B16A6A2BC120B2067FB17D9771A1E37BD4463EB22` |
| SSDEEP | `12288:ZkmfKlM2el3yYQVFP9umTyvTzafcKhS5tpbAJEpAA9aikD4yhWIwNLSwp:ZkmEMgFPbeHlHZAEaMsvwSwp` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_083_2f20930e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f20930e8f48252e988cbddb84ca61c074c8e0d18e2cc4b98d0e8edda54c22cd"
    family = "WARDENStealer"
    file_name = "sample.dll"
    file_type = "exe"
    first_seen = "2026-12-16 10:25:18"
  condition:
    hash.sha256(0, filesize) == "2f20930e8f48252e988cbddb84ca61c074c8e0d18e2cc4b98d0e8edda54c22cd"
}
```

### Sample 84: `6300b155f256da3d`

| Field | Value |
|---|---|
| SHA-256 | `6300b155f256da3da0fb94192682c1277d72a70a8e9453a00ebfa1fff9dc4b3f` |
| Family label | `unknown` |
| File name | `updater.exe` |
| File type | `exe` |
| First seen | `2026-12-16 10:24:59` |
| Reporter | `smica83` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bfe593dd8c2fa0a656ef9a2aa1faeaa` |
| SHA-1 | `bd15352122466cea2a6481a897e9e133797c8230` |
| SHA-256 | `6300b155f256da3da0fb94192682c1277d72a70a8e9453a00ebfa1fff9dc4b3f` |
| SHA3-384 | `2895f295912d0cad63bbcd1d7414bc4fb5383c9b0074f244b38486c603648c8fa912cb914e7172766363ce3592c0a67e` |
| IMPHASH | `e3e80a143805ea18936c8f612e25d363` |
| TLSH | `T121083321E59060D7F6EB8B31D692CA27B7F05592279309C7031C67B22DA3F9BD6BC901` |
| SSDEEP | `1572864:zhvRQ69UpQgFHgsJehY4kIY7x86c1kWmsAAXxr0QcOYgXAiPMKA5FLp9yYxd+:zbQMiQdsJ0Y4krx86p3NAh08XAijaLpI` |
| ICON-DHASH | `c6c2ccc4f4e0e0f8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_6300b155
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6300b155f256da3da0fb94192682c1277d72a70a8e9453a00ebfa1fff9dc4b3f"
    family = "unknown"
    file_name = "updater.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:24:59"
  condition:
    hash.sha256(0, filesize) == "6300b155f256da3da0fb94192682c1277d72a70a8e9453a00ebfa1fff9dc4b3f"
}
```

### Sample 85: `dba7523ac5ee5cf9`

| Field | Value |
|---|---|
| SHA-256 | `dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e` |
| Family label | `Vidar` |
| File name | `dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e.bin` |
| File type | `exe` |
| First seen | `2026-12-16 10:23:41` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `785573eca49e3f8258f81f76eac16d67` |
| SHA-1 | `61e836068a903b8b2f9e8a33a80dce45506844ca` |
| SHA-256 | `dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e` |
| SHA3-384 | `a72adefc6d337ccc027747d861b45b0cb7c362e8ded652872129a13337e78e47d1cd87c1559e660f663f13fb65bbfd93` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T1A6183303389A54F1E456AE34C8AB9393EA7578C8DB3177B70D806A302F667C17AF9714` |
| SSDEEP | `1572864:6rx3Ysq0+AHyRlONkVRh8n0LhbboyOtGMLzSncSyUxwV:QAkHYlON0dbbQtGtcgwV` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_085_dba7523a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e"
    family = "Vidar"
    file_name = "dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e.bin"
    file_type = "exe"
    first_seen = "2026-12-16 10:23:41"
  condition:
    hash.sha256(0, filesize) == "dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e"
}
```

### Sample 86: `916f0983d0dd403d`

| Field | Value |
|---|---|
| SHA-256 | `916f0983d0dd403dd644d192b1781448c178352470a300a5df83592a55723162` |
| Family label | `WARDENStealer` |
| File name | `sample.exe` |
| File type | `exe` |
| First seen | `2026-12-16 10:23:20` |
| Reporter | `anonymous` |
| Tags | `exe, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18f591223d44ba7ccc060ac46ab3fa13` |
| SHA-1 | `6d8b83696aa23fbc27678d370865c4ef08e15992` |
| SHA-256 | `916f0983d0dd403dd644d192b1781448c178352470a300a5df83592a55723162` |
| SHA3-384 | `20a2957b4b4bea977adf7f749a22d8c8cc5307d016bde36bb1984bd40177bc55d9bbf31f4c60f23620a49101eb034252` |
| IMPHASH | `878bd852abdfcd41dc185e626e3052fe` |
| TLSH | `T157150252F3C547D9CC6AC1384F364621A9B6BC581710A6FF53881B2A2E37AD1DE3DB06` |
| SSDEEP | `24576:GNgwvYlMMhqxGZsgjNkaLtK6MCqdhYFZC:GWw+tcuWak/h1` |
| ICON-DHASH | `4012716969711640` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_086_916f0983
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "916f0983d0dd403dd644d192b1781448c178352470a300a5df83592a55723162"
    family = "WARDENStealer"
    file_name = "sample.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:23:20"
  condition:
    hash.sha256(0, filesize) == "916f0983d0dd403dd644d192b1781448c178352470a300a5df83592a55723162"
}
```

### Sample 87: `bb639ee07b24efe2`

| Field | Value |
|---|---|
| SHA-256 | `bb639ee07b24efe2c9397c5e535e703a0f928ca462a853eaec4f99d3f8a0c9bf` |
| Family label | `WARDENStealer` |
| File name | `sample.exe` |
| File type | `exe` |
| First seen | `2026-12-16 10:22:24` |
| Reporter | `anonymous` |
| Tags | `exe, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `98bc5f48e55c212a7ced798baf0c64c3` |
| SHA-1 | `21d735d267d81ea82966a6ee6e6e823b94c640e6` |
| SHA-256 | `bb639ee07b24efe2c9397c5e535e703a0f928ca462a853eaec4f99d3f8a0c9bf` |
| SHA3-384 | `13385c692c3f2bdf59bacb49228233834fe819d424402314db32a6eaa3b9578239eb83383aa15ea2fa4723fefb7047a6` |
| IMPHASH | `2f8fa6e6d7c082f2f93f0e79f48786ce` |
| TLSH | `T17DF45B47F6A581D9C02AC874831A6133F6787C8C4630B67B6BE52F252F76BA0DB2D705` |
| SSDEEP | `12288:Um7hf5kQo+UhQDOHcjEI4tpSMCXN1bGI887hUoeGDglfE3Jl64P0/pG8Vf+ob9qD:Um7hf5kloqHcjEf+8ohglEJlrIp4` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_087_bb639ee0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb639ee07b24efe2c9397c5e535e703a0f928ca462a853eaec4f99d3f8a0c9bf"
    family = "WARDENStealer"
    file_name = "sample.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:22:24"
  condition:
    hash.sha256(0, filesize) == "bb639ee07b24efe2c9397c5e535e703a0f928ca462a853eaec4f99d3f8a0c9bf"
}
```

### Sample 88: `1a29aafa5fe03d0d`

| Field | Value |
|---|---|
| SHA-256 | `1a29aafa5fe03d0dd0b1f117a0a9112c9f2430364b1599942e62f8f359990f5b` |
| Family label | `RemcosRAT` |
| File name | `DecemberQuotes.cmd` |
| File type | `cmd` |
| First seen | `2026-12-16 10:20:33` |
| Reporter | `ni_fi_70` |
| Tags | `cmd, RemcosRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb95ef21a102b582f6fb7914eadfb392` |
| SHA-1 | `1f2b909808a7ab6466920aef0f240745ef025d5a` |
| SHA-256 | `1a29aafa5fe03d0dd0b1f117a0a9112c9f2430364b1599942e62f8f359990f5b` |
| SHA3-384 | `bbb080765cf0f8bd4b344b492d7c50e12f545e27cdbb708192f35d3bd04a7406023f7afc6aad306b22697543bce9d58f` |
| TLSH | `T1E12533D1F5A9E24BF9B3B5B9C2840E7163490AC24924D728D03C57306F9B6A7B1E246F` |
| SSDEEP | `24576:ullq3oZ6XGzWbxC0Cccyp869bDiERyzGWuipF8+:Os3ZG8xC0xcyp8g+PvXrJ` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `cmd`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_088_1a29aafa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a29aafa5fe03d0dd0b1f117a0a9112c9f2430364b1599942e62f8f359990f5b"
    family = "RemcosRAT"
    file_name = "DecemberQuotes.cmd"
    file_type = "cmd"
    first_seen = "2026-12-16 10:20:33"
  condition:
    hash.sha256(0, filesize) == "1a29aafa5fe03d0dd0b1f117a0a9112c9f2430364b1599942e62f8f359990f5b"
}
```

### Sample 89: `00f455a7097445ac`

| Field | Value |
|---|---|
| SHA-256 | `00f455a7097445ac6dad4043b2b238cf8c304119273544f8efc30053c276e7b5` |
| Family label | `RemcosRAT` |
| File name | `Wycenagrudzien-pdf.cmd` |
| File type | `cmd` |
| First seen | `2026-12-16 10:20:30` |
| Reporter | `ni_fi_70` |
| Tags | `cmd, RemcosRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e79e4c9d012d5f2c491fd02e704d6a1` |
| SHA-1 | `0e793e436c3ea9ac386489834b98b5c65de2a659` |
| SHA-256 | `00f455a7097445ac6dad4043b2b238cf8c304119273544f8efc30053c276e7b5` |
| SHA3-384 | `0131f03eac9b4d63b46d6b960db677e50fc4b864f3b2562aea3c50f91157841009c4624c34d3c310a4d5a3bb83468fea` |
| TLSH | `T15B2533E6EE2F27FBFD1F0798D9A98A2FF426007AB852A42C700E951414C0FF751E5489` |
| SSDEEP | `24576:vVgTV1OfoUiVJQZY9EfjWOvAWwe+O9hF34uce/Lffr:vVgTqfoUyXEfxvAWwHOPn/LHr` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `cmd`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_089_00f455a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00f455a7097445ac6dad4043b2b238cf8c304119273544f8efc30053c276e7b5"
    family = "RemcosRAT"
    file_name = "Wycenagrudzien-pdf.cmd"
    file_type = "cmd"
    first_seen = "2026-12-16 10:20:30"
  condition:
    hash.sha256(0, filesize) == "00f455a7097445ac6dad4043b2b238cf8c304119273544f8efc30053c276e7b5"
}
```

### Sample 90: `d7f9d7f4d8fc743f`

| Field | Value |
|---|---|
| SHA-256 | `d7f9d7f4d8fc743fca447d3438d865f80ed9520950f9236428a09890ad5769d1` |
| Family label | `XWorm` |
| File name | `PO2026-003_ PO-8002764-10.pdf.exe` |
| File type | `exe` |
| First seen | `2026-12-16 10:18:26` |
| Reporter | `threatcat_ch` |
| Tags | `exe, XWorm` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3d928d7c4f775fa8dd122c5a3adc620` |
| SHA-1 | `b8e5515264bfac268240741846dfbe36140f1a5d` |
| SHA-256 | `d7f9d7f4d8fc743fca447d3438d865f80ed9520950f9236428a09890ad5769d1` |
| SHA3-384 | `a2863b374a8e4168f5428620076031bae5de4bfe95749496d74c2215ed93699063cb49ff63bdbcb244531734f3480766` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T12C05E0482A1BE903C9444B385AE1F2B8166D0FD5B902D2276FE97EDFBD3AF564D40183` |
| SSDEEP | `12288:pTLIhbaBL9F3wTf+q7vJWPIrbTMt3lstd3P4ONjVTft2Jr8p53HdUzHGMGJl:5IayTJdFkt3lY3wojBft2R8p52bGM4` |

#### Technical Assessment

- The sample is tracked as `XWorm` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_XWorm_090_d7f9d7f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7f9d7f4d8fc743fca447d3438d865f80ed9520950f9236428a09890ad5769d1"
    family = "XWorm"
    file_name = "PO2026-003_ PO-8002764-10.pdf.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:18:26"
  condition:
    hash.sha256(0, filesize) == "d7f9d7f4d8fc743fca447d3438d865f80ed9520950f9236428a09890ad5769d1"
}
```

### Sample 91: `e7ef89ceb4b31288`

| Field | Value |
|---|---|
| SHA-256 | `e7ef89ceb4b3128868d89fb73b9f966585ea2feac900143adb8d4c1b7d3187c5` |
| Family label | `RustyStealer` |
| File name | `StandaloneUpdater.exe` |
| File type | `exe` |
| First seen | `2026-12-16 10:17:39` |
| Reporter | `smica83` |
| Tags | `exe, RustyStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `877e7f5e6028934b84d4fe836310c5f3` |
| SHA-1 | `91e384cf7458d1ef15f152864868b7afc5291e09` |
| SHA-256 | `e7ef89ceb4b3128868d89fb73b9f966585ea2feac900143adb8d4c1b7d3187c5` |
| SHA3-384 | `cf458cee985a304377f75cf7fbc9c371db6ec985d75c9782e752bb06107c07d1b09fe46223e61cd8b61b87fbd78a9588` |
| IMPHASH | `a4e3d1be1c730cc6120e53e91222fc77` |
| TLSH | `T165857C03F696C8EAC45EC07883569676BB32B88D0734B6EF27C81A743E67B901E1D715` |
| SSDEEP | `24576:7FNUltB8nrski9dypvw4f9cGEyl8BbvmOyHr6cnw09IAfcWI3:7F08nZi9dIf9c+8BbOOyHdn79Lv` |
| ICON-DHASH | `74e4d4d4ecf4d4d4` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_091_e7ef89ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7ef89ceb4b3128868d89fb73b9f966585ea2feac900143adb8d4c1b7d3187c5"
    family = "RustyStealer"
    file_name = "StandaloneUpdater.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:17:39"
  condition:
    hash.sha256(0, filesize) == "e7ef89ceb4b3128868d89fb73b9f966585ea2feac900143adb8d4c1b7d3187c5"
}
```

### Sample 92: `29c749e6b71dc613`

| Field | Value |
|---|---|
| SHA-256 | `29c749e6b71dc6138d515908cc38a99a14f42e118c4cb0dcd6b85b3a95d5bfc0` |
| Family label | `unknown` |
| File name | `29c749e6b71dc613.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:10:41` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b62edeb707102cb382e4cbe2af45d3a` |
| SHA-1 | `617eb45176830d986974fa6299f0058d5650637f` |
| SHA-256 | `29c749e6b71dc6138d515908cc38a99a14f42e118c4cb0dcd6b85b3a95d5bfc0` |
| SHA3-384 | `0384d31a6790aa659ec5fca67f7e69947d9e6912c8c6fb46251676ecdda2c4f7361deaf04bfc58e0d685c60b23211247` |
| TLSH | `T195072323BEDEC92DDA6755B391D38182647F55A4AC0B807E03985EC6CA20C4B1753FFA` |
| SSDEEP | `393216:1GIPaNs1uOfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADso/:1GIQs1uOfyEopGa1nJgeR5HJvjj/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_29c749e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29c749e6b71dc6138d515908cc38a99a14f42e118c4cb0dcd6b85b3a95d5bfc0"
    family = "unknown"
    file_name = "29c749e6b71dc613.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:41"
  condition:
    hash.sha256(0, filesize) == "29c749e6b71dc6138d515908cc38a99a14f42e118c4cb0dcd6b85b3a95d5bfc0"
}
```

### Sample 93: `265e1615d059eafd`

| Field | Value |
|---|---|
| SHA-256 | `265e1615d059eafd3761ee516085c4369d97713a5a5aa74657e76e6fbe74f0b3` |
| Family label | `unknown` |
| File name | `265e1615d059eafd.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:10:06` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `063d448a209bd58f2da6e647d3f59212` |
| SHA-1 | `34cc3afa9466eb77c4b3df0a243c7c6bb715ceb8` |
| SHA-256 | `265e1615d059eafd3761ee516085c4369d97713a5a5aa74657e76e6fbe74f0b3` |
| SHA3-384 | `ba5862b94534698c9676b4135dd95e0ef74d6b81dd62d73d05a6252f8d44e5d491a32fe1029403e0cf6a47d34707319a` |
| TLSH | `T1EF072323BEDEC92DDA6755B391D38182647F55A4AC0B807E03989DC6CA20C4B1753FFA` |
| SSDEEP | `393216:Wo8IPashNNQfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADsoL:CIRhNNQfyEopGa1nJgeR5HJvjjL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_265e1615
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "265e1615d059eafd3761ee516085c4369d97713a5a5aa74657e76e6fbe74f0b3"
    family = "unknown"
    file_name = "265e1615d059eafd.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:06"
  condition:
    hash.sha256(0, filesize) == "265e1615d059eafd3761ee516085c4369d97713a5a5aa74657e76e6fbe74f0b3"
}
```

### Sample 94: `29645614c3d84df8`

| Field | Value |
|---|---|
| SHA-256 | `29645614c3d84df85d2c4ec710720758348f3d29e5f1d1e5d4304af9f15bf98a` |
| Family label | `unknown` |
| File name | `29645614c3d84df8.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:10:05` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61c163ce04d88bbec6ca93557754ae84` |
| SHA-1 | `9335300bcbc86f4ac8f7ba02bd6ee0f08fb2796d` |
| SHA-256 | `29645614c3d84df85d2c4ec710720758348f3d29e5f1d1e5d4304af9f15bf98a` |
| SHA3-384 | `fe969cd4f91defb8a1c8e92127d3c767cdcb50141ef8007f5b421cb99b5efb07bc611f2055ffe8734248265ea19d1fc3` |
| TLSH | `T16E072323BEDEC92DDA6755B391D38182647F55A4AC0B807E03985EC6CA20C4B1753FFA` |
| SSDEEP | `393216:j66RIPaVUdm+fCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADsoT:W6RI4Udm+fyEopGa1nJgeR5HJvjjT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_29645614
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29645614c3d84df85d2c4ec710720758348f3d29e5f1d1e5d4304af9f15bf98a"
    family = "unknown"
    file_name = "29645614c3d84df8.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:05"
  condition:
    hash.sha256(0, filesize) == "29645614c3d84df85d2c4ec710720758348f3d29e5f1d1e5d4304af9f15bf98a"
}
```

### Sample 95: `2b73c0935d3f5967`

| Field | Value |
|---|---|
| SHA-256 | `2b73c0935d3f5967eb5401e1bc304268eff9dc365f508e7d331b09f7a353e803` |
| Family label | `unknown` |
| File name | `2b73c0935d3f5967.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:10:01` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5ddb211944cdf7939ec549be142ad133` |
| SHA-1 | `f411a17cfa4c9a5589cd1dd475fabbf4b17c3524` |
| SHA-256 | `2b73c0935d3f5967eb5401e1bc304268eff9dc365f508e7d331b09f7a353e803` |
| SHA3-384 | `d383a311850b6a45ebef5c9a5cd085591b35ff94d8a276d8bd8335a680bc596bd67157fd15943b09b7fe68c040555a99` |
| TLSH | `T172072323BFCEC929DA6755B391D38182647F55A4AC0B847E03A85DC6CA20C4B1753FFA` |
| SSDEEP | `393216:3n95IPao1oMbfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADso1:TIl1oMbfyEopGa1nJgeR5HJvjj1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_2b73c093
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b73c0935d3f5967eb5401e1bc304268eff9dc365f508e7d331b09f7a353e803"
    family = "unknown"
    file_name = "2b73c0935d3f5967.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:01"
  condition:
    hash.sha256(0, filesize) == "2b73c0935d3f5967eb5401e1bc304268eff9dc365f508e7d331b09f7a353e803"
}
```

### Sample 96: `24786c70b2df9bcc`

| Field | Value |
|---|---|
| SHA-256 | `24786c70b2df9bcc611973ad1c5292a746a98fbca604c095f0112de50a95e698` |
| Family label | `unknown` |
| File name | `24786c70b2df9bcc.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:09:59` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `418dc04247dcd821658c40ad4898865d` |
| SHA-1 | `366336270798d41b3347fcf9e0b2b102b29cec66` |
| SHA-256 | `24786c70b2df9bcc611973ad1c5292a746a98fbca604c095f0112de50a95e698` |
| SHA3-384 | `752434f5fba808c58e92c18537624e2f181b9f60250b1d0740e37e4827db81e30c49510266b15119cbac6091ca28654b` |
| TLSH | `T196072323BECEC929DA6755B391D38182647F55A5AC0B807E03985EC6CA30C4B1753FFA` |
| SSDEEP | `393216:Ig3IPabi78ufCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADsou:L3I2i78ufyEopGa1nJgeR5HJvjju` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_24786c70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24786c70b2df9bcc611973ad1c5292a746a98fbca604c095f0112de50a95e698"
    family = "unknown"
    file_name = "24786c70b2df9bcc.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:59"
  condition:
    hash.sha256(0, filesize) == "24786c70b2df9bcc611973ad1c5292a746a98fbca604c095f0112de50a95e698"
}
```

### Sample 97: `15a4b4cd83b3a12a`

| Field | Value |
|---|---|
| SHA-256 | `15a4b4cd83b3a12aa9af348e0579c4a3b79d3cd3db27d4de0da13fd7006ae9dd` |
| Family label | `unknown` |
| File name | `15a4b4cd83b3a12a.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:09:55` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `784cca0dfcf79f819694afacfe23a4b1` |
| SHA-1 | `dbaf3eeb030e5480345e024c356dcca5c179ef32` |
| SHA-256 | `15a4b4cd83b3a12aa9af348e0579c4a3b79d3cd3db27d4de0da13fd7006ae9dd` |
| SHA3-384 | `69c920d4737ae7d71434987d48b622788e3f061f2cad9c55d42f3be4abc1b236a88d2d531a0fffb741911504fdd40e87` |
| TLSH | `T19A072323BECEC929DA6755B391D38182647F55A5AC0B807E03E85DC6CA20C4B1753FFA` |
| SSDEEP | `393216:EPlBIPashUNQfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADso8:qBIRhUNQfyEopGa1nJgeR5HJvjj8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_15a4b4cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15a4b4cd83b3a12aa9af348e0579c4a3b79d3cd3db27d4de0da13fd7006ae9dd"
    family = "unknown"
    file_name = "15a4b4cd83b3a12a.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:55"
  condition:
    hash.sha256(0, filesize) == "15a4b4cd83b3a12aa9af348e0579c4a3b79d3cd3db27d4de0da13fd7006ae9dd"
}
```

### Sample 98: `2400c7966f8cad1c`

| Field | Value |
|---|---|
| SHA-256 | `2400c7966f8cad1c4e0ddec44cf876286da98d8d84830d794c38671dfb43a4da` |
| Family label | `unknown` |
| File name | `2400c7966f8cad1c.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:09:42` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b59c993f21538b1f6421413ad287698` |
| SHA-1 | `0719772f1fe59d1c631686996e39d0729f61dc8a` |
| SHA-256 | `2400c7966f8cad1c4e0ddec44cf876286da98d8d84830d794c38671dfb43a4da` |
| SHA3-384 | `412170f4737c0f8285db09451e7b5f727b41922f9a478e27f9e21bf3acd23438d51cee8688bf1f50c681027dd5ea1cdf` |
| TLSH | `T13E072323BFCEC92DDA6755B391D28182647F55A4AC0B847E03A85DC6CA20C4B1753FFA` |
| SSDEEP | `393216:CIPakJF1wfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADso1:CIpJF1wfyEopGa1nJgeR5HJvjj1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_2400c796
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2400c7966f8cad1c4e0ddec44cf876286da98d8d84830d794c38671dfb43a4da"
    family = "unknown"
    file_name = "2400c7966f8cad1c.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:42"
  condition:
    hash.sha256(0, filesize) == "2400c7966f8cad1c4e0ddec44cf876286da98d8d84830d794c38671dfb43a4da"
}
```

### Sample 99: `22dc890950c8ef90`

| Field | Value |
|---|---|
| SHA-256 | `22dc890950c8ef90a376df84c9a3a4f4a97eb5ab17d43de504dbbde306dd04c1` |
| Family label | `unknown` |
| File name | `22dc890950c8ef90.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:09:31` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e45c94790e8f69f79997d9ac72c22846` |
| SHA-1 | `49f0fc59d3f9079a49950a1a4d817cfff8f30953` |
| SHA-256 | `22dc890950c8ef90a376df84c9a3a4f4a97eb5ab17d43de504dbbde306dd04c1` |
| SHA3-384 | `6ac07fb04580a8cc398e7d10076d47d13ed61841781ef335e23f6f7c6062d1f545336f287beaede354dbc5037748aef3` |
| TLSH | `T1B1072327BECEC929DA6755B391D38182647F55A4AC0B807E03E85DC6CA20C4B1753FFA` |
| SSDEEP | `393216:vAIPa7mGh/fCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADsoW:vAI2mGh/fyEopGa1nJgeR5HJvjjW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_22dc8909
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22dc890950c8ef90a376df84c9a3a4f4a97eb5ab17d43de504dbbde306dd04c1"
    family = "unknown"
    file_name = "22dc890950c8ef90.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:31"
  condition:
    hash.sha256(0, filesize) == "22dc890950c8ef90a376df84c9a3a4f4a97eb5ab17d43de504dbbde306dd04c1"
}
```

### Sample 100: `2232b15d124e9e98`

| Field | Value |
|---|---|
| SHA-256 | `2232b15d124e9e98a0550ad5901250f3905f61bc79e51c57839dc9c62f31a752` |
| Family label | `unknown` |
| File name | `2232b15d124e9e98.jar` |
| File type | `jar` |
| First seen | `2026-12-16 10:08:32` |
| Reporter | `rifteyy` |
| Tags | `jar, MaksRAT, rat, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e9b7d16acecdcc490f9de1dd357ae968` |
| SHA-1 | `188294bf695b475602c787b3b2f7001e8d87749c` |
| SHA-256 | `2232b15d124e9e98a0550ad5901250f3905f61bc79e51c57839dc9c62f31a752` |
| SHA3-384 | `aee181bdf74907d079c1b470171cbadc6a9bff0548e74c069a57dd60d34fffdb42054347c2e7c20de919af4d11480b46` |
| TLSH | `T13C072323BECEC92DDA6755B391D38182647F55A4AC4B807E03A85DC6CA20C4B1753FFA` |
| SSDEEP | `393216:ex7+IPaHGxdNfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADsoL:m+IqGxdNfyEopGa1nJgeR5HJvjjL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_2232b15d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2232b15d124e9e98a0550ad5901250f3905f61bc79e51c57839dc9c62f31a752"
    family = "unknown"
    file_name = "2232b15d124e9e98.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:08:32"
  condition:
    hash.sha256(0, filesize) == "2232b15d124e9e98a0550ad5901250f3905f61bc79e51c57839dc9c62f31a752"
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
 * Generated: 2026-12-16T11:48:04.474434+00:00
 */

rule MalwareBazaar_unknown_001_4cf33b60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4cf33b6022172ede76c2d203f932b285c28d23892f3733e22b84a6fc2c245f67"
    family = "unknown"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-16 11:47:49"
  condition:
    hash.sha256(0, filesize) == "4cf33b6022172ede76c2d203f932b285c28d23892f3733e22b84a6fc2c245f67"
}

rule MalwareBazaar_unknown_002_c4f5c430
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4f5c430dc33f56f88f83aeb6210b20d996387e27701872b689160b9fc202e47"
    family = "unknown"
    file_name = "k.mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:42"
  condition:
    hash.sha256(0, filesize) == "c4f5c430dc33f56f88f83aeb6210b20d996387e27701872b689160b9fc202e47"
}

rule MalwareBazaar_unknown_003_df27880e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df27880efb07160314bc9d77d7694a66746f848f2e3369cd487a86f6864b4db9"
    family = "unknown"
    file_name = "k.armv7l"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:39"
  condition:
    hash.sha256(0, filesize) == "df27880efb07160314bc9d77d7694a66746f848f2e3369cd487a86f6864b4db9"
}

rule MalwareBazaar_unknown_004_58d9728a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58d9728a3edbcc81dbbfab4c9c277b8283af76d616338eddee6fe01f27d69c13"
    family = "unknown"
    file_name = "k.sparc"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:37"
  condition:
    hash.sha256(0, filesize) == "58d9728a3edbcc81dbbfab4c9c277b8283af76d616338eddee6fe01f27d69c13"
}

rule MalwareBazaar_unknown_005_091e6d45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "091e6d45606098f6dd13aff81345e673a43f326c8a06495a31d49e3c221a5aab"
    family = "unknown"
    file_name = "k.mips64"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:34"
  condition:
    hash.sha256(0, filesize) == "091e6d45606098f6dd13aff81345e673a43f326c8a06495a31d49e3c221a5aab"
}

rule MalwareBazaar_unknown_006_121c41b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "121c41b2a35234927010fe15c1f7cd3b9d1053cc12f44cb4ef4a5c82f2a6043e"
    family = "unknown"
    file_name = "k.powerpc-440fp"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:31"
  condition:
    hash.sha256(0, filesize) == "121c41b2a35234927010fe15c1f7cd3b9d1053cc12f44cb4ef4a5c82f2a6043e"
}

rule MalwareBazaar_unknown_007_c78a79a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c78a79a38838ef67e3e4263902d2f13414547df6bf68865d0e7f1c7fb62561e2"
    family = "unknown"
    file_name = "k.mips64el"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:29"
  condition:
    hash.sha256(0, filesize) == "c78a79a38838ef67e3e4263902d2f13414547df6bf68865d0e7f1c7fb62561e2"
}

rule MalwareBazaar_unknown_008_71cbed5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71cbed5be5865dd084fe2c20c28cc808ff7cbb7fc049f302297276a1f07c9ef8"
    family = "unknown"
    file_name = "k.armv4l"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:26"
  condition:
    hash.sha256(0, filesize) == "71cbed5be5865dd084fe2c20c28cc808ff7cbb7fc049f302297276a1f07c9ef8"
}

rule MalwareBazaar_unknown_009_bc9e87df
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bc9e87df2583986f33333325b5c5055cb8b1e21c87e03cc12b3c74938cf535a3"
    family = "unknown"
    file_name = "k.mips"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:24"
  condition:
    hash.sha256(0, filesize) == "bc9e87df2583986f33333325b5c5055cb8b1e21c87e03cc12b3c74938cf535a3"
}

rule MalwareBazaar_unknown_010_4ddc285b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ddc285b699e24e622c9fc6518679f937532d592483a6f337ad1a42c459857d9"
    family = "unknown"
    file_name = "k.armv6l"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:21"
  condition:
    hash.sha256(0, filesize) == "4ddc285b699e24e622c9fc6518679f937532d592483a6f337ad1a42c459857d9"
}

rule MalwareBazaar_unknown_011_d08d6f05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d08d6f05cd835fef45f598d520cac788e4b1b0f456bffce8e5a389153045dded"
    family = "unknown"
    file_name = "k.powerpc"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:19"
  condition:
    hash.sha256(0, filesize) == "d08d6f05cd835fef45f598d520cac788e4b1b0f456bffce8e5a389153045dded"
}

rule MalwareBazaar_unknown_012_c7948d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7948d3bd20c1ce7eed17cd319e39dc3c4c9ecc24510ae1823a18487819de971"
    family = "unknown"
    file_name = "k.sh4"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:16"
  condition:
    hash.sha256(0, filesize) == "c7948d3bd20c1ce7eed17cd319e39dc3c4c9ecc24510ae1823a18487819de971"
}

rule MalwareBazaar_unknown_013_209150ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "209150eae4d3d237653f84166e2a546afcfcaa9e1c856fc364b83e2df542856d"
    family = "unknown"
    file_name = "k.x86_64"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:14"
  condition:
    hash.sha256(0, filesize) == "209150eae4d3d237653f84166e2a546afcfcaa9e1c856fc364b83e2df542856d"
}

rule MalwareBazaar_unknown_014_d998458c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d998458cbbf6e05f38d447704a1a0ef412d957f1e7a3cb6f08d8ca01d23576f8"
    family = "unknown"
    file_name = "k.i586"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:11"
  condition:
    hash.sha256(0, filesize) == "d998458cbbf6e05f38d447704a1a0ef412d957f1e7a3cb6f08d8ca01d23576f8"
}

rule MalwareBazaar_unknown_015_d66d437c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d66d437cf7976d7898a15aa745acc26e8618df7cfc73dbf593588019c636969e"
    family = "unknown"
    file_name = "k.i686"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:09"
  condition:
    hash.sha256(0, filesize) == "d66d437cf7976d7898a15aa745acc26e8618df7cfc73dbf593588019c636969e"
}

rule MalwareBazaar_unknown_016_964ba23c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "964ba23c48953d6e6a996628a105483832f91c8d06178a5c1db70f445428d891"
    family = "unknown"
    file_name = "k.m68k"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:06"
  condition:
    hash.sha256(0, filesize) == "964ba23c48953d6e6a996628a105483832f91c8d06178a5c1db70f445428d891"
}

rule MalwareBazaar_unknown_017_6b201f1b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b201f1b5419ec7fdec4b94c15e2e5cdaf7eccafed5064b884420353a903a11f"
    family = "unknown"
    file_name = "k.i486"
    file_type = "elf"
    first_seen = "2026-12-16 11:46:04"
  condition:
    hash.sha256(0, filesize) == "6b201f1b5419ec7fdec4b94c15e2e5cdaf7eccafed5064b884420353a903a11f"
}

rule MalwareBazaar_unknown_018_36f5ad86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e"
    family = "unknown"
    file_name = "36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e"
    file_type = "elf"
    first_seen = "2026-12-16 11:42:43"
  condition:
    hash.sha256(0, filesize) == "36f5ad86c13a04bd6b61ddde8ef8d2a913640722a115d96001867f1ff26da01e"
}

rule MalwareBazaar_unknown_019_0a3f76c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1"
    family = "unknown"
    file_name = "0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1"
    file_type = "elf"
    first_seen = "2026-12-16 11:42:30"
  condition:
    hash.sha256(0, filesize) == "0a3f76c018cabba216ac3984678264fdf7e3b32919f940889ff641967d35d0f1"
}

rule MalwareBazaar_Mirai_020_39832bee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39832beecff6f34c71104a4e6f2a6aa322c6d8e0b9980d3bfbc1345caa29da12"
    family = "Mirai"
    file_name = "636d52223866.elf"
    file_type = "elf"
    first_seen = "2026-12-16 11:36:32"
  condition:
    hash.sha256(0, filesize) == "39832beecff6f34c71104a4e6f2a6aa322c6d8e0b9980d3bfbc1345caa29da12"
}

rule MalwareBazaar_unknown_021_7294ef15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9"
    family = "unknown"
    file_name = "Affinity-2027-86.64.7-latest-win-x64.exe"
    file_type = "exe"
    first_seen = "2026-12-16 11:29:42"
  condition:
    hash.sha256(0, filesize) == "7294ef15dc773fed183b56fab64af8a74eec5fd85a80320d3b7a598bdb7c43a9"
}

rule MalwareBazaar_unknown_022_2e7ebb05
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e7ebb0501e223b342a09ce4c8081c76105ab58f3ce80b898baaef76d337efe3"
    family = "unknown"
    file_name = "install.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:14:05"
  condition:
    hash.sha256(0, filesize) == "2e7ebb0501e223b342a09ce4c8081c76105ab58f3ce80b898baaef76d337efe3"
}

rule MalwareBazaar_unknown_023_5a27b6f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132"
    family = "unknown"
    file_name = "5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132"
    file_type = "elf"
    first_seen = "2026-12-16 11:12:39"
  condition:
    hash.sha256(0, filesize) == "5a27b6f08db819c8062c14c66dba936702c1b8b60aa969ffe656aea103ba1132"
}

rule MalwareBazaar_Mirai_024_de8d3e01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "de8d3e01c6d3dc7aea8d40f2550b7d67c17f966ae44882812414fc2a0ba2ea57"
    family = "Mirai"
    file_name = "de8d3e01c6d3.elf"
    file_type = "elf"
    first_seen = "2026-12-16 11:10:09"
  condition:
    hash.sha256(0, filesize) == "de8d3e01c6d3dc7aea8d40f2550b7d67c17f966ae44882812414fc2a0ba2ea57"
}

rule MalwareBazaar_unknown_025_44776e62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44776e625db652a804b3b3a8efdb990ba2761abafc4cdc2eb74cf9a3f89c4436"
    family = "unknown"
    file_name = "44776e625db6.elf"
    file_type = "elf"
    first_seen = "2026-12-16 11:09:58"
  condition:
    hash.sha256(0, filesize) == "44776e625db652a804b3b3a8efdb990ba2761abafc4cdc2eb74cf9a3f89c4436"
}

rule MalwareBazaar_unknown_026_8a881d4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a881d4fe876a3d73ee5a2cd02a94c3f1edf15cad0dd28d8ff0d103993b7b768"
    family = "unknown"
    file_name = "deploy_all.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:13"
  condition:
    hash.sha256(0, filesize) == "8a881d4fe876a3d73ee5a2cd02a94c3f1edf15cad0dd28d8ff0d103993b7b768"
}

rule MalwareBazaar_CoinMiner_027_6d69e209
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d69e20953b0ab36f30260d5a510dd473d1078f4cd9f328e3cfb93ba6bfae2b7"
    family = "CoinMiner"
    file_name = ".rr.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:11"
  condition:
    hash.sha256(0, filesize) == "6d69e20953b0ab36f30260d5a510dd473d1078f4cd9f328e3cfb93ba6bfae2b7"
}

rule MalwareBazaar_unknown_028_6066dd7f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6066dd7f96b6a6c20384d08b7c2fc3430685bda18044c69ab5d5ebb9dca04a74"
    family = "unknown"
    file_name = "deploy_enc.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:08"
  condition:
    hash.sha256(0, filesize) == "6066dd7f96b6a6c20384d08b7c2fc3430685bda18044c69ab5d5ebb9dca04a74"
}

rule MalwareBazaar_unknown_029_32ddadec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32ddadec78c8444dc7bb95f84a09d86a2decdc8f7202194f6218959b814fb4de"
    family = "unknown"
    file_name = "deploy_nemeiss.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:02:05"
  condition:
    hash.sha256(0, filesize) == "32ddadec78c8444dc7bb95f84a09d86a2decdc8f7202194f6218959b814fb4de"
}

rule MalwareBazaar_Mirai_030_8e5fa602
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e5fa602c1bb1e7ca1bbb1234354c317445dfc346c9ffd0d66269a31a5768451"
    family = "Mirai"
    file_name = "xmrig-x86"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:57"
  condition:
    hash.sha256(0, filesize) == "8e5fa602c1bb1e7ca1bbb1234354c317445dfc346c9ffd0d66269a31a5768451"
}

rule MalwareBazaar_Mirai_031_d6c52031
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6c52031b48d04346186fe6fbaed80bb8698d178a2c825d5a56241b7f3fb38b0"
    family = "Mirai"
    file_name = "xmrig-mips"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:54"
  condition:
    hash.sha256(0, filesize) == "d6c52031b48d04346186fe6fbaed80bb8698d178a2c825d5a56241b7f3fb38b0"
}

rule MalwareBazaar_Mirai_032_413d34f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "413d34f9344e62310da2013b1a5bb9562433339e112995153e5d5586a23411e6"
    family = "Mirai"
    file_name = "flutter.arm8"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:50"
  condition:
    hash.sha256(0, filesize) == "413d34f9344e62310da2013b1a5bb9562433339e112995153e5d5586a23411e6"
}

rule MalwareBazaar_Mirai_033_825d29d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "825d29d535448782af67069ba0bd382c3895c23233ef63614b6781eb25a6e776"
    family = "Mirai"
    file_name = "qv3-bot.powerpc-440fp"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:45"
  condition:
    hash.sha256(0, filesize) == "825d29d535448782af67069ba0bd382c3895c23233ef63614b6781eb25a6e776"
}

rule MalwareBazaar_Mirai_034_bb963272
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb963272dd146c3cf35d89e78d6498dce98429034f547774287c58726a0f6576"
    family = "Mirai"
    file_name = "qv3-bot.i686"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:42"
  condition:
    hash.sha256(0, filesize) == "bb963272dd146c3cf35d89e78d6498dce98429034f547774287c58726a0f6576"
}

rule MalwareBazaar_Mirai_035_3376d20b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3376d20ba2493e50ef5fab3ebcaf2fd27ad78e6e5d567c3701b4d70a30e5bd78"
    family = "Mirai"
    file_name = "qv3-bot.m68k"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:39"
  condition:
    hash.sha256(0, filesize) == "3376d20ba2493e50ef5fab3ebcaf2fd27ad78e6e5d567c3701b4d70a30e5bd78"
}

rule MalwareBazaar_Mirai_036_38731bf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38731bf78e33e582aba4bd37ed0e00969897c95f0929eea3930b249ebdc94699"
    family = "Mirai"
    file_name = "qv3-bot.mips"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:37"
  condition:
    hash.sha256(0, filesize) == "38731bf78e33e582aba4bd37ed0e00969897c95f0929eea3930b249ebdc94699"
}

rule MalwareBazaar_Mirai_037_f636c0d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f636c0d2cd47201f38dc1e7b1b310b1b314ac001f1d41be58f44ce5340041506"
    family = "Mirai"
    file_name = "qv3-bot.i586"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:33"
  condition:
    hash.sha256(0, filesize) == "f636c0d2cd47201f38dc1e7b1b310b1b314ac001f1d41be58f44ce5340041506"
}

rule MalwareBazaar_Mirai_038_3e0ddb67
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e0ddb67529f8753b252acfb438d4275de38eeb035314e0c0ee4c74ee48ca773"
    family = "Mirai"
    file_name = "qv3-bot.powerpc"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:30"
  condition:
    hash.sha256(0, filesize) == "3e0ddb67529f8753b252acfb438d4275de38eeb035314e0c0ee4c74ee48ca773"
}

rule MalwareBazaar_unknown_039_6236e871
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6236e871a82ece7cc62d06b71c81ba5fe92a706df53aced29b278136b7344aa9"
    family = "unknown"
    file_name = "crypter-bot"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:27"
  condition:
    hash.sha256(0, filesize) == "6236e871a82ece7cc62d06b71c81ba5fe92a706df53aced29b278136b7344aa9"
}

rule MalwareBazaar_Mirai_040_87978dec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "87978dec0ab9704602af429a28f0f50c8bca7bcf7c99190f903f2debfc7f4471"
    family = "Mirai"
    file_name = "flutter.x86"
    file_type = "elf"
    first_seen = "2026-12-16 11:01:19"
  condition:
    hash.sha256(0, filesize) == "87978dec0ab9704602af429a28f0f50c8bca7bcf7c99190f903f2debfc7f4471"
}

rule MalwareBazaar_unknown_041_b82089e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b82089e7ec2b53e5e34c6e534ad72fd8ae66c8e5ad1a73bc0cbf22c640d44064"
    family = "unknown"
    file_name = ".r.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:01:00"
  condition:
    hash.sha256(0, filesize) == "b82089e7ec2b53e5e34c6e534ad72fd8ae66c8e5ad1a73bc0cbf22c640d44064"
}

rule MalwareBazaar_unknown_042_839090cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "839090cc1aac6617c01525096f846aeb51514b024593a9d6678cfc710998c35f"
    family = "unknown"
    file_name = "start.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:00:58"
  condition:
    hash.sha256(0, filesize) == "839090cc1aac6617c01525096f846aeb51514b024593a9d6678cfc710998c35f"
}

rule MalwareBazaar_unknown_043_2ea9a9f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185"
    family = "unknown"
    file_name = "2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:00:55"
  condition:
    hash.sha256(0, filesize) == "2ea9a9f255b2764ffd0ae110e35857e4579d07761045a80955536dfb59c24185"
}

rule MalwareBazaar_Mirai_044_0ae85b17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ae85b17f77bad3f94ccf01b51e2445ef9b403d4ce03e5d71b1baa475afad8be"
    family = "Mirai"
    file_name = "ARM-SABLONLARI.sh"
    file_type = "sh"
    first_seen = "2026-12-16 11:00:53"
  condition:
    hash.sha256(0, filesize) == "0ae85b17f77bad3f94ccf01b51e2445ef9b403d4ce03e5d71b1baa475afad8be"
}

rule MalwareBazaar_unknown_045_b65e0a6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b65e0a6bd3739343c6bc6ad897c83789bcdd4967dbb11977ca34b63743a0abb9"
    family = "unknown"
    file_name = "boot.hta"
    file_type = "hta"
    first_seen = "2026-12-16 11:00:49"
  condition:
    hash.sha256(0, filesize) == "b65e0a6bd3739343c6bc6ad897c83789bcdd4967dbb11977ca34b63743a0abb9"
}

rule MalwareBazaar_unknown_046_9a9e9145
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a9e914524aa48d0af65a9e476be4a116ff1b82b8a8504e819ea8d427234208f"
    family = "unknown"
    file_name = "descarga.hta"
    file_type = "hta"
    first_seen = "2026-12-16 11:00:46"
  condition:
    hash.sha256(0, filesize) == "9a9e914524aa48d0af65a9e476be4a116ff1b82b8a8504e819ea8d427234208f"
}

rule MalwareBazaar_Mirai_047_07da3ec5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07da3ec51d48de62e11d27000630ba22e2ecefe9284483cdfd1402805772c8b2"
    family = "Mirai"
    file_name = "flutter.arm6"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:42"
  condition:
    hash.sha256(0, filesize) == "07da3ec51d48de62e11d27000630ba22e2ecefe9284483cdfd1402805772c8b2"
}

rule MalwareBazaar_Mirai_048_c41686c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c41686c8050bf7581a44ac6a4207006415173b749068f6152314cdd009179b26"
    family = "Mirai"
    file_name = "qv3-bot.x86_64.static"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:39"
  condition:
    hash.sha256(0, filesize) == "c41686c8050bf7581a44ac6a4207006415173b749068f6152314cdd009179b26"
}

rule MalwareBazaar_Mirai_049_15685826
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15685826a477b825d6621048aef20c7f0145415cfc47a7d2e31bc14e590f34f0"
    family = "Mirai"
    file_name = "qv3-bot.sh4"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:36"
  condition:
    hash.sha256(0, filesize) == "15685826a477b825d6621048aef20c7f0145415cfc47a7d2e31bc14e590f34f0"
}

rule MalwareBazaar_Mirai_050_fad1d5d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fad1d5d1bf62a5c5ec5050487629db930fd7db8a56295d8562652956544a66fd"
    family = "Mirai"
    file_name = "qv3-bot.armv7l"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:33"
  condition:
    hash.sha256(0, filesize) == "fad1d5d1bf62a5c5ec5050487629db930fd7db8a56295d8562652956544a66fd"
}

rule MalwareBazaar_AdaptixC2_051_636999ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "636999ffffeb73a7c65184f668fcb375dbfe0a2be0cff25889a2e4b28ed46a04"
    family = "AdaptixC2"
    file_name = "crond"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:28"
  condition:
    hash.sha256(0, filesize) == "636999ffffeb73a7c65184f668fcb375dbfe0a2be0cff25889a2e4b28ed46a04"
}

rule MalwareBazaar_Mirai_052_7fb2252b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7fb2252beefc9d6532ceb1474a59c6ed27ecc99577b362a7623dd96741c86740"
    family = "Mirai"
    file_name = "stager_full.bin"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:23"
  condition:
    hash.sha256(0, filesize) == "7fb2252beefc9d6532ceb1474a59c6ed27ecc99577b362a7623dd96741c86740"
}

rule MalwareBazaar_Mirai_053_86193496
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86193496f3d87f0034fd63c05bc24c3970d3765e88939b377e96506e0c0ccd5f"
    family = "Mirai"
    file_name = "flutter.x86_64"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:17"
  condition:
    hash.sha256(0, filesize) == "86193496f3d87f0034fd63c05bc24c3970d3765e88939b377e96506e0c0ccd5f"
}

rule MalwareBazaar_unknown_054_91d6aad5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91d6aad5030f16061793d64d3c19cc9b258e29bca5ebb11ceedffd61f87176ac"
    family = "unknown"
    file_name = "ensresolve"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:14"
  condition:
    hash.sha256(0, filesize) == "91d6aad5030f16061793d64d3c19cc9b258e29bca5ebb11ceedffd61f87176ac"
}

rule MalwareBazaar_Mirai_055_9c8a74dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c8a74ddb126fbd036fd4dea7cb26cca73d0a406fa90f60004487054b1bec5ab"
    family = "Mirai"
    file_name = "qv3-bot.arc"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:10"
  condition:
    hash.sha256(0, filesize) == "9c8a74ddb126fbd036fd4dea7cb26cca73d0a406fa90f60004487054b1bec5ab"
}

rule MalwareBazaar_unknown_056_7aed763f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7aed763ff05cc75f9da0f89b9555e779ac12b6061ed64e11eef47add9d5f4a95"
    family = "unknown"
    file_name = "server"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:07"
  condition:
    hash.sha256(0, filesize) == "7aed763ff05cc75f9da0f89b9555e779ac12b6061ed64e11eef47add9d5f4a95"
}

rule MalwareBazaar_Mirai_057_c9b638ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9b638adffd6b05f74993b5423f5a37aab1f6e0d65d20e5992c0acb32a7a68ce"
    family = "Mirai"
    file_name = "qv3-bot.x86_64"
    file_type = "elf"
    first_seen = "2026-12-16 11:00:00"
  condition:
    hash.sha256(0, filesize) == "c9b638adffd6b05f74993b5423f5a37aab1f6e0d65d20e5992c0acb32a7a68ce"
}

rule MalwareBazaar_Mirai_058_a3608e11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3608e11515b3c9bd30834312052f2f47d74acbc33e5428f052051e355ef0b25"
    family = "Mirai"
    file_name = "qv3-bot.armv5l"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:58"
  condition:
    hash.sha256(0, filesize) == "a3608e11515b3c9bd30834312052f2f47d74acbc33e5428f052051e355ef0b25"
}

rule MalwareBazaar_Mirai_059_15524261
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "155242610f4c4db70c01449194c94aa1ab4e5dd6145dc03c160da8bd5a0dd029"
    family = "Mirai"
    file_name = "xmrig-mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:55"
  condition:
    hash.sha256(0, filesize) == "155242610f4c4db70c01449194c94aa1ab4e5dd6145dc03c160da8bd5a0dd029"
}

rule MalwareBazaar_Mirai_060_fee38fe4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fee38fe40ad8a5ccc479b788ca495012568d753014b0d3b00c5e89855f1f970d"
    family = "Mirai"
    file_name = "flutter.mips"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:51"
  condition:
    hash.sha256(0, filesize) == "fee38fe40ad8a5ccc479b788ca495012568d753014b0d3b00c5e89855f1f970d"
}

rule MalwareBazaar_Mirai_061_31d898d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31d898d86adebf381b73d84402ad49e56cfbaa342b8034c200c9a08ab0577a53"
    family = "Mirai"
    file_name = "flutter.arm7"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:45"
  condition:
    hash.sha256(0, filesize) == "31d898d86adebf381b73d84402ad49e56cfbaa342b8034c200c9a08ab0577a53"
}

rule MalwareBazaar_Mirai_062_a40d1a96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a40d1a961f6926bda6f50b3b523ed39a4e45a1a51c75a8dfb7c34f270ee30322"
    family = "Mirai"
    file_name = "xmrig-aarch64"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:43"
  condition:
    hash.sha256(0, filesize) == "a40d1a961f6926bda6f50b3b523ed39a4e45a1a51c75a8dfb7c34f270ee30322"
}

rule MalwareBazaar_Mirai_063_f7237409
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7237409a7cd97440b667b088d8513d47308a96e2bed5357d44c643935b187e4"
    family = "Mirai"
    file_name = "xmrig-ppc64"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:41"
  condition:
    hash.sha256(0, filesize) == "f7237409a7cd97440b667b088d8513d47308a96e2bed5357d44c643935b187e4"
}

rule MalwareBazaar_Mirai_064_2b01f9d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b01f9d534fdefa346f543e22a56801115510828f2af628f076fc4432dc54852"
    family = "Mirai"
    file_name = "qv3-bot.armv4l"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:38"
  condition:
    hash.sha256(0, filesize) == "2b01f9d534fdefa346f543e22a56801115510828f2af628f076fc4432dc54852"
}

rule MalwareBazaar_Mirai_065_ffcf381a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffcf381ae82f4be9b516037106a529567963144879349d944e46ee13263782d0"
    family = "Mirai"
    file_name = "flutter.arm5"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:36"
  condition:
    hash.sha256(0, filesize) == "ffcf381ae82f4be9b516037106a529567963144879349d944e46ee13263782d0"
}

rule MalwareBazaar_Mirai_066_c7a75587
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7a75587ac9e1c054272c6551a8d9e954205302171127d46fe37b90ea66e7fe3"
    family = "Mirai"
    file_name = "flutter.mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:33"
  condition:
    hash.sha256(0, filesize) == "c7a75587ac9e1c054272c6551a8d9e954205302171127d46fe37b90ea66e7fe3"
}

rule MalwareBazaar_Mirai_067_0ae05f92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ae05f927fce9fb4f841c94f2016690a5fb24a93ad693b9c273cbbb4cd8329bd"
    family = "Mirai"
    file_name = "flutter.arm"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:30"
  condition:
    hash.sha256(0, filesize) == "0ae05f927fce9fb4f841c94f2016690a5fb24a93ad693b9c273cbbb4cd8329bd"
}

rule MalwareBazaar_unknown_068_9cee3efe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9cee3efe15deb1a845dd55771d77e43864ffdb7225ee5ae12b6c5de2c4873a11"
    family = "unknown"
    file_name = "p"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:26"
  condition:
    hash.sha256(0, filesize) == "9cee3efe15deb1a845dd55771d77e43864ffdb7225ee5ae12b6c5de2c4873a11"
}

rule MalwareBazaar_Mirai_069_e60bbaa9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e60bbaa90a8b51608b1d886b184334fc5fe2f7f8940de86f88eb5c4b178107b5"
    family = "Mirai"
    file_name = "qv3-bot.i486"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:21"
  condition:
    hash.sha256(0, filesize) == "e60bbaa90a8b51608b1d886b184334fc5fe2f7f8940de86f88eb5c4b178107b5"
}

rule MalwareBazaar_Mirai_070_e68ccd29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e68ccd29a81b78dde6bc8f06f5ac78aed457e25cb9e1df6b61414d0b347d2a9f"
    family = "Mirai"
    file_name = "qv3-bot-host"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:17"
  condition:
    hash.sha256(0, filesize) == "e68ccd29a81b78dde6bc8f06f5ac78aed457e25cb9e1df6b61414d0b347d2a9f"
}

rule MalwareBazaar_Mirai_071_7045464c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7045464cd67e3d6ddaa829d06c0e1fc62b9543397bda7e182b7ad678096f6560"
    family = "Mirai"
    file_name = "flutter.ppc"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:15"
  condition:
    hash.sha256(0, filesize) == "7045464cd67e3d6ddaa829d06c0e1fc62b9543397bda7e182b7ad678096f6560"
}

rule MalwareBazaar_Mirai_072_496505a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "496505a9a0bcbbdf382284497942240e4c469f6cf7cb79d64da8e9f522d23524"
    family = "Mirai"
    file_name = "qv3-bot.mipsel"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:12"
  condition:
    hash.sha256(0, filesize) == "496505a9a0bcbbdf382284497942240e4c469f6cf7cb79d64da8e9f522d23524"
}

rule MalwareBazaar_Mirai_073_56630e38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56630e38a338ff353f6a196f031a0f3cfb982f7f7a1dc0bcb1bae9e6440064c5"
    family = "Mirai"
    file_name = "xmrig-arm"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:08"
  condition:
    hash.sha256(0, filesize) == "56630e38a338ff353f6a196f031a0f3cfb982f7f7a1dc0bcb1bae9e6440064c5"
}

rule MalwareBazaar_Mirai_074_422af460
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "422af4600907bf692c66504da856602a915ee2c88181719109bd66c6037eed93"
    family = "Mirai"
    file_name = "qv3-bot.armv6l"
    file_type = "elf"
    first_seen = "2026-12-16 10:59:04"
  condition:
    hash.sha256(0, filesize) == "422af4600907bf692c66504da856602a915ee2c88181719109bd66c6037eed93"
}

rule MalwareBazaar_unknown_075_753325a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "753325a66c7cfdaa1893f798b4cb9eea67b1a9fead60daeb416432710254aa67"
    family = "unknown"
    file_name = "c363b0179cbd542865af005d2cc861525e5a5fdb2cd955eeb45741e99690be45.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:56:34"
  condition:
    hash.sha256(0, filesize) == "753325a66c7cfdaa1893f798b4cb9eea67b1a9fead60daeb416432710254aa67"
}

rule MalwareBazaar_Ransomware_WannaCry_076_c9c5546a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c9c5546ad781287c724744e8cab2233dbaf39c3bb1c5856f50ba3610fc56ae20"
    family = "Ransomware.WannaCry"
    file_name = "9ce656f2fdeef73ccf15b8589b150d2a5e3d22b03c1947d7e2f65e69e4909488.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:55:34"
  condition:
    hash.sha256(0, filesize) == "c9c5546ad781287c724744e8cab2233dbaf39c3bb1c5856f50ba3610fc56ae20"
}

rule MalwareBazaar_Ransomware_WannaCry_077_170c8d92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "170c8d92a331ae9f8eaada8f2b92ed4947863ad49dd9a42152c143a35992fd6c"
    family = "Ransomware.WannaCry"
    file_name = "7d8644271eb48be35e35f1d4c06649ba6878b4672f3d57bdea1f2ff9074bc434.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:54:37"
  condition:
    hash.sha256(0, filesize) == "170c8d92a331ae9f8eaada8f2b92ed4947863ad49dd9a42152c143a35992fd6c"
}

rule MalwareBazaar_RemcosRAT_078_d1708d48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d1708d4882a65e62a88fd6929ab6232e9a07e3f59ceabce7ec70a742ad08a60f"
    family = "RemcosRAT"
    file_name = "BestellungXR14049606.xls"
    file_type = "xls"
    first_seen = "2026-12-16 10:48:21"
  condition:
    hash.sha256(0, filesize) == "d1708d4882a65e62a88fd6929ab6232e9a07e3f59ceabce7ec70a742ad08a60f"
}

rule MalwareBazaar_RemcosRAT_079_f3190e9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3190e9f767bb7fb0d9f108603df7c82e3d7f26dc9ad6a524b570d5baa78d0dd"
    family = "RemcosRAT"
    file_name = "Sipariş_2026_5052_001.xls"
    file_type = "xls"
    first_seen = "2026-12-16 10:47:48"
  condition:
    hash.sha256(0, filesize) == "f3190e9f767bb7fb0d9f108603df7c82e3d7f26dc9ad6a524b570d5baa78d0dd"
}

rule MalwareBazaar_unknown_080_f479a2b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940"
    family = "unknown"
    file_name = "f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940"
    file_type = "elf"
    first_seen = "2026-12-16 10:42:52"
  condition:
    hash.sha256(0, filesize) == "f479a2b09a427de928084ad18f7d34544236e3d01e7ebb5cad3de989702c8940"
}

rule MalwareBazaar_unknown_081_551b0131
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551b013104918124972ca5cc12391624ba13afaeeb59aff156735e6398319678"
    family = "unknown"
    file_name = "44854d5d6e33b0405b4276f8b59e0ca8933eb75a54cd6a21d676c7aa2624d70a.zip"
    file_type = "zip"
    first_seen = "2026-12-16 10:42:04"
  condition:
    hash.sha256(0, filesize) == "551b013104918124972ca5cc12391624ba13afaeeb59aff156735e6398319678"
}

rule MalwareBazaar_unknown_082_8ddc26e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c"
    family = "unknown"
    file_name = "8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:32:00"
  condition:
    hash.sha256(0, filesize) == "8ddc26e3d526ef75a35e2f7801c1a62a919074e66bd640444081f810e09f6b8c"
}

rule MalwareBazaar_WARDENStealer_083_2f20930e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2f20930e8f48252e988cbddb84ca61c074c8e0d18e2cc4b98d0e8edda54c22cd"
    family = "WARDENStealer"
    file_name = "sample.dll"
    file_type = "exe"
    first_seen = "2026-12-16 10:25:18"
  condition:
    hash.sha256(0, filesize) == "2f20930e8f48252e988cbddb84ca61c074c8e0d18e2cc4b98d0e8edda54c22cd"
}

rule MalwareBazaar_unknown_084_6300b155
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6300b155f256da3da0fb94192682c1277d72a70a8e9453a00ebfa1fff9dc4b3f"
    family = "unknown"
    file_name = "updater.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:24:59"
  condition:
    hash.sha256(0, filesize) == "6300b155f256da3da0fb94192682c1277d72a70a8e9453a00ebfa1fff9dc4b3f"
}

rule MalwareBazaar_Vidar_085_dba7523a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e"
    family = "Vidar"
    file_name = "dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e.bin"
    file_type = "exe"
    first_seen = "2026-12-16 10:23:41"
  condition:
    hash.sha256(0, filesize) == "dba7523ac5ee5cf94deb9c72525405ea78a31812f47b1e1657017b83b8165b6e"
}

rule MalwareBazaar_WARDENStealer_086_916f0983
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "916f0983d0dd403dd644d192b1781448c178352470a300a5df83592a55723162"
    family = "WARDENStealer"
    file_name = "sample.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:23:20"
  condition:
    hash.sha256(0, filesize) == "916f0983d0dd403dd644d192b1781448c178352470a300a5df83592a55723162"
}

rule MalwareBazaar_WARDENStealer_087_bb639ee0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb639ee07b24efe2c9397c5e535e703a0f928ca462a853eaec4f99d3f8a0c9bf"
    family = "WARDENStealer"
    file_name = "sample.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:22:24"
  condition:
    hash.sha256(0, filesize) == "bb639ee07b24efe2c9397c5e535e703a0f928ca462a853eaec4f99d3f8a0c9bf"
}

rule MalwareBazaar_RemcosRAT_088_1a29aafa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a29aafa5fe03d0dd0b1f117a0a9112c9f2430364b1599942e62f8f359990f5b"
    family = "RemcosRAT"
    file_name = "DecemberQuotes.cmd"
    file_type = "cmd"
    first_seen = "2026-12-16 10:20:33"
  condition:
    hash.sha256(0, filesize) == "1a29aafa5fe03d0dd0b1f117a0a9112c9f2430364b1599942e62f8f359990f5b"
}

rule MalwareBazaar_RemcosRAT_089_00f455a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00f455a7097445ac6dad4043b2b238cf8c304119273544f8efc30053c276e7b5"
    family = "RemcosRAT"
    file_name = "Wycenagrudzien-pdf.cmd"
    file_type = "cmd"
    first_seen = "2026-12-16 10:20:30"
  condition:
    hash.sha256(0, filesize) == "00f455a7097445ac6dad4043b2b238cf8c304119273544f8efc30053c276e7b5"
}

rule MalwareBazaar_XWorm_090_d7f9d7f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7f9d7f4d8fc743fca447d3438d865f80ed9520950f9236428a09890ad5769d1"
    family = "XWorm"
    file_name = "PO2026-003_ PO-8002764-10.pdf.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:18:26"
  condition:
    hash.sha256(0, filesize) == "d7f9d7f4d8fc743fca447d3438d865f80ed9520950f9236428a09890ad5769d1"
}

rule MalwareBazaar_RustyStealer_091_e7ef89ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7ef89ceb4b3128868d89fb73b9f966585ea2feac900143adb8d4c1b7d3187c5"
    family = "RustyStealer"
    file_name = "StandaloneUpdater.exe"
    file_type = "exe"
    first_seen = "2026-12-16 10:17:39"
  condition:
    hash.sha256(0, filesize) == "e7ef89ceb4b3128868d89fb73b9f966585ea2feac900143adb8d4c1b7d3187c5"
}

rule MalwareBazaar_unknown_092_29c749e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29c749e6b71dc6138d515908cc38a99a14f42e118c4cb0dcd6b85b3a95d5bfc0"
    family = "unknown"
    file_name = "29c749e6b71dc613.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:41"
  condition:
    hash.sha256(0, filesize) == "29c749e6b71dc6138d515908cc38a99a14f42e118c4cb0dcd6b85b3a95d5bfc0"
}

rule MalwareBazaar_unknown_093_265e1615
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "265e1615d059eafd3761ee516085c4369d97713a5a5aa74657e76e6fbe74f0b3"
    family = "unknown"
    file_name = "265e1615d059eafd.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:06"
  condition:
    hash.sha256(0, filesize) == "265e1615d059eafd3761ee516085c4369d97713a5a5aa74657e76e6fbe74f0b3"
}

rule MalwareBazaar_unknown_094_29645614
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29645614c3d84df85d2c4ec710720758348f3d29e5f1d1e5d4304af9f15bf98a"
    family = "unknown"
    file_name = "29645614c3d84df8.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:05"
  condition:
    hash.sha256(0, filesize) == "29645614c3d84df85d2c4ec710720758348f3d29e5f1d1e5d4304af9f15bf98a"
}

rule MalwareBazaar_unknown_095_2b73c093
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b73c0935d3f5967eb5401e1bc304268eff9dc365f508e7d331b09f7a353e803"
    family = "unknown"
    file_name = "2b73c0935d3f5967.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:10:01"
  condition:
    hash.sha256(0, filesize) == "2b73c0935d3f5967eb5401e1bc304268eff9dc365f508e7d331b09f7a353e803"
}

rule MalwareBazaar_unknown_096_24786c70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24786c70b2df9bcc611973ad1c5292a746a98fbca604c095f0112de50a95e698"
    family = "unknown"
    file_name = "24786c70b2df9bcc.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:59"
  condition:
    hash.sha256(0, filesize) == "24786c70b2df9bcc611973ad1c5292a746a98fbca604c095f0112de50a95e698"
}

rule MalwareBazaar_unknown_097_15a4b4cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15a4b4cd83b3a12aa9af348e0579c4a3b79d3cd3db27d4de0da13fd7006ae9dd"
    family = "unknown"
    file_name = "15a4b4cd83b3a12a.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:55"
  condition:
    hash.sha256(0, filesize) == "15a4b4cd83b3a12aa9af348e0579c4a3b79d3cd3db27d4de0da13fd7006ae9dd"
}

rule MalwareBazaar_unknown_098_2400c796
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2400c7966f8cad1c4e0ddec44cf876286da98d8d84830d794c38671dfb43a4da"
    family = "unknown"
    file_name = "2400c7966f8cad1c.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:42"
  condition:
    hash.sha256(0, filesize) == "2400c7966f8cad1c4e0ddec44cf876286da98d8d84830d794c38671dfb43a4da"
}

rule MalwareBazaar_unknown_099_22dc8909
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22dc890950c8ef90a376df84c9a3a4f4a97eb5ab17d43de504dbbde306dd04c1"
    family = "unknown"
    file_name = "22dc890950c8ef90.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:09:31"
  condition:
    hash.sha256(0, filesize) == "22dc890950c8ef90a376df84c9a3a4f4a97eb5ab17d43de504dbbde306dd04c1"
}

rule MalwareBazaar_unknown_100_2232b15d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2232b15d124e9e98a0550ad5901250f3905f61bc79e51c57839dc9c62f31a752"
    family = "unknown"
    file_name = "2232b15d124e9e98.jar"
    file_type = "jar"
    first_seen = "2026-12-16 10:08:32"
  condition:
    hash.sha256(0, filesize) == "2232b15d124e9e98a0550ad5901250f3905f61bc79e51c57839dc9c62f31a752"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
