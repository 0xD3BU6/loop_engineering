# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-19

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 691 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 691 |
| Unique family labels | 10 |
| Unique file types | 5 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 25 |
| Mirai | 22 |
| Snowlight | 19 |
| VisionBot | 19 |
| Prometei | 8 |
| ConnectWise | 3 |
| Hajime | 1 |
| CoinMiner | 1 |
| njrat | 1 |
| WARDENStealer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 86 |
| exe | 8 |
| zip | 2 |
| msi | 2 |
| sh | 2 |

## Per-Sample Analysis

### Sample 1: `a935d1c4a1a39d16`

| Field | Value |
|---|---|
| SHA-256 | `a935d1c4a1a39d16ab097b4e6bf36466a3a920289f3bdee12ae048b2db9007a4` |
| Family label | `unknown` |
| File name | `5b187eb963cb5b467b86d5e02088f41184619563a93753ea2eb3c29c6b3e5092.zip` |
| File type | `zip` |
| First seen | `2026-12-19 05:18:48` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, telnet, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4b432abfb37dcada754d2e552bc77d3e` |
| SHA-1 | `cc3bcbae332ab6c229b5ec4c35443fa9d87b2175` |
| SHA-256 | `a935d1c4a1a39d16ab097b4e6bf36466a3a920289f3bdee12ae048b2db9007a4` |
| SHA3-384 | `d5d2bc2414b9fc171911b2c1e3c7239993f9d3c7f985a3afd4d1d515c3629fdeb238c99a0c70d420362e496501f1d7fa` |
| TLSH | `T10321EA20552D67C7C3D7083142371FA1E3E237648F416A153E4E524C3A943D144C87EF` |
| SSDEEP | `24:9EGr8XK7PbBLxqSKIV/cG7Z0MzqMNtVUdA:9EG/DeSKIOGmbMfVUdA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_a935d1c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a935d1c4a1a39d16ab097b4e6bf36466a3a920289f3bdee12ae048b2db9007a4"
    family = "unknown"
    file_name = "5b187eb963cb5b467b86d5e02088f41184619563a93753ea2eb3c29c6b3e5092.zip"
    file_type = "zip"
    first_seen = "2026-12-19 05:18:48"
  condition:
    hash.sha256(0, filesize) == "a935d1c4a1a39d16ab097b4e6bf36466a3a920289f3bdee12ae048b2db9007a4"
}
```

### Sample 2: `5ecf93a947ff712d`

| Field | Value |
|---|---|
| SHA-256 | `5ecf93a947ff712d81b0dc1c793b76b14e8ca9280a1a3dd5531d5732cb477ad6` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 05:09:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cdc7b129b109c10653aa188a1f421018` |
| SHA-1 | `3cc2d3894b385b086a61c48734a136c0919f9eab` |
| SHA-256 | `5ecf93a947ff712d81b0dc1c793b76b14e8ca9280a1a3dd5531d5732cb477ad6` |
| SHA3-384 | `7eacca06f3466fdae74fccec1be2b9f4c70ce7639d17da0dfc1aec395e25357c484858fbbaf9bbc9df6fd5a05c4af1c9` |
| TLSH | `T133C5AE4BF57104ACD5A9C838834FD073D728B8954156762B3FC0AB102F7AE669F4DBA2` |
| SSDEEP | `49152:9hoxbuQW7jaHjmHU4bwpC9BKSwUD7wIU6i5eo:9w2NHLg+KM7P+5J` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_5ecf93a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ecf93a947ff712d81b0dc1c793b76b14e8ca9280a1a3dd5531d5732cb477ad6"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 05:09:03"
  condition:
    hash.sha256(0, filesize) == "5ecf93a947ff712d81b0dc1c793b76b14e8ca9280a1a3dd5531d5732cb477ad6"
}
```

### Sample 3: `c02c48e4583c822f`

| Field | Value |
|---|---|
| SHA-256 | `c02c48e4583c822fef30b5c5ee08ed2600d4667715ac17a7797a155688451808` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-19 05:04:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f394ab5ddf70b4c3658b2805f5422205` |
| SHA-1 | `d952ba5c744218f588ff54b5a4ed3d3e06dd1b7c` |
| SHA-256 | `c02c48e4583c822fef30b5c5ee08ed2600d4667715ac17a7797a155688451808` |
| SHA3-384 | `cd5425a05e95e2c643dcb791407e1c0a7d788b03229b7ba1f7ea8ed95522b8474d12dd995f489118d29efcfd7020cf3a` |
| TLSH | `T187C35C1774C1C0FEC8D9C1B84FEEE52ADE33B5295134B22E27D8AA271E59E205F6D610` |
| TELFHASH | `t159517ab1381e3958b1e7b272b74bd169cd3a1d2005e431e6d97279f59f22b800a62827` |
| SSDEEP | `1536:H6oXaAaSMn6+q0KSwbbpMjHNJ4SpbxEK22pCPFNrgmsEXA43nN:H6sO7wZMjHNJ4Sp122pCDrgeXtnN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_c02c48e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c02c48e4583c822fef30b5c5ee08ed2600d4667715ac17a7797a155688451808"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-19 05:04:05"
  condition:
    hash.sha256(0, filesize) == "c02c48e4583c822fef30b5c5ee08ed2600d4667715ac17a7797a155688451808"
}
```

### Sample 4: `5ab29913a59b31f5`

| Field | Value |
|---|---|
| SHA-256 | `5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1` |
| Family label | `unknown` |
| File name | `5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1.bin` |
| File type | `exe` |
| First seen | `2026-12-19 05:03:06` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a9b013082b48b38feda03a945150a586` |
| SHA-1 | `0e56e27c14c477d03a66a254b0005c0dabb963f3` |
| SHA-256 | `5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1` |
| SHA3-384 | `d9e7275ce19675cec5db6f301fdaa4a4c0a9e9210530f2f299533a5cb96670aa5de5e586ff82f0092b5e213f0393293a` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T139183313AD9146B9E497E3358A625561BA31BC4C8F3A33E32F51B7381E777D12A78B00` |
| SSDEEP | `1572864:u3bm5r+A8H5FSLHHnQjyxnVRzHnw0zKiU47yOpbRQGa2c0428GkD:J5SCLHH2yxnVtwvdmncrGk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_5ab29913
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1"
    family = "unknown"
    file_name = "5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1.bin"
    file_type = "exe"
    first_seen = "2026-12-19 05:03:06"
  condition:
    hash.sha256(0, filesize) == "5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1"
}
```

### Sample 5: `b6bc761209dd20e2`

| Field | Value |
|---|---|
| SHA-256 | `b6bc761209dd20e2f2e1f1d1e0138d15c50986fc6bfa122eeef5663d8b3e6c9a` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 04:48:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `045c8e9915a79da730d12e5b8e47aac5` |
| SHA-1 | `9824ec94a85404284edc16aacb3166a3dc840950` |
| SHA-256 | `b6bc761209dd20e2f2e1f1d1e0138d15c50986fc6bfa122eeef5663d8b3e6c9a` |
| SHA3-384 | `e71110dd8956cfdc7168a79c8c23059a015d01653b250327df16f3676ab7c715ea71f4f0f4bba43b601ac5bfbb67e448` |
| TLSH | `T16DC5AE4BF57104ACD5A9C838834FD073D728B8954156762B3FC0AB102F7AE669F4DBA2` |
| SSDEEP | `49152:9hoxbuQW7jaHjmHU4bwpC9BKSwUD7wIU6i5eZ:9w2NHLg+KM7P+5s` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_b6bc7612
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6bc761209dd20e2f2e1f1d1e0138d15c50986fc6bfa122eeef5663d8b3e6c9a"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 04:48:04"
  condition:
    hash.sha256(0, filesize) == "b6bc761209dd20e2f2e1f1d1e0138d15c50986fc6bfa122eeef5663d8b3e6c9a"
}
```

### Sample 6: `3258c34d4606d082`

| Field | Value |
|---|---|
| SHA-256 | `3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011` |
| Family label | `Mirai` |
| File name | `3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011` |
| File type | `elf` |
| First seen | `2026-12-19 04:37:30` |
| Reporter | `gruzz` |
| Tags | `adbhoney, arm, elf, honeypot, mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a53a31fa0d4b86f9a3004ec860202142` |
| SHA-1 | `5a49b00c38ab509a6617edd91efb6253b8b8c99b` |
| SHA-256 | `3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011` |
| SHA3-384 | `60845dbdd9afb8a26c741878c86079a3661b1c75eaa762aaed484d285129bde36c380f159b3310f013ffb8b5e529b3d3` |
| TLSH | `T1CF243B46EA404F13C0D727BAFA9F42453333A7A493E7B3069514AFB43B8779A4E53606` |
| TELFHASH | `t137315ef1873491265d60ec64d9ec47a2140eea162344fe33de31c4cc282e84ee92ac1f` |
| SSDEEP | `6144:17SXZwMQd3ijd2wa/doCwHxRhHwRMj/0p6M/R3msS2:YVQIjd2wa/doCwHLYpD/dmw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_3258c34d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011"
    family = "Mirai"
    file_name = "3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011"
    file_type = "elf"
    first_seen = "2026-12-19 04:37:30"
  condition:
    hash.sha256(0, filesize) == "3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011"
}
```

### Sample 7: `df212af74c477598`

| Field | Value |
|---|---|
| SHA-256 | `df212af74c47759857660989217f69a7d22cb4244841209abac910eaa9e9b87e` |
| Family label | `Mirai` |
| File name | `arm6` |
| File type | `elf` |
| First seen | `2026-12-19 04:33:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8cdf89ce60d4b614c9df1e76799d43b` |
| SHA-1 | `aef7e2a8b44324802632d8c5b83532bf17b33e55` |
| SHA-256 | `df212af74c47759857660989217f69a7d22cb4244841209abac910eaa9e9b87e` |
| SHA3-384 | `9b4a0f4db41adebf89f724eb9665a9d5c12b5ac46b18ea8d9b342a8890ccb384ad08b829155555d46a2fdb9c37b3ce00` |
| TLSH | `T102D30856F8819B11D5C151BAFE0E124E77131B3CE2DE7312AD24AB747B8B8BB0E3A505` |
| TELFHASH | `t16be07d5986980ee823c523054aae298f45a9b1a8130140189e984f8682176927ceb430` |
| SSDEEP | `3072:3bUGiZZcfyTVX5amaV9okNLwvPSv/3nUm:3bZUcfqVJaxQkJ/v/3nUm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_df212af7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df212af74c47759857660989217f69a7d22cb4244841209abac910eaa9e9b87e"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-19 04:33:03"
  condition:
    hash.sha256(0, filesize) == "df212af74c47759857660989217f69a7d22cb4244841209abac910eaa9e9b87e"
}
```

### Sample 8: `c7272e56a30802a2`

| Field | Value |
|---|---|
| SHA-256 | `c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea` |
| Family label | `unknown` |
| File name | `c7272e56a30802a2.bin` |
| File type | `exe` |
| First seen | `2026-12-19 04:24:27` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `31749dbf2a89ef731accbe8df43bfbb4` |
| SHA-1 | `008abaf7744eb1ff37ef692610cd0c4a163a884a` |
| SHA-256 | `c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea` |
| SHA3-384 | `8de817b9ac58d260e4f94794f27219022cec65fe30bdac567f301ea408c115abe42f79969470c08c0af7f37d72de93aa` |
| IMPHASH | `d951e00c83600ad2f376f34a5ca5db5b` |
| TLSH | `T1229614C159CC01FFD0B78BB44A654937F33BA4274629168A0D62F9191FBABD039A7E43` |
| SSDEEP | `196608:ctLiptk7x8ROCZZmZymRc6Y8D1wxhcdmMTXOilgX:i+ptkuEKG+7cDqX` |
| ICON-DHASH | `002ed8d8d8d82c00` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_c7272e56
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea"
    family = "unknown"
    file_name = "c7272e56a30802a2.bin"
    file_type = "exe"
    first_seen = "2026-12-19 04:24:27"
  condition:
    hash.sha256(0, filesize) == "c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea"
}
```

### Sample 9: `7c126dba9fc75dfe`

| Field | Value |
|---|---|
| SHA-256 | `7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788` |
| Family label | `unknown` |
| File name | `579d956d0297d67a3bcd084c0ece80c259f5401c3a13fa174231dee49e9e8f3e.zip` |
| File type | `zip` |
| First seen | `2026-12-19 03:37:28` |
| Reporter | `kistensteinabuse` |
| Tags | `http, script, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `963ce14ee1cc8685b81bee82caad0932` |
| SHA-1 | `3b15826235497776b7a80387651d9dd09694bf17` |
| SHA-256 | `7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788` |
| SHA3-384 | `ea8ec1e0c759616bf93b1ec6b4914ee1f9d94423dffe22ed3cf08a70ed1ebeb2bd6088e079618a6c2c53b50d992df1a6` |
| TLSH | `T1981154A34FC8115CF44255B1259D135147456344FAB2AB0EA448F1451BED5BAAF482E7` |
| SSDEEP | `24:JPNMD33NyA0w5joo7kIbq0iiiKiHKHFA9Pel:J1MMwjrfbq0niKiqHFA9C` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_7c126dba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788"
    family = "unknown"
    file_name = "579d956d0297d67a3bcd084c0ece80c259f5401c3a13fa174231dee49e9e8f3e.zip"
    file_type = "zip"
    first_seen = "2026-12-19 03:37:28"
  condition:
    hash.sha256(0, filesize) == "7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788"
}
```

### Sample 10: `e3244be1b9a1a41c`

| Field | Value |
|---|---|
| SHA-256 | `e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3` |
| Family label | `unknown` |
| File name | `updctl-arm64` |
| File type | `elf` |
| First seen | `2026-12-19 03:34:11` |
| Reporter | `DoberGroup` |
| Tags | `arm64, Botnet, elf, golang` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `359dcf646b2d54f300cd9dbf8c6a5dac` |
| SHA-1 | `909872ea3f41ac34f9fa6f6bfc62af72b1d237a5` |
| SHA-256 | `e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3` |
| SHA3-384 | `df31972a1c111fcf5431cdc4aea8db2d72ee482dbe9d08345b8aa17cab4f5bcd125e5d19f1e6e6dcc68e93576ff1919b` |
| TLSH | `T187566C56FC1D6923DAC97A341F665294763DBC485B82C3132708BB3DBAF27988F13261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:aq/kGM2r0SjIKNyzBRj0f9JxBryhnD35Att8OflAPEV://xM25xyzBRj0f9JxBrypglV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_e3244be1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3"
    family = "unknown"
    file_name = "updctl-arm64"
    file_type = "elf"
    first_seen = "2026-12-19 03:34:11"
  condition:
    hash.sha256(0, filesize) == "e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3"
}
```

### Sample 11: `2b2cb31fe53e5ff2`

| Field | Value |
|---|---|
| SHA-256 | `2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d` |
| Family label | `unknown` |
| File name | `fleetd-arm64` |
| File type | `elf` |
| First seen | `2026-12-19 03:32:49` |
| Reporter | `DoberGroup` |
| Tags | `arm64, Botnet, elf, golang` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a7910f6d0aa347075ba659ad5447dc60` |
| SHA-1 | `75dd9d138c5b3b749e9b3748f88f569629d45436` |
| SHA-256 | `2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d` |
| SHA3-384 | `60511f596ae3093b746d6112480eecde45398bae31787b8bc697e6ca6402286b197301215d5077bc7fafbe2a4434ebc0` |
| TLSH | `T190565C26FC1C7812D6CA7A311F7A5295762DBC485B82C3172618BB3DBEF2394CF16261` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:r2+lN3o09dybqoZS94us+xmCHysXbkSYh8be9lwKB7Uo5Eo:C+lN3o09dybLS9bZx/0SYh8be9lwKvEo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_2b2cb31f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d"
    family = "unknown"
    file_name = "fleetd-arm64"
    file_type = "elf"
    first_seen = "2026-12-19 03:32:49"
  condition:
    hash.sha256(0, filesize) == "2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d"
}
```

### Sample 12: `965f5dda5fceaf79`

| Field | Value |
|---|---|
| SHA-256 | `965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6` |
| Family label | `unknown` |
| File name | `fleetd-mips` |
| File type | `elf` |
| First seen | `2026-12-19 02:50:25` |
| Reporter | `DoberGroup` |
| Tags | `Botnet, elf, golang, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6d36638a492677712720803d6b4b22f` |
| SHA-1 | `492d956577eb82805dbaa263edb437a66f3a39de` |
| SHA-256 | `965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6` |
| SHA3-384 | `d3dc1dff57679209405bc0c588cc05aee7a2dabf974f1d516facd14026ba7c835117371a321c9397e5f0092447e52cb4` |
| TLSH | `T1787628237B68EB0EE514213449B1CA886B791D4942D7A91BB395F308E9F70BC5D6ECF0` |
| TELFHASH | `t1aac092454e494e9a7a901ec61dc8f23725a3fa130938321cff7248c30a1e0a2026de5a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:KXq6G/iKau9J9Jus+Da/Rrp0d8aqU8nGaiMU4kFIC8gzrzFbduvk1/L+5EFu:n1JSxCClbduvyUEFu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_965f5dda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6"
    family = "unknown"
    file_name = "fleetd-mips"
    file_type = "elf"
    first_seen = "2026-12-19 02:50:25"
  condition:
    hash.sha256(0, filesize) == "965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6"
}
```

### Sample 13: `b3942c1e01fe35e8`

| Field | Value |
|---|---|
| SHA-256 | `b3942c1e01fe35e8fbdcb3234a4dd7bc73a55ac7e35f1ae527f4594b6617a999` |
| Family label | `unknown` |
| File name | `fleetd-armv7` |
| File type | `elf` |
| First seen | `2026-12-19 02:49:39` |
| Reporter | `DoberGroup` |
| Tags | `arm, Botnet, elf, golang` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68bd6ff218faf04e67d84d0446651b1f` |
| SHA-1 | `c1bc90d2fde7e5367a23f230275183eeee1de198` |
| SHA-256 | `b3942c1e01fe35e8fbdcb3234a4dd7bc73a55ac7e35f1ae527f4594b6617a999` |
| SHA3-384 | `6b2cc821df6f20cb0ad98c932ad338f37b1e7d9311798c6544aad57c06e34d1584034aa5c26f408a70e9cb3544405d3f` |
| TLSH | `T1D4660797B9D25982C4E83A37A8BD80C433674EF98B8652565D09EE3C3EBF5D90E34314` |
| TELFHASH | `t1f0e0cd057c2c7f9d7beb404c0908015995b53ce852113318af7fb3d70a0393429d9466` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:EMy2fakRwnb65T1P5/kot5TW5TI35XP5EF:EMfakRKbasotEF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_b3942c1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3942c1e01fe35e8fbdcb3234a4dd7bc73a55ac7e35f1ae527f4594b6617a999"
    family = "unknown"
    file_name = "fleetd-armv7"
    file_type = "elf"
    first_seen = "2026-12-19 02:49:39"
  condition:
    hash.sha256(0, filesize) == "b3942c1e01fe35e8fbdcb3234a4dd7bc73a55ac7e35f1ae527f4594b6617a999"
}
```

### Sample 14: `e9a80c08a9985c2f`

| Field | Value |
|---|---|
| SHA-256 | `e9a80c08a9985c2f28097017d33f2463c28af76451c65379096ef414b219484c` |
| Family label | `unknown` |
| File name | `updctl-mips` |
| File type | `elf` |
| First seen | `2026-12-19 02:47:03` |
| Reporter | `DoberGroup` |
| Tags | `elf, golang, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d44b81f8169765391caf1f5c0f54eef2` |
| SHA-1 | `cd1f83f6f75a529527aeccf7c9b558599546ab4c` |
| SHA-256 | `e9a80c08a9985c2f28097017d33f2463c28af76451c65379096ef414b219484c` |
| SHA3-384 | `98519d0c60a5189fdeba5d77c8d4ababf51fe1d9810443cc796ca9c1ed0e20fb241728d15eb0e50f8c203575ab5cd31e` |
| TLSH | `T123761A177B68EB0ED61822304CF1CA9967291C5642E6A527B346F318E5F307C9DAECF4` |
| TELFHASH | `t178c092454e480a8a7d802ec65dccf1272662ea030c38311dff7248c3461e0a205ace5e` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:hXJ2nitezqCOm/RP+Z6UX0C202z9W7p4fNgYlI0ggEd8RXKTdfj2c+usgDW0lJuv:+qa1JA0c+usgDd8xUED` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_e9a80c08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9a80c08a9985c2f28097017d33f2463c28af76451c65379096ef414b219484c"
    family = "unknown"
    file_name = "updctl-mips"
    file_type = "elf"
    first_seen = "2026-12-19 02:47:03"
  condition:
    hash.sha256(0, filesize) == "e9a80c08a9985c2f28097017d33f2463c28af76451c65379096ef414b219484c"
}
```

### Sample 15: `dc7bc9ffd6c92d3d`

| Field | Value |
|---|---|
| SHA-256 | `dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb` |
| Family label | `ConnectWise` |
| File name | `dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb.msi` |
| File type | `msi` |
| First seen | `2026-12-19 02:46:50` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f97a03677bb4553d6c8458e06702326c` |
| SHA-1 | `427931d381f3904172a13621c5981976ac6d3a99` |
| SHA-256 | `dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb` |
| SHA3-384 | `bab801f956e633e1535782320655ffea20682e1dfb7984745205da76d133510b9caaa46f47f52b555c8f55dbeeb34707` |
| TLSH | `T15AA6232027F99129F1FA0639EE3992B529767D10DB23C16F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:sMOo/K6Sdr3tqiCFKpj10PMOo/K6Sdr3t+MOo/K6Sdr3tTMOo/K6Sdr3t:syK6cw1K70PyK6cUyK6cdyK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_015_dc7bc9ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb"
    family = "ConnectWise"
    file_name = "dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb.msi"
    file_type = "msi"
    first_seen = "2026-12-19 02:46:50"
  condition:
    hash.sha256(0, filesize) == "dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb"
}
```

### Sample 16: `bdfab7a35690885d`

| Field | Value |
|---|---|
| SHA-256 | `bdfab7a35690885dbacc242f283971187aa27a87862d0cd12e1fec925738397b` |
| Family label | `unknown` |
| File name | `updctl-armv7` |
| File type | `elf` |
| First seen | `2026-12-19 02:46:06` |
| Reporter | `DoberGroup` |
| Tags | `arm, elf, golang` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d52a41140a035fc11e374ae85715735e` |
| SHA-1 | `1129959e72cc1130a5350fcc609a2e257f80261b` |
| SHA-256 | `bdfab7a35690885dbacc242f283971187aa27a87862d0cd12e1fec925738397b` |
| SHA3-384 | `ba72d1055c29ce69d47d24068f77eaa7b79d7d3cc1d9b675fd178703daf8c67890348280d576588beb48e0dbe09a19a6` |
| TLSH | `T109661797B9925942C4E83A77B8BD80C433630EB99B8652175D09FE3C3EBE1D80E39754` |
| TELFHASH | `t1bce0c24d9d2daba477ea81181164121828e039fca31037489e7e2a1f0e0297172c6852` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:wD9hLO7PQgyKceXRd3T6ycdos287t1K0Q55Eh:wD/OLDyEBitCEh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_bdfab7a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdfab7a35690885dbacc242f283971187aa27a87862d0cd12e1fec925738397b"
    family = "unknown"
    file_name = "updctl-armv7"
    file_type = "elf"
    first_seen = "2026-12-19 02:46:06"
  condition:
    hash.sha256(0, filesize) == "bdfab7a35690885dbacc242f283971187aa27a87862d0cd12e1fec925738397b"
}
```

### Sample 17: `2b6023409fd76c6c`

| Field | Value |
|---|---|
| SHA-256 | `2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff` |
| Family label | `ConnectWise` |
| File name | `2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff.exe` |
| File type | `exe` |
| First seen | `2026-12-19 02:41:02` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d04c4b36d0cfe04192f47805a06c2564` |
| SHA-1 | `914d9231e20a8f5c49ab24046118d592c7f1ef3d` |
| SHA-256 | `2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff` |
| SHA3-384 | `ca03b240a48d172ca43c22de83e706fef7e62368d067f0a106d91dc3e66f0f4f3ef486c56ab51c486c5cb28d34bb77ef` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1F5D61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| SSDEEP | `196608:EmfefP3MOo/K6Sdr3tSiCFKpj106MOo/K6Sdr3t+MOo/K6Sdr3tLMOo/K6Sdr3tg:wyK6ck1K706yK6cUyK6c1yK6c6` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_017_2b602340
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff"
    family = "ConnectWise"
    file_name = "2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:41:02"
  condition:
    hash.sha256(0, filesize) == "2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff"
}
```

### Sample 18: `b98dc50f411af38b`

| Field | Value |
|---|---|
| SHA-256 | `b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595` |
| Family label | `ConnectWise` |
| File name | `b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595.exe` |
| File type | `exe` |
| First seen | `2026-12-19 02:36:03` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64dc0d445078986d93127adb42d5a6ff` |
| SHA-1 | `f416d1de5cc02cf9a20b8f645c84998b11b61cda` |
| SHA-256 | `b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595` |
| SHA3-384 | `0dfcd421cc40cd8159050b731543ee4df5d2ddbd3e058102cfdb25461839eda8778eb5e86fee07f2decfb339d3868f3d` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T18CD61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| SSDEEP | `196608:xmfefPwMOo/K6Sdr3tqiCFKpj10WMOo/K6Sdr3t+MOo/K6Sdr3t/MOo/K6Sdr3tt:ayK6cQ1K70WyK6cUyK6chyK6cP` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_018_b98dc50f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595"
    family = "ConnectWise"
    file_name = "b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:36:03"
  condition:
    hash.sha256(0, filesize) == "b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595"
}
```

### Sample 19: `be0d71e049014b42`

| Field | Value |
|---|---|
| SHA-256 | `be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0` |
| Family label | `Hajime` |
| File name | `be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0` |
| File type | `elf` |
| First seen | `2026-12-19 02:35:29` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d4da0c752709bdb9c8e28b3261667c5` |
| SHA-1 | `752a3c0cd42d349f4eacdf53a7267bb5d64c3c2d` |
| SHA-256 | `be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0` |
| SHA3-384 | `4a68b315a8d03db4ec3060d1891616cb7b21651f602351f2bd32612ca69e2a9ed8d5be8f4a0d3cebc20e4b2952c89e4d` |
| TLSH | `T11DF020F85BC46E57E9F821FDD46D43712702CB55D55BF757D01440580C03064AF5E691` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqa2ZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqXsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_019_be0d71e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0"
    family = "Hajime"
    file_name = "be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0"
    file_type = "elf"
    first_seen = "2026-12-19 02:35:29"
  condition:
    hash.sha256(0, filesize) == "be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0"
}
```

### Sample 20: `055487bc16485ed5`

| Field | Value |
|---|---|
| SHA-256 | `055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7` |
| Family label | `unknown` |
| File name | `055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:28:44` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4445f57e3c8105acf90160cea4ec6b39` |
| SHA-1 | `54fdc051f7b13deadebfaac465f49ff8abd3c313` |
| SHA-256 | `055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7` |
| SHA3-384 | `8acb5193b95a0d15c015babad4f40c149d1e0204ea713b55743c4c0847d428dcb2945f5485813457afe846cde2186bdf` |
| TLSH | `T176E14482BED6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsPLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvig/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_055487bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7"
    family = "unknown"
    file_name = "055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:44"
  condition:
    hash.sha256(0, filesize) == "055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7"
}
```

### Sample 21: `e0f2e33a8aa261ed`

| Field | Value |
|---|---|
| SHA-256 | `e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41` |
| Family label | `Snowlight` |
| File name | `e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:28:39` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f14b94b8ae478ec61cd8300a44f7bb81` |
| SHA-1 | `38706fa8f4a9882c7fad4f8e75f226efa2be4f6d` |
| SHA-256 | `e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41` |
| SHA3-384 | `7e0afd02b0777e603a585ae6e6f22c994355f63f434785c6e1ba392ec0a8961d51766990a641db747d9b1396155db0e9` |
| TLSH | `T1B7E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3IJheuhid5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb4JhA7Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_021_e0f2e33a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41"
    family = "Snowlight"
    file_name = "e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:39"
  condition:
    hash.sha256(0, filesize) == "e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41"
}
```

### Sample 22: `ec9cb239182cd7e6`

| Field | Value |
|---|---|
| SHA-256 | `ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b` |
| Family label | `Snowlight` |
| File name | `ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:28:35` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4f0a89880ee8714041d5fa5773a9ea4b` |
| SHA-1 | `ccb557f524a9227f8a94417ec3822f64aea3bba3` |
| SHA-256 | `ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b` |
| SHA3-384 | `46e56c9fb46e3474c3b9b29dabfd8df78ddd6f5d2bd1f5e66f1ca8c37b7d9ba3d57f2eacfc2efbcba20a8a1b4fa0e701` |
| TLSH | `T15AE17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37JheuhiI5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhAeZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_022_ec9cb239
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b"
    family = "Snowlight"
    file_name = "ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:35"
  condition:
    hash.sha256(0, filesize) == "ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b"
}
```

### Sample 23: `b22f6e164a7877ae`

| Field | Value |
|---|---|
| SHA-256 | `b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4` |
| Family label | `Snowlight` |
| File name | `b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:28:28` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `deebf6904c4841ffafd8e07c8832799a` |
| SHA-1 | `498e496618e49725fc875af0dd85828318d6c2f8` |
| SHA-256 | `b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4` |
| SHA3-384 | `2aedcdb6c45b129ddbda7a03bb34bb4e9637135c0b395ec7cf09a72c7f2f4e741c3ab1540ba199498d65f1d7f811903e` |
| TLSH | `T13F123047A2D0CE3FC8D957384467122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8YmwH+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHVZMWT1Ym3hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_023_b22f6e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4"
    family = "Snowlight"
    file_name = "b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:28"
  condition:
    hash.sha256(0, filesize) == "b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4"
}
```

### Sample 24: `14107ceb203331f1`

| Field | Value |
|---|---|
| SHA-256 | `14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8` |
| Family label | `Snowlight` |
| File name | `14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:27:35` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a2bed4bacc48594d92f613455fc07bb` |
| SHA-1 | `9546de18af5ffd2539f815d8e22e9d60e95f186e` |
| SHA-256 | `14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8` |
| SHA3-384 | `27fd22815055f347558d583edb5855f064fad6a232118f601dccdd050be5c93dc97652bd9e581d91a83ff143669a3d93` |
| TLSH | `T163E16307E2D5CE72D8CD1338479317492139C86EAB83AF03650C1999EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccF31461wz7cSym4S2ofahbpZiQ:fsue7c2JuFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_024_14107ceb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8"
    family = "Snowlight"
    file_name = "14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:27:35"
  condition:
    hash.sha256(0, filesize) == "14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8"
}
```

### Sample 25: `8cab4842c283ade7`

| Field | Value |
|---|---|
| SHA-256 | `8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879` |
| Family label | `CoinMiner` |
| File name | `8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879.exe` |
| File type | `exe` |
| First seen | `2026-12-19 02:27:30` |
| Reporter | `Tuxxin` |
| Tags | `CoinMiner, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f47f8a6b988f30b1a2a484551e006ae4` |
| SHA-1 | `1f752862783e0c056866718a8a8bfb9d6ee24545` |
| SHA-256 | `8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879` |
| SHA3-384 | `29056d09b915d3ff55491ebd57d85bd09d0aeef1ed92eba6f5130f57a069f991f2c1afecaee0d19aa509ff64f3004abd` |
| IMPHASH | `49671238ab887eed7970f2e54a060641` |
| TLSH | `T1B6D312C31775E4E1F63839B03717D2CEC0E2E54ADA651328A7BD93655034BE0E96CE2A` |
| SSDEEP | `3072:GC9oeEttI/B8OA3F5+wZdIfja8BBYmVca:GC9IcB8F3FowZdIfW8BBR` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_025_8cab4842
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879"
    family = "CoinMiner"
    file_name = "8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:27:30"
  condition:
    hash.sha256(0, filesize) == "8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879"
}
```

### Sample 26: `9181ec39741cf669`

| Field | Value |
|---|---|
| SHA-256 | `9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1` |
| Family label | `Mirai` |
| File name | `phantom.arm5` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17f90e87ce7e2f25a811f74f521404f7` |
| SHA-1 | `400ebc18a0e4739b3b263c9b708ef324b62ad13f` |
| SHA-256 | `9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1` |
| SHA3-384 | `9f911334092baaea67931f3eab9b27d720f8db08f88c273e3025bc4674e9960ea2831c00e296a1f2214c791202f3dffa` |
| TLSH | `T151A3E866B4A0C923C5E05B7AFA5F425833329B24C7D73306AD1C5A342EE7B1D0F2B956` |
| TELFHASH | `t1e821d0b08a1756205a99cfec98cd736a512d82154606df33fe2180bc501e4ecf529d4f` |
| SSDEEP | `3072:6G/EkD+c37bIvj7+fks41SxpQCYZiIyk+hO76M:6GMkbCv+M31MpZIAO76M` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_9181ec39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1"
    family = "Mirai"
    file_name = "phantom.arm5"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:25"
  condition:
    hash.sha256(0, filesize) == "9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1"
}
```

### Sample 27: `855ff47e9c1256e2`

| Field | Value |
|---|---|
| SHA-256 | `855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3` |
| Family label | `Mirai` |
| File name | `phantom.arm` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a33c76eb628a5ea3c6a31b0e48e07c6` |
| SHA-1 | `61bf48e4b8d5bb1c34e851bafcb8f88cb3753329` |
| SHA-256 | `855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3` |
| SHA3-384 | `691c3d6f27fa92e745524b88e088b32ad024378262454a452cfd9fddb844639ad73d03cb079ca8c0debdfe4e70eef357` |
| TLSH | `T180A3F7A5B860CA13C5E01B7AFA5F525833329B24D7D73302AD1C5A346FE7B1D0E2B546` |
| TELFHASH | `t1e821d0b08a1756205a99cfec98cd736a512d82154606df33fe2180bc501e4ecf529d4f` |
| SSDEEP | `3072:igePK2e9IAK2amy8ncwJSVwxyo4klQkkBdtkqMI:igyK2e9e+ZcwoVgZQT7MI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_855ff47e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3"
    family = "Mirai"
    file_name = "phantom.arm"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:23"
  condition:
    hash.sha256(0, filesize) == "855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3"
}
```

### Sample 28: `62cf5b3431cef1d1`

| Field | Value |
|---|---|
| SHA-256 | `62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0` |
| Family label | `Mirai` |
| File name | `phantom.ppc` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4ed9ac17d4d421a9cdda228d32945ea` |
| SHA-1 | `9727a46b008d563cf0003f6b23605dd0820cbdb8` |
| SHA-256 | `62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0` |
| SHA3-384 | `d081fa8545d80886b8b98bd1754013a827d37f016d026305afe3b8df22adea52810f9d1ca577edd083ba5ecd3495703a` |
| TLSH | `T121F38D21BB289953C1974D704DFF037793B0988241BBE2099E09BF551332B769E8BF99` |
| TELFHASH | `t19021d0b08a2756205a99cfec98cd736a512c82154606df33ee2180bc501e4ecf129d4f` |
| SSDEEP | `1536:Dixr1sFdac7WDpKgHATaltLDWPOuPob1tQ3ifpk0AyD1ybTmdDnZCZ1p56PO7g/T:DA10nKCWJfppAyJybenZCZzYZV5ptqMD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_62cf5b34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0"
    family = "Mirai"
    file_name = "phantom.ppc"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:20"
  condition:
    hash.sha256(0, filesize) == "62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0"
}
```

### Sample 29: `cb4d303bfdc13019`

| Field | Value |
|---|---|
| SHA-256 | `cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86` |
| Family label | `Mirai` |
| File name | `phantom.sh4` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a5733919433bb3d195db1f7c22fc0de3` |
| SHA-1 | `10a29dc92375e27962a8ba2eea7bd5898f4232a6` |
| SHA-256 | `cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86` |
| SHA3-384 | `ecdaee8964c2e11cbeadd20ae97a742353ea96663e00e698bed6f29f179444da536063517d4e1bbb2bf0e5ddd5ad2411` |
| TLSH | `T1FF938E22F6E4DDEBC9644B7A0467C5340263EC9107935252F45EF3BC4A737067D9E262` |
| TELFHASH | `t1e821d0b08a1756205a99cfec98cd736a512d82154606df33fe2180bc501e4ecf529d4f` |
| SSDEEP | `1536:NMZn7FWhgJM+cIS8XWrQvlU3UDPNXst2RIGjcg/fGVxx/pYlifM7:eNxM+cIS8Grb3AKt+5WVTmi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_cb4d303b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86"
    family = "Mirai"
    file_name = "phantom.sh4"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:18"
  condition:
    hash.sha256(0, filesize) == "cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86"
}
```

### Sample 30: `8feefe4687d5232b`

| Field | Value |
|---|---|
| SHA-256 | `8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6` |
| Family label | `Mirai` |
| File name | `phantom.mips` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34e0c2c1d5068564e6118d9aa32f79bb` |
| SHA-1 | `42d95e5b6f6ad2477736cfbecdac783993fbc217` |
| SHA-256 | `8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6` |
| SHA3-384 | `63803e483a4ad6d53817b8633438e017052e03fa5a8172877e263ef295bf5036188a5bcce634cf5d673eb9269b5dc9bb` |
| TLSH | `T169D32A1B7B218F51C368C6304BB7876666B5268217E1854BE32DEF103B2535C6C2FFA9` |
| TELFHASH | `t19021d0b08a2756205a99cfec98cd736a512c82154606df33ee2180bc501e4ecf129d4f` |
| SSDEEP | `1536:OtukdXXBnaWJ7b5hSJU2g48j5iRgAwEua1X7sIpm8/kVEX457chvLve2HoHoJbHh:g9DSyKJn5WKhvLveIlLxGCRdumFRIi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_8feefe46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6"
    family = "Mirai"
    file_name = "phantom.mips"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:16"
  condition:
    hash.sha256(0, filesize) == "8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6"
}
```

### Sample 31: `cebedf87d04eb019`

| Field | Value |
|---|---|
| SHA-256 | `cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e` |
| Family label | `Mirai` |
| File name | `phantom.mpsl` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7177a6140edd332b8d21ed637601dadf` |
| SHA-1 | `f60e2b7c9ef69cfb953d6a33e802560ccb0fdea8` |
| SHA-256 | `cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e` |
| SHA3-384 | `209629aa86668bd10bee56fb75d8cae82b61fc27338db482b32cc0437fa13d801c073dde8e18c6c939a710ce425956e5` |
| TLSH | `T179D35B49AEB51BEBC0AECB30865F03261BEE989F12F2A3365638CD54355F70459E3C58` |
| TELFHASH | `t19021d0b08a2756205a99cfec98cd736a512c82154606df33ee2180bc501e4ecf129d4f` |
| SSDEEP | `1536:eb8CEcDVyvb14OFr1C/h0khaRglkheieSlHaiYFXMgBAvK+5n7YxqIf2TDeKmwC6:lvcDA2nhaRgllaEFh3wn7k8m2C` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_cebedf87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e"
    family = "Mirai"
    file_name = "phantom.mpsl"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:13"
  condition:
    hash.sha256(0, filesize) == "cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e"
}
```

### Sample 32: `fc1020bdf94bdd4b`

| Field | Value |
|---|---|
| SHA-256 | `fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e` |
| Family label | `Mirai` |
| File name | `phantom.x86` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a111193410568c5833dde772a842a838` |
| SHA-1 | `0dfd6dce45b21c4ffde1ef99b209e26a6bce3746` |
| SHA-256 | `fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e` |
| SHA3-384 | `e3d9e56149c777fea67d270aa24253e7e48b3b147b99455253eb6958a717ab7f1f78fc9627496d241b706b02358a67ce` |
| TLSH | `T167B36C8CF2C3D8F9E88382B0C57793A60575E526512EF7C6EF8D37127822349AD4A21D` |
| TELFHASH | `t19021d0b08a2756205a99cfec98cd736a512c82154606df33ee2180bc501e4ecf129d4f` |
| SSDEEP | `1536:zHOKCDkIlyGXwZoE9UOVGiXzIgUtRcA18V1rqpZ+GhemmXfhSUM6qELC7/:zH418GXW/XFzIgwd1i1epJemM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_032_fc1020bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e"
    family = "Mirai"
    file_name = "phantom.x86"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:11"
  condition:
    hash.sha256(0, filesize) == "fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e"
}
```

### Sample 33: `6a43b0465ccbb5ad`

| Field | Value |
|---|---|
| SHA-256 | `6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817` |
| Family label | `Mirai` |
| File name | `phantom.arm64` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f85db1d86a306434171e1a926365a6b` |
| SHA-1 | `3f507f9ec500388c08b76e9267f0877f8d4c8586` |
| SHA-256 | `6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817` |
| SHA3-384 | `ce1c38f836b15467d1a2ba285c2bcb6e3d00ddbad2803528a9ea7f6f048b9b1005c7ea42c45b092d4e70856b605a853c` |
| TLSH | `T161A37D9BEE1F2C97C1D2C779AD8B8FB03123F879170743312E05525DA89CB9C4EA5185` |
| TELFHASH | `t15321d0b08a27a6245a99cfec98cd736e512c82154607df33ee2180bc502e4ecf529d4f` |
| SSDEEP | `1536:vXCr3RSHjYv3WtLxNxCB+q0zA6eyzEoaJ6bzjhGlwqGMDkXjYY:vKhSHEiCoq0zAQzc6b3h8I5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_6a43b046
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817"
    family = "Mirai"
    file_name = "phantom.arm64"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:08"
  condition:
    hash.sha256(0, filesize) == "6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817"
}
```

### Sample 34: `b5beb70982e4093c`

| Field | Value |
|---|---|
| SHA-256 | `b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4` |
| Family label | `Mirai` |
| File name | `phantom.x86_64` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f4fbf776a902084cfcecb93ffda88864` |
| SHA-1 | `ebd9d57c1822304ee87f4cc87bfaf131899764d4` |
| SHA-256 | `b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4` |
| SHA3-384 | `c8554f0e1d9b2aeaa60a6605ce91e275226014c837a83281d7883e47c396b60497b670ac7ac4e348283e11c0c1b4169d` |
| TLSH | `T1E7933A0775919CFDC847C039966FE126D523BC7D0224AA6B7BC8BB352E27E205F0974A` |
| TELFHASH | `t15321d0b08a27a6245a99cfec98cd736e512c82154607df33ee2180bc502e4ecf529d4f` |
| SSDEEP | `1536:G8CCIKWFhZli625k+agSaRLmbFK6sW8SJcNgUWhebGd:GwGFbli+g+5K5f/R` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_b5beb709
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4"
    family = "Mirai"
    file_name = "phantom.x86_64"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:06"
  condition:
    hash.sha256(0, filesize) == "b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4"
}
```

### Sample 35: `fce983ecc7f661f6`

| Field | Value |
|---|---|
| SHA-256 | `fce983ecc7f661f64b441ff0d5e6481d8263361e0a2f24597c7d4707de12393b` |
| Family label | `Mirai` |
| File name | `phantom.arm6` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87448108077e5556f4818034045332eb` |
| SHA-1 | `a57bef0bfd09d7f451a4f65980582f68c85c7370` |
| SHA-256 | `fce983ecc7f661f64b441ff0d5e6481d8263361e0a2f24597c7d4707de12393b` |
| SHA3-384 | `500fdce4fae3d1ff40c610eaf3ae3d3326ec41c14fd590b3c861bb2aa1347857ba596d44bfdc78e672f78b99c19f9cd8` |
| TLSH | `T13DA3F661B8A0CE63C5E4577ABA4F025C33329768C3D73307AD186A382ED7A5D4E2B546` |
| TELFHASH | `t1e821d0b08a1756205a99cfec98cd736a512d82154606df33fe2180bc501e4ecf529d4f` |
| SSDEEP | `3072:fcAOBZomWO/+EAjCVrtFyOoM9l8wxfIukcIALtu:fcAOBZomWO/1rtFMM9NIDALtu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_fce983ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fce983ecc7f661f64b441ff0d5e6481d8263361e0a2f24597c7d4707de12393b"
    family = "Mirai"
    file_name = "phantom.arm6"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:03"
  condition:
    hash.sha256(0, filesize) == "fce983ecc7f661f64b441ff0d5e6481d8263361e0a2f24597c7d4707de12393b"
}
```

### Sample 36: `2654d227ad3ee267`

| Field | Value |
|---|---|
| SHA-256 | `2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4` |
| Family label | `Snowlight` |
| File name | `2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:26:00` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68175b6eb9eba7286bbdc9d2d37ccb0d` |
| SHA-1 | `9ef7668c2093851367a49f4c14e0ba24fff5d2b9` |
| SHA-256 | `2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4` |
| SHA3-384 | `76bfc36185f5cf202a93c30b6b7e19cca4c7337174b98d59327176b1fd85732d6c2fd93bccd0bb46c8b8065f8a66245b` |
| TLSH | `T145E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37JheuhiR15Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhA9Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_036_2654d227
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4"
    family = "Snowlight"
    file_name = "2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:00"
  condition:
    hash.sha256(0, filesize) == "2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4"
}
```

### Sample 37: `1ee6b570bb8ca84f`

| Field | Value |
|---|---|
| SHA-256 | `1ee6b570bb8ca84f27ce09a2efe908280745d41c1f1e32ff72164142ad5d5858` |
| Family label | `unknown` |
| File name | `1ee6b570bb8ca84f.bin` |
| File type | `exe` |
| First seen | `2026-12-19 02:25:16` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4279a07cc29d7767264f6bacfd12992a` |
| SHA-1 | `9f4b56389abaf53fdf7c4dd8d7ac1ec3605b4700` |
| SHA-256 | `1ee6b570bb8ca84f27ce09a2efe908280745d41c1f1e32ff72164142ad5d5858` |
| SHA3-384 | `26705be547a0c8fd45724c0322d26285883ca92dbf2324ac3a2d5f8930b0a335da988377357c88867d1dfa44eca8ffbc` |
| IMPHASH | `07640a5aab542912d3987fba8a4e719f` |
| TLSH | `T167E38D1776E355BCC13BDB74C5E656B28A31B4620930AC7E1A94CB312E22D10EF2DF69` |
| SSDEEP | `3072:5c448ql3nh1t/nPM2Mr/tj1pThovNa7h6psatA4lt0/psWSfzf5c5w+mNxZywV:5T4r3nt/76lj1piNh2uFWSfzfi5+Nxt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_1ee6b570
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ee6b570bb8ca84f27ce09a2efe908280745d41c1f1e32ff72164142ad5d5858"
    family = "unknown"
    file_name = "1ee6b570bb8ca84f.bin"
    file_type = "exe"
    first_seen = "2026-12-19 02:25:16"
  condition:
    hash.sha256(0, filesize) == "1ee6b570bb8ca84f27ce09a2efe908280745d41c1f1e32ff72164142ad5d5858"
}
```

### Sample 38: `ae0f723623d7e104`

| Field | Value |
|---|---|
| SHA-256 | `ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823` |
| Family label | `unknown` |
| File name | `ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:22:35` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2ecb3db3eb1aa31f23c0326e12bbfa4` |
| SHA-1 | `2d542a83b979f76ebae915b56a0929d971095a12` |
| SHA-256 | `ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823` |
| SHA3-384 | `e24d626e19cac7fa65b364c4377448a6fe1b0d212bf60556dde53d41948fae56a410387abd58fa03a76fce9a1cd57006` |
| TLSH | `T176E13482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AECAD76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScs5Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvkg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_ae0f7236
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823"
    family = "unknown"
    file_name = "ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:22:35"
  condition:
    hash.sha256(0, filesize) == "ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823"
}
```

### Sample 39: `fbc627aff0ab0266`

| Field | Value |
|---|---|
| SHA-256 | `fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3` |
| Family label | `unknown` |
| File name | `fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:22:29` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7ead055a7faa9197c02ad6a3948cf9e0` |
| SHA-1 | `4b6a70843042b9c0f79ef6eacc224aaec82ebdc9` |
| SHA-256 | `fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3` |
| SHA3-384 | `1e568db98c8d0149a68647ce6f8fcc173dd3b2131161f0403423203cf70781e3dc9d44b5d80154c988c52395e4b88974` |
| TLSH | `T136E144827DD6CE3BCCA9627A1673C6203372C951AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScslLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvQg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_fbc627af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3"
    family = "unknown"
    file_name = "fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:22:29"
  condition:
    hash.sha256(0, filesize) == "fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3"
}
```

### Sample 40: `ad711fe3fc23c39e`

| Field | Value |
|---|---|
| SHA-256 | `ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac` |
| Family label | `Snowlight` |
| File name | `ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:22:25` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c0af90d86d61520e6730b6855adf4f7` |
| SHA-1 | `6843fda03f84c6c7532ecddf444f9e38b43044be` |
| SHA-256 | `ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac` |
| SHA3-384 | `2eee6b36140147ff922a047067414d3525dfbe107e0dbb7a0c8c3c7a0b22a545ac9130067f4fe1e14053b8e9ee7b163c` |
| TLSH | `T125123F47A2D0CE3FC8D953384467122472B794BEDF629713064825B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8Ymye+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHVZMWT1YmkhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_040_ad711fe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac"
    family = "Snowlight"
    file_name = "ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:22:25"
  condition:
    hash.sha256(0, filesize) == "ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac"
}
```

### Sample 41: `c2218246ccb70f8f`

| Field | Value |
|---|---|
| SHA-256 | `c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b` |
| Family label | `Snowlight` |
| File name | `c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:21:17` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d713046124ca3e370fe8d25b7460eb9b` |
| SHA-1 | `70b40b9105da027acbf57e6d1778785dff6ace0d` |
| SHA-256 | `c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b` |
| SHA3-384 | `103102089c92179150365fbf8dee71336796fa367292508c82e7eadbe3d3793a55b151d50c5f56802966eecf3562ceeb` |
| TLSH | `T1E5E16117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37JheuhiS5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhAMZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_041_c2218246
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b"
    family = "Snowlight"
    file_name = "c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:17"
  condition:
    hash.sha256(0, filesize) == "c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b"
}
```

### Sample 42: `a90221a9227031aa`

| Field | Value |
|---|---|
| SHA-256 | `a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d` |
| Family label | `Snowlight` |
| File name | `a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:21:12` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1a4a618029201cfbfc8aeec4409e12a2` |
| SHA-1 | `5c884be58989bc7d0945a4dc63216ccce733f5d0` |
| SHA-256 | `a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d` |
| SHA3-384 | `aa246ccc424a6624c739f213333939039ad9e221451fc9e20258a5f7ae55a81611d7f8b2fa73a56427a2a27b9498a383` |
| TLSH | `T139E17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3IJheuhig5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbYJhA2Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_042_a90221a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d"
    family = "Snowlight"
    file_name = "a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:12"
  condition:
    hash.sha256(0, filesize) == "a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d"
}
```

### Sample 43: `f65cad75a79262a1`

| Field | Value |
|---|---|
| SHA-256 | `f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40` |
| Family label | `Snowlight` |
| File name | `f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:21:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d575aca101075f02aa631748eb639b7` |
| SHA-1 | `ebb998de28c38c70eb769605f85fc2146c1113fa` |
| SHA-256 | `f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40` |
| SHA3-384 | `fa726c6a3552c96045f51ba8a5a83e3e0be24f8df5cbc80c20bdfd39ff6c148acca101ae11e3a4bd5d664bd7dfc7ef58` |
| TLSH | `T18B122F47A2D0CE3FC8D953384467122472B794BADF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8Yms+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHVZMWT1YmthrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_043_f65cad75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40"
    family = "Snowlight"
    file_name = "f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:08"
  condition:
    hash.sha256(0, filesize) == "f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40"
}
```

### Sample 44: `82b58a0fe0b60949`

| Field | Value |
|---|---|
| SHA-256 | `82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7` |
| Family label | `Snowlight` |
| File name | `82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:21:03` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71ecc1bc0da0ab37837b3388bb9aa523` |
| SHA-1 | `a5cca6c4eac9d5fc3a500fc1baa1f8bd987c44eb` |
| SHA-256 | `82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7` |
| SHA3-384 | `f530b30dccee9938712a5249d539fa63a350efd0ae894f4383af3c0a5bfbfe68576fffa92334e30bcf45fe9f8c68fb4d` |
| TLSH | `T1A2E17217E2E2CD32D8D4177E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3yJheuhiI5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbiJhAeZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_044_82b58a0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7"
    family = "Snowlight"
    file_name = "82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:03"
  condition:
    hash.sha256(0, filesize) == "82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7"
}
```

### Sample 45: `b70745d46b43d1c4`

| Field | Value |
|---|---|
| SHA-256 | `b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23` |
| Family label | `Mirai` |
| File name | `b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:20:59` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c0b9186c3e9d2ee17626915a9997181` |
| SHA-1 | `5bed196d8a777fdda39baef183e08e3e8d2e0b8d` |
| SHA-256 | `b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23` |
| SHA3-384 | `fdc93005a7a832464778cdd6d3ff24ae3b6ef6fc335341dee4fd1396bce10edaec85e271723bffda68fb7083ff42154b` |
| TLSH | `T14E125147A2D1CE7FC8E813384467122472BBD47ADFA29713050C65B66E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5ntXlTTej6TNJ9V/Nddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WThLTTfTpVLdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_b70745d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23"
    family = "Mirai"
    file_name = "b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:20:59"
  condition:
    hash.sha256(0, filesize) == "b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23"
}
```

### Sample 46: `2c0293570694bd69`

| Field | Value |
|---|---|
| SHA-256 | `2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6` |
| Family label | `unknown` |
| File name | `2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:16:00` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb4173ca5252064c402a6070f40aaf55` |
| SHA-1 | `f38ce240d75e11c7427dce7166c869da5d098905` |
| SHA-256 | `2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6` |
| SHA3-384 | `07dc755dbe6ee461aa6041625064e3d33819594c345ee2521d31ea174f4100aab0617f2cfdf7ea1dbc2830f12ad9b850` |
| TLSH | `T1C5F14256BAEBCD73CCAD233A07678714337588D2AB42AB13610C08752D835ECAD77AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8DtmWC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/7C4OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_2c029357
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6"
    family = "unknown"
    file_name = "2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:16:00"
  condition:
    hash.sha256(0, filesize) == "2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6"
}
```

### Sample 47: `055977a6c9989213`

| Field | Value |
|---|---|
| SHA-256 | `055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1` |
| Family label | `unknown` |
| File name | `055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:13:25` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4f664855719e68dbe431c570adf1efc` |
| SHA-1 | `02c1a2e5d3d3c3447703ea233188e1228bff25cb` |
| SHA-256 | `055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1` |
| SHA3-384 | `a5882ad32a7c0f110010e5caefd19e7868b577827cf2316ccd8b06a657f3796a58c578feac7709a8aab033c95254d664` |
| TLSH | `T130E13482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsCLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvng/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_055977a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1"
    family = "unknown"
    file_name = "055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:13:25"
  condition:
    hash.sha256(0, filesize) == "055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1"
}
```

### Sample 48: `5a54e21989a6eaba`

| Field | Value |
|---|---|
| SHA-256 | `5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed` |
| Family label | `Snowlight` |
| File name | `5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:12:33` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9ad077e8d0574ba73ca34e0347a340eb` |
| SHA-1 | `769b242e1214fdcd49a472b3e664a5dbae978562` |
| SHA-256 | `5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed` |
| SHA3-384 | `97c2e383ec909e43287bc37f73d1bd5960cf28f578d5122974ff5c609cad25136c11b114fcc3f831d63c435795bf53f2` |
| TLSH | `T1D6E17117E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37Jheuhir5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhAdZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_048_5a54e219
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed"
    family = "Snowlight"
    file_name = "5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:12:33"
  condition:
    hash.sha256(0, filesize) == "5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed"
}
```

### Sample 49: `4f77a080e6159296`

| Field | Value |
|---|---|
| SHA-256 | `4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7` |
| Family label | `Snowlight` |
| File name | `4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:12:27` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b60ac1a8144b9cbe8ed1fea27990136` |
| SHA-1 | `293ebe39d94c98acbc699d45c65be4abf2e43813` |
| SHA-256 | `4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7` |
| SHA3-384 | `4d333bf7a5afe06cb38dc66562510d59a5a6b803a548794a273f18e7bcd92b8f7ce80a293c70c303c5e25a425806ec58` |
| TLSH | `T1DBE17217E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw37Jheuhi35Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbrJhAJZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_049_4f77a080
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7"
    family = "Snowlight"
    file_name = "4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:12:27"
  condition:
    hash.sha256(0, filesize) == "4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7"
}
```

### Sample 50: `f9f438a2a833f14f`

| Field | Value |
|---|---|
| SHA-256 | `f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603` |
| Family label | `unknown` |
| File name | `f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603.exe` |
| File type | `exe` |
| First seen | `2026-12-19 02:12:22` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a26f4f6e947a699bab17fff83faca7bf` |
| SHA-1 | `93d105521e9e4875268b29a19cbbeea9aa83e3ea` |
| SHA-256 | `f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603` |
| SHA3-384 | `98c459c8a0d77ba1d5107c3490905767f92ce00a59e940df117c256953c46618a2edcd79c23fe50678a8275345f3bf90` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T153653322A7673A23D4BFDF34242462E9DAF693599012D29F9230A354F4943C21B2F7D6` |
| SSDEEP | `24576:QIJEnZLiwfEJleFwcOMkMweKfaL4j8oOZFtkCT+5eoKND3sr4U7i1sL8l4UIi1sf:QImFiwcJkNbw1jetFyAoK13sUt1a8qMi` |
| ICON-DHASH | `cce8a8b0f0c8c8c4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_f9f438a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603"
    family = "unknown"
    file_name = "f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:12:22"
  condition:
    hash.sha256(0, filesize) == "f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603"
}
```

### Sample 51: `254f11154ea9c850`

| Field | Value |
|---|---|
| SHA-256 | `254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c` |
| Family label | `unknown` |
| File name | `254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:37` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `433366f01824cc73075c6ea78ae72f7a` |
| SHA-1 | `591bcf0c9960701fdf14c941e26c093d2c41096e` |
| SHA-256 | `254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c` |
| SHA3-384 | `4d9dce6b80ec703c6a7be2366a07365d8ad1bdfd88bf7f0bd74cbd240362af4980723ef0d432151278ce0d11262b4a52` |
| TLSH | `T168E13382B9D6CE3BCCA9627A1673C6203372C951AB439B17210C48753DC3AEC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScseLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvzg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_254f1115
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c"
    family = "unknown"
    file_name = "254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:37"
  condition:
    hash.sha256(0, filesize) == "254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c"
}
```

### Sample 52: `7f3209615eadbd23`

| Field | Value |
|---|---|
| SHA-256 | `7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07` |
| Family label | `unknown` |
| File name | `7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:33` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e84c539af78aa0f45561f31771b9ca0` |
| SHA-1 | `3a2ab949bb868f6b5e22b5f82a4e7d7453fe3d67` |
| SHA-256 | `7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07` |
| SHA3-384 | `1da45002b506e67bbdecb04c67f6bea8d1727a689d0089279ee5ac385a265b52fca98358b4120416437d0c79465865b1` |
| TLSH | `T1BFE14482BED6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsQLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvdg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_7f320961
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07"
    family = "unknown"
    file_name = "7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:33"
  condition:
    hash.sha256(0, filesize) == "7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07"
}
```

### Sample 53: `a12f5c68032dffa8`

| Field | Value |
|---|---|
| SHA-256 | `a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05` |
| Family label | `unknown` |
| File name | `a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:29` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a8fb136c1fb8d35b48bb5f6d47bf2a0` |
| SHA-1 | `ed24504d0d0295622fa4c0cb124a77f8504ba36b` |
| SHA-256 | `a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05` |
| SHA3-384 | `0451eb9781e3d86c8a73ab92c8085cc417853e9303e87d6e1bc086081c84a0e2ca80b920fd47ce647c9c66fc0ef1cc2b` |
| TLSH | `T164F068F80B849E13D9B820BDC46903602702C700D41BF753D00444180C03068AF5E680` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqLkAZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqQAsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_a12f5c68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05"
    family = "unknown"
    file_name = "a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:29"
  condition:
    hash.sha256(0, filesize) == "a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05"
}
```

### Sample 54: `95046310d0735b6a`

| Field | Value |
|---|---|
| SHA-256 | `95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f` |
| Family label | `Snowlight` |
| File name | `95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:28` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87e698c616519aaf849ebd03de875078` |
| SHA-1 | `a26c5ddf051a4504cb7fdc8f940fdd68726dcfdc` |
| SHA-256 | `95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f` |
| SHA3-384 | `b9003d8f36da9d191aeb485a42a9ddad302f250dd034771c0164f18f43d2533d99f360d20e48bd60da21d1ecd9686036` |
| TLSH | `T1FDE16017E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw36Jheuhix5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbKJhAPZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_054_95046310
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f"
    family = "Snowlight"
    file_name = "95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:28"
  condition:
    hash.sha256(0, filesize) == "95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f"
}
```

### Sample 55: `5f2aeb1f39bd6f7c`

| Field | Value |
|---|---|
| SHA-256 | `5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1` |
| Family label | `Snowlight` |
| File name | `5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:24` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64b41f3d2dd3ecc27f95157b1da32fc8` |
| SHA-1 | `a5fc1476b917177405a32aea85e71d3eb0f95a7f` |
| SHA-256 | `5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1` |
| SHA3-384 | `43ebb489095caf20b2988252189dc7f9afc57d21225d6d6cd940844e77465f3e666a5985f5890f8706511443046213fc` |
| TLSH | `T1E9E18217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3UJheuhibb5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbkJhApZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_055_5f2aeb1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1"
    family = "Snowlight"
    file_name = "5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:24"
  condition:
    hash.sha256(0, filesize) == "5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1"
}
```

### Sample 56: `4b54e5861026719b`

| Field | Value |
|---|---|
| SHA-256 | `4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a` |
| Family label | `Snowlight` |
| File name | `4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:19` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3029ae22be1eb459c41b34cfaf634712` |
| SHA-1 | `2ac8d14b9917808c6bc58f0661565fa0e916de2f` |
| SHA-256 | `4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a` |
| SHA3-384 | `260fee925781e0e5d9a4bc607c3f05ee2d905f197ff9bd42d3ac5bce0999c5fe4cdfe0e18734c115095300bb703e813d` |
| TLSH | `T1C7123047A2D0CE3FC8E953384467122472B394BEDF629713064815B63F423E81E2EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS66H5ML09V1J9G8YmV+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHVZMWT1YmIhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_056_4b54e586
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a"
    family = "Snowlight"
    file_name = "4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:19"
  condition:
    hash.sha256(0, filesize) == "4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a"
}
```

### Sample 57: `d772b88b216ec851`

| Field | Value |
|---|---|
| SHA-256 | `d772b88b216ec851e64b10abf310c7705d234b73c466510d8645b76da024c604` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 02:08:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `769474ec93df0027e3bfc322454af2ef` |
| SHA-1 | `294fd405303c4166f98fe06fa98b574fe4e69f7b` |
| SHA-256 | `d772b88b216ec851e64b10abf310c7705d234b73c466510d8645b76da024c604` |
| SHA3-384 | `c5872eace603bfae0e188a461b4da4df5b0ab0d0865909e6405f0ec7bd74d7ca8fbf1c48b57e809d96ea979364f6fdd4` |
| TLSH | `T1CF556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSE:SDjxB4m5n8XlaPWi+d+a4TjxQP4u` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_057_d772b88b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d772b88b216ec851e64b10abf310c7705d234b73c466510d8645b76da024c604"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:03"
  condition:
    hash.sha256(0, filesize) == "d772b88b216ec851e64b10abf310c7705d234b73c466510d8645b76da024c604"
}
```

### Sample 58: `1d1ca98b456e1d24`

| Field | Value |
|---|---|
| SHA-256 | `1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427` |
| Family label | `Snowlight` |
| File name | `1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:07:27` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddfeb3f116fb2c3e5ea9fab9c25b2b86` |
| SHA-1 | `26e2a5a9bb246a2af1153bc57f4ca0f82eda442c` |
| SHA-256 | `1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427` |
| SHA3-384 | `2aeb7e6f41a0f83d4a373d11a8a8387655d822b6c135c7a4385e09a7f78ad8b0d264b76dc4bd0a9d3bc2d3697e64699a` |
| TLSH | `T1D8E17217E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw36JheuhilD5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbKJhAbZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_058_1d1ca98b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427"
    family = "Snowlight"
    file_name = "1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:07:27"
  condition:
    hash.sha256(0, filesize) == "1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427"
}
```

### Sample 59: `454bf7f117db95b1`

| Field | Value |
|---|---|
| SHA-256 | `454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa` |
| Family label | `njrat` |
| File name | `454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa.exe` |
| File type | `exe` |
| First seen | `2026-12-19 02:07:18` |
| Reporter | `Tuxxin` |
| Tags | `exe, njrat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff4f8731986eb0b36e0925b05152ff9d` |
| SHA-1 | `f37a973f7841bb5c24a52b54df7667ab60710311` |
| SHA-256 | `454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa` |
| SHA3-384 | `41c02d977f270940d5788efcc2cd2faf63a6b9b620f877e2fa9fc9eea3341ec35d34e2868756012d282b5c4b6848548a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1A403294D7BE18168C5FD167B05B2D41207BAE04F6E23DA1E8EE164EA37636C18B50AF1` |
| SSDEEP | `384:bLnaCiMmB63fbw6ZfrZUy8fCiHVugmB+xRrAF+rMRTyN/0L+EcoinblneHQM3epp:X60DwODZX8fCiEd+/rM+rMRa8Nuxnt` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_059_454bf7f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa"
    family = "njrat"
    file_name = "454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:07:18"
  condition:
    hash.sha256(0, filesize) == "454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa"
}
```

### Sample 60: `da1820337b1268d2`

| Field | Value |
|---|---|
| SHA-256 | `da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf` |
| Family label | `Snowlight` |
| File name | `da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:06:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `90d28de8f337bc6b94b74fa32e19ac41` |
| SHA-1 | `02a89a7eb4f4d34eb9697196f6ade8a9d97ff408` |
| SHA-256 | `da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf` |
| SHA3-384 | `3c9745ae2ed8acbbe4241caf084efe8c85e79b66cba3a5879e24bdd668aa88c1c82c8dfba1d9907e21a86b291e6ec377` |
| TLSH | `T152E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3GJheuhiQ5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb2JhAmZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_060_da182033
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf"
    family = "Snowlight"
    file_name = "da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:06:08"
  condition:
    hash.sha256(0, filesize) == "da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf"
}
```

### Sample 61: `fce1446999d2f677`

| Field | Value |
|---|---|
| SHA-256 | `fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b` |
| Family label | `Snowlight` |
| File name | `fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:06:03` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f02315e00fc30eac65fc7382f5ac12de` |
| SHA-1 | `70daeb56ba57c870eb6cf6143dfad9b198262c2a` |
| SHA-256 | `fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b` |
| SHA3-384 | `cb376a03e412ecc5c1be53241294615233d60af02169965c8306382413234566b410e526b547370c3fd21630783af868` |
| TLSH | `T196E17117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3PJheuhiZ5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb/JhA3Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_061_fce14469
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b"
    family = "Snowlight"
    file_name = "fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:06:03"
  condition:
    hash.sha256(0, filesize) == "fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b"
}
```

### Sample 62: `da7602a64426a43c`

| Field | Value |
|---|---|
| SHA-256 | `da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775` |
| Family label | `Snowlight` |
| File name | `da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775.elf` |
| File type | `elf` |
| First seen | `2026-12-19 02:05:59` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4fb6e2b1319aadd71727c21160c729e7` |
| SHA-1 | `9737e0673d4b45343d49f0ee706a3840999b2fe9` |
| SHA-256 | `da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775` |
| SHA3-384 | `903b55c1163127e7c7879613b4824fb6bdccb4f7829c46f11658c5d3c3d2d11c79ec60ba39a05d29ea381edb0fbadbbe` |
| TLSH | `T1F0123047A2D0CE3FC8D957384867122472B794BEDF629713064815B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6oH5ML09V1J9G8YmR+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHfZMWT1Ym8hrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_062_da7602a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775"
    family = "Snowlight"
    file_name = "da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:05:59"
  condition:
    hash.sha256(0, filesize) == "da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775"
}
```

### Sample 63: `d7758d1629ca1694`

| Field | Value |
|---|---|
| SHA-256 | `d7758d1629ca16941cbafc147dcc880a478ba40172fc48b05b4071f7a582be52` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 02:04:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83c51594d0740f1b9a2e125a91dab9aa` |
| SHA-1 | `6b33fb38ad7999755f3770cf072d4dde42221881` |
| SHA-256 | `d7758d1629ca16941cbafc147dcc880a478ba40172fc48b05b4071f7a582be52` |
| SHA3-384 | `f5aa2f2137bad467dd077703e77ba891db5313c5c95ac2a6d84818bd77c88fd460185105d662e8a17a09e3d63ef1e253` |
| TLSH | `T147556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSi:SDjxB4m5n8XlaPWi+d+a4TjxQP4I` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_063_d7758d16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7758d1629ca16941cbafc147dcc880a478ba40172fc48b05b4071f7a582be52"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 02:04:04"
  condition:
    hash.sha256(0, filesize) == "d7758d1629ca16941cbafc147dcc880a478ba40172fc48b05b4071f7a582be52"
}
```

### Sample 64: `161aafd52fbe5db4`

| Field | Value |
|---|---|
| SHA-256 | `161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e` |
| Family label | `WARDENStealer` |
| File name | `161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e.msi` |
| File type | `msi` |
| First seen | `2026-12-19 02:03:21` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e346f03e4c9dc78d57f752ddb6ec97a4` |
| SHA-1 | `ffa0c36eb62d8a44165b5fda956ed502336e868b` |
| SHA-256 | `161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e` |
| SHA3-384 | `917eaed6f19d39dd87d9123da31301561184b5bf498b337217423dc51f0d0402d35ab139ab637999497c056cddf940e7` |
| TLSH | `T11CA6233121F98428F2F24B39EA78D2A155367DA88E53C05F83647C1E2D72E85DAB5373` |
| SSDEEP | `196608:3T8f9hagTmKqssjMT8f9haET8f9haPT8f9ha:3K9hamm9ssYK9haEK9haPK9ha` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_064_161aafd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e"
    family = "WARDENStealer"
    file_name = "161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e.msi"
    file_type = "msi"
    first_seen = "2026-12-19 02:03:21"
  condition:
    hash.sha256(0, filesize) == "161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e"
}
```

### Sample 65: `44ca7e350bc53533`

| Field | Value |
|---|---|
| SHA-256 | `44ca7e350bc53533d87092f4b405ef80f4a1c7a235f1af21abfc2aa02f085ecd` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 02:03:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a26440aeda698cdac0df59c2c55a7fe7` |
| SHA-1 | `f4bb3091c70ab1af0f250befe9f5a1f4742a39b5` |
| SHA-256 | `44ca7e350bc53533d87092f4b405ef80f4a1c7a235f1af21abfc2aa02f085ecd` |
| SHA3-384 | `5e95430784fb88a5f94558fbbdf683db460d48f2872ee9e37598a6109aff984c692eaca462299f348526417f059f9917` |
| TLSH | `T141556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSZ:SDjxB4m5n8XlaPWi+d+a4TjxQP4b` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_065_44ca7e35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44ca7e350bc53533d87092f4b405ef80f4a1c7a235f1af21abfc2aa02f085ecd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 02:03:05"
  condition:
    hash.sha256(0, filesize) == "44ca7e350bc53533d87092f4b405ef80f4a1c7a235f1af21abfc2aa02f085ecd"
}
```

### Sample 66: `057affee3e296fba`

| Field | Value |
|---|---|
| SHA-256 | `057affee3e296fba2fb9af22877d5c9c530f1041c5c7cb8f1cc9ced83fff5dec` |
| Family label | `VisionBot` |
| File name | `11` |
| File type | `elf` |
| First seen | `2026-12-19 02:02:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2a75bc0174a273d7212c7f530385c840` |
| SHA-1 | `9df48c00e052452557ff9eac755bad29dfb4b71b` |
| SHA-256 | `057affee3e296fba2fb9af22877d5c9c530f1041c5c7cb8f1cc9ced83fff5dec` |
| SHA3-384 | `d3ab640d31a32a574844806502c7788aefd5a2fbabaee7c0cfb8bae6dbb6611271222dbc448321457e7dececf5caba09` |
| TLSH | `T171666B90FB08A126D94B0B3288B30F74B3506D46D2E4896F9709F76F45B1AFA594FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Zf9t3YaNQ6abVgOMhDNomzdUBr73pKY8A9ctl2HGbnpcA7PuyX5gMwBCHHEt5E0:BK6EVgThDNqBn50A9ctl2MBDX5xnEjE0` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_066_057affee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "057affee3e296fba2fb9af22877d5c9c530f1041c5c7cb8f1cc9ced83fff5dec"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-19 02:02:08"
  condition:
    hash.sha256(0, filesize) == "057affee3e296fba2fb9af22877d5c9c530f1041c5c7cb8f1cc9ced83fff5dec"
}
```

### Sample 67: `440e28b5769f94c9`

| Field | Value |
|---|---|
| SHA-256 | `440e28b5769f94c947ba316ed3eebe2a1d46eb0ee435c3f7e4eb20ba1b418226` |
| Family label | `VisionBot` |
| File name | `14` |
| File type | `elf` |
| First seen | `2026-12-19 02:02:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `846e9a16537fe6965445cf9153d02760` |
| SHA-1 | `a1a41e1eb3fff8d88a604750151dee3de2e90265` |
| SHA-256 | `440e28b5769f94c947ba316ed3eebe2a1d46eb0ee435c3f7e4eb20ba1b418226` |
| SHA3-384 | `eee90498491bd5cd63f08ab3ccae127f0c6cf3228287e8c0b9fd09689ad4c2b6e52e6c6c0f5c9dc833db14e032fb74a1` |
| TLSH | `T1DF667C0AFD64CB62C2A4037689F916991370AD036FCB4713A234F37CBCB66D4ED46A95` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:0CeJa2C86OPHjhplJygYc7j0LAex6CpZwS8p1E2ChNEg5E9:EJhHdplJyYhOhE9` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_067_440e28b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "440e28b5769f94c947ba316ed3eebe2a1d46eb0ee435c3f7e4eb20ba1b418226"
    family = "VisionBot"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-19 02:02:04"
  condition:
    hash.sha256(0, filesize) == "440e28b5769f94c947ba316ed3eebe2a1d46eb0ee435c3f7e4eb20ba1b418226"
}
```

### Sample 68: `e61d00a89fb7244a`

| Field | Value |
|---|---|
| SHA-256 | `e61d00a89fb7244ab6bb91ac510081a0e8674b06c7232a5d0850283c7951971f` |
| Family label | `unknown` |
| File name | `loader.sh` |
| File type | `sh` |
| First seen | `2026-12-19 01:58:10` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a4103ce5a76c493f9c7bcb0b376d1d8e` |
| SHA-1 | `846dab6804b2745e17ef403d371e953a356d688f` |
| SHA-256 | `e61d00a89fb7244ab6bb91ac510081a0e8674b06c7232a5d0850283c7951971f` |
| SHA3-384 | `380090b1f69e613c39ba35768a03c301de66472fc04039bf501e3e4c5d77e4ec46920d43d922722ca65f895b0c029401` |
| TLSH | `T1D801FDEAE8E548A3F516003C2F997626C5C608AF04A1EDB9744FDC313F2CD04BA68E25` |
| SSDEEP | `24:jqBdtVIn+JS9fFBdCUE7//5ST+8QGn1pBtNXH7m9lG:eBdnInsYNBdCU+//5V8QopB3XH7mXG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_e61d00a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e61d00a89fb7244ab6bb91ac510081a0e8674b06c7232a5d0850283c7951971f"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2026-12-19 01:58:10"
  condition:
    hash.sha256(0, filesize) == "e61d00a89fb7244ab6bb91ac510081a0e8674b06c7232a5d0850283c7951971f"
}
```

### Sample 69: `38a0b5958b421472`

| Field | Value |
|---|---|
| SHA-256 | `38a0b5958b42147250341a53771fff76134ff599f64881b0e40d9347a81a2a9d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 01:57:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a5d79b9555eec010da378a003118f8b` |
| SHA-1 | `aa0793c4c8a21bd3a337c578f0f5037a0c2f7365` |
| SHA-256 | `38a0b5958b42147250341a53771fff76134ff599f64881b0e40d9347a81a2a9d` |
| SHA3-384 | `8219e4a67bc82d9f297746da9a640bf54bd9191990347db7c9e1e99a0deae666eb726267fa4e76b7b54cd17c63da52be` |
| TLSH | `T1CA556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS2:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_069_38a0b595
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38a0b5958b42147250341a53771fff76134ff599f64881b0e40d9347a81a2a9d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:15"
  condition:
    hash.sha256(0, filesize) == "38a0b5958b42147250341a53771fff76134ff599f64881b0e40d9347a81a2a9d"
}
```

### Sample 70: `c5e15c259707be0d`

| Field | Value |
|---|---|
| SHA-256 | `c5e15c259707be0dd47ff492a95b5fe53c80450402e4a2342b725227ac695325` |
| Family label | `VisionBot` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-19 01:57:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `acef9119da3489aa1d47097dba2a0e32` |
| SHA-1 | `6f0269902a6ac16aa02689eca6e2fd52ff03efcd` |
| SHA-256 | `c5e15c259707be0dd47ff492a95b5fe53c80450402e4a2342b725227ac695325` |
| SHA3-384 | `3bac2803ebc60debf84ac1855aeb65177162a134ab6f0333b29a1fc76a64317593a2df565ff8644e8bcf3b23fc0b86dc` |
| TLSH | `T198665B0AFD54CFA1C3A0037A89B802885371AD026FC75717A234F77CBCBA6D4ED5A695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:UC1mExTHY53lbTEvybEJkm9jMwX6LkSwS8p1EqVDNrjEg5Ek:3mtVBTEvKZU/Ek` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_070_c5e15c25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5e15c259707be0dd47ff492a95b5fe53c80450402e4a2342b725227ac695325"
    family = "VisionBot"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:12"
  condition:
    hash.sha256(0, filesize) == "c5e15c259707be0dd47ff492a95b5fe53c80450402e4a2342b725227ac695325"
}
```

### Sample 71: `74e17c9ec8c7c006`

| Field | Value |
|---|---|
| SHA-256 | `74e17c9ec8c7c006589096bbd826031a364f831ec5a8d3e8c0b6b52b44633f6a` |
| Family label | `VisionBot` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-19 01:57:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b65804ab53ad68918b8e8a30e644934` |
| SHA-1 | `9fa38d94f9a071b20b56a2225c607b3f83a0b08c` |
| SHA-256 | `74e17c9ec8c7c006589096bbd826031a364f831ec5a8d3e8c0b6b52b44633f6a` |
| SHA3-384 | `0a9b568726f24c8bf8130a113b192d8da3fde8ac51a0bc6da15db9d4d34b2cb1eb8968eb5d6139e6a856df479fa9aeb1` |
| TLSH | `T13C76F7C1A9A1D24AC63D6D31EFE6EFDCE2672E315CC85A4AC9D8F33E1CB214484B5560` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:WS1NmmnmOrYyHt+36Vr4GseHI+XML7cU3Bmx30EBmJvgDa7wQnj6pysc4i1HHDtl:WS1kmnmOrjHM36V87maHj6k71nDjEm` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_071_74e17c9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74e17c9ec8c7c006589096bbd826031a364f831ec5a8d3e8c0b6b52b44633f6a"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:09"
  condition:
    hash.sha256(0, filesize) == "74e17c9ec8c7c006589096bbd826031a364f831ec5a8d3e8c0b6b52b44633f6a"
}
```

### Sample 72: `385f12a494accfcc`

| Field | Value |
|---|---|
| SHA-256 | `385f12a494accfcc5fa4bdb2ab4ad5bf3e968d74193392584315bcd5d37cebe5` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-19 01:57:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9629357b6e9820ef3ce89ba12ede6387` |
| SHA-1 | `696677df499c8c231c8574ac34188d0e2aaeb41b` |
| SHA-256 | `385f12a494accfcc5fa4bdb2ab4ad5bf3e968d74193392584315bcd5d37cebe5` |
| SHA3-384 | `4c84bbb6ef9e3255c588a6f7237d421ba8b6abdfbc6dc349c117b0b7319500e634630b3b74db3788bc494feb0a337a90` |
| TLSH | `T189648D43B7024F52C21DE27109F786559AEB16934BE18AD6A77ECA0277243583C3FFA4` |
| SSDEEP | `6144:ueVhaKusPpMhXEVhHfKLpmYTk/iHxJENhbcguXa5iUi0Sb14sXX:ueVtt2hXSs0KTXX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_385f12a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "385f12a494accfcc5fa4bdb2ab4ad5bf3e968d74193392584315bcd5d37cebe5"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:06"
  condition:
    hash.sha256(0, filesize) == "385f12a494accfcc5fa4bdb2ab4ad5bf3e968d74193392584315bcd5d37cebe5"
}
```

### Sample 73: `c5b5810480b0fe97`

| Field | Value |
|---|---|
| SHA-256 | `c5b5810480b0fe97b9c90fec893dd63b7f247694ab667f70c00e400b27509948` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-19 01:57:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e50329cc52e6629bc5ef2696b0e70353` |
| SHA-1 | `7ac54c7ec5fbec2c08d5714cb71ab109c5ffbf3c` |
| SHA-256 | `c5b5810480b0fe97b9c90fec893dd63b7f247694ab667f70c00e400b27509948` |
| SHA3-384 | `492402fcdc84848eb1f4f3cdd3b40ee1326dc29e5f3d44f0a1778126e35c8f8354c0550f87aa4ff29b1e6d135d1ca978` |
| TLSH | `T148E3995A6E228FAEF67C873047F74925975D33DA22E1E684D2ACC1141F2028E545FBB8` |
| TELFHASH | `t1dd4162580e7417f0a73a5c4d1a9dff7796a330db7a126d338e11e96aab699834d10c0c` |
| SSDEEP | `1536:280v47ePGwqAFtJVGT7/iPvLx9PeJvGkTdRQYtTbvDv0KKnJYZUBfDDm:xPwTvJVGT7/QLvkTjFD8KKnJAUlDK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_c5b58104
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5b5810480b0fe97b9c90fec893dd63b7f247694ab667f70c00e400b27509948"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:04"
  condition:
    hash.sha256(0, filesize) == "c5b5810480b0fe97b9c90fec893dd63b7f247694ab667f70c00e400b27509948"
}
```

### Sample 74: `52aaca210f04fe41`

| Field | Value |
|---|---|
| SHA-256 | `52aaca210f04fe41fdf373a16aac8fb21faadaef1547f0b352e100409c36cf0a` |
| Family label | `unknown` |
| File name | `fleetd-amd64` |
| File type | `elf` |
| First seen | `2026-12-19 01:56:32` |
| Reporter | `DoberGroup` |
| Tags | `amd64, elf, golang` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51a19e87c179b63aa9b7ccb84d9d13c7` |
| SHA-1 | `33ae922922ef511c88d8a301d74ee6a6684d2ad6` |
| SHA-256 | `52aaca210f04fe41fdf373a16aac8fb21faadaef1547f0b352e100409c36cf0a` |
| SHA3-384 | `a179d3651a0914614bf3497146d7afa320608e2abf7715af0cd89198e85aedf89f529e06011a2f0e18c27604d2f330eb` |
| TLSH | `T145664A23EC9558E5C0AED1318AB69952BF31BC491B3163E31B64F6243F33BD0A9B9354` |
| TELFHASH | `t19882f0754abc74b5a296d921f3b370f4d5372cb462f438b00023a996efd1e851cab827` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:62Qtwk4sNS8CeCNWqPeIFXX268ZYOQAMpo+gzmpLda76HGzHRuZABBq6KPK5KE3p:9HFsWzWqCjQgAd7EHRgQ393sE1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_52aaca21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "52aaca210f04fe41fdf373a16aac8fb21faadaef1547f0b352e100409c36cf0a"
    family = "unknown"
    file_name = "fleetd-amd64"
    file_type = "elf"
    first_seen = "2026-12-19 01:56:32"
  condition:
    hash.sha256(0, filesize) == "52aaca210f04fe41fdf373a16aac8fb21faadaef1547f0b352e100409c36cf0a"
}
```

### Sample 75: `435e1a7cf048b4b6`

| Field | Value |
|---|---|
| SHA-256 | `435e1a7cf048b4b6081310f2c5c511915b1872ff11f9dbc3f24cb085989bc264` |
| Family label | `Mirai` |
| File name | `sh4` |
| File type | `elf` |
| First seen | `2026-12-19 01:53:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d47d23b5334b656a214ba2bd587b7a5` |
| SHA-1 | `c31f4f9bf2e34922376ffffd4b91f68344ec28bf` |
| SHA-256 | `435e1a7cf048b4b6081310f2c5c511915b1872ff11f9dbc3f24cb085989bc264` |
| SHA3-384 | `283bc82b5435e1779c086e85c2fb65f0e9e03c72b2efacf8597287220a54ee4217c6dc27670f83fd6741656b9f76cad4` |
| TLSH | `T1C4A35BB3CC652E6DD668D5B0F0B18F795BA39960828B4FAE5567C3348043D8DF6063B8` |
| SSDEEP | `1536:BierpZR3RC/K1D9F7RGsAUo57HmeW287h9XEJlAww:X3R71PBAUoZGeWhzXIlnw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_435e1a7c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "435e1a7cf048b4b6081310f2c5c511915b1872ff11f9dbc3f24cb085989bc264"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-19 01:53:10"
  condition:
    hash.sha256(0, filesize) == "435e1a7cf048b4b6081310f2c5c511915b1872ff11f9dbc3f24cb085989bc264"
}
```

### Sample 76: `761543c631a083fc`

| Field | Value |
|---|---|
| SHA-256 | `761543c631a083fc563a1186a1b8c89dfa6dd2b716378eff544197df8f1167ba` |
| Family label | `VisionBot` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-19 01:53:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `56883b666e411c7defc5995d88400fb4` |
| SHA-1 | `125cd576bc46d5e2273fca7b3f986ae1b7da018d` |
| SHA-256 | `761543c631a083fc563a1186a1b8c89dfa6dd2b716378eff544197df8f1167ba` |
| SHA3-384 | `0dffed5cc77b549675ebf278fda0f4d58c7ca9a00f452ac062f2ccdc0533a723e05e0faaa653c0d44ff064c0bd120446` |
| TLSH | `T19B7618177B2DEB0EC62821341DB1DAD827691C8941D79527B385F319EAF20BC4A6ECF1` |
| TELFHASH | `t148a0022356a9d44dbaa80ab49e3df3046bf0de1ad078081cbf1a1dcb505c414225e8ba` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:+HZRrWgqDuOzMU82I8K7D6db6jszp0272PZhHyljj8/9y8lsXHHEt5EK:hKP2eF/lsXnEjEK` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_076_761543c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "761543c631a083fc563a1186a1b8c89dfa6dd2b716378eff544197df8f1167ba"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-19 01:53:07"
  condition:
    hash.sha256(0, filesize) == "761543c631a083fc563a1186a1b8c89dfa6dd2b716378eff544197df8f1167ba"
}
```

### Sample 77: `def2dda8103d69ae`

| Field | Value |
|---|---|
| SHA-256 | `def2dda8103d69ae14120b0f06c2e0febaf73e9995f3cd8b218c8321fbec417d` |
| Family label | `VisionBot` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-19 01:52:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `327f34738f93e099fe75016748befa11` |
| SHA-1 | `af24b65085e3c5054f6d2a5ff9d891e7361ed075` |
| SHA-256 | `def2dda8103d69ae14120b0f06c2e0febaf73e9995f3cd8b218c8321fbec417d` |
| SHA3-384 | `2ee00519b73259c304906acc01ff7a7e7a618f22d78c4a16d425411669d70a9ef647cb5987760e15e11e193680606e64` |
| TLSH | `T1C3664A03FB082FD5C91089338AB34E6127B66D546B319792A744F67EACB33464F56F88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Xif//MsZVMMHNQ+zoxDgK74ItwDs4rfYnvRW4w1v8NE35E6:yf//MsvMMtQCoxDgK74qctE6` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_077_def2dda8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "def2dda8103d69ae14120b0f06c2e0febaf73e9995f3cd8b218c8321fbec417d"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:23"
  condition:
    hash.sha256(0, filesize) == "def2dda8103d69ae14120b0f06c2e0febaf73e9995f3cd8b218c8321fbec417d"
}
```

### Sample 78: `a156e7c7e54ea96b`

| Field | Value |
|---|---|
| SHA-256 | `a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-19 01:52:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6e501017ca79ec007b36dbcec9f798b` |
| SHA-1 | `2d209735fdc751d18ed5b1019e98f5b092b7ed62` |
| SHA-256 | `a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851` |
| SHA3-384 | `6fcd4830761592f3ea07829bd16a17c47db2ba3aaab2e48eeaca51ce6c75edaca5068f4fdb4873e2915ffc2e01d76e34` |
| TLSH | `T1A9B3F845FD505B53C6C261BBFF8E438D7B2A1758D3EE72039A156B20378B86B0E7A142` |
| TELFHASH | `t126d02ba7dbfa2df0fbc1474d445f4325959d3030af001844ee772b8f55924c27532015` |
| SSDEEP | `1536:fzi+D/N28ABE+BADF2V73QCU2y153tSrnWPlXZwywNFWL7aqkhC0JbOZV7gAw:Ool28+AEVjQCsSrEuJAw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_a156e7c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:15"
  condition:
    hash.sha256(0, filesize) == "a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851"
}
```

### Sample 79: `411998887634cb7f`

| Field | Value |
|---|---|
| SHA-256 | `411998887634cb7f07bff2362f29d575e097c726845005e07a9430ed7080bf22` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 01:52:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43954125de8e52dd51a785bf1af277ec` |
| SHA-1 | `75592a86b87808a4649788aa3c181b0525b67c88` |
| SHA-256 | `411998887634cb7f07bff2362f29d575e097c726845005e07a9430ed7080bf22` |
| SHA3-384 | `82e1566ddc68925580cb01ac12c92221ee8b319eeda034840be74fa1177f7f687f9d7fbd906c2433a65b7bb69c078828` |
| TLSH | `T121155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8MplY:qmShf4OTjMgXSJhBXEsVrmz9MOup1Khr` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_079_41199888
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "411998887634cb7f07bff2362f29d575e097c726845005e07a9430ed7080bf22"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:12"
  condition:
    hash.sha256(0, filesize) == "411998887634cb7f07bff2362f29d575e097c726845005e07a9430ed7080bf22"
}
```

### Sample 80: `35d0467c074a9b68`

| Field | Value |
|---|---|
| SHA-256 | `35d0467c074a9b6826767700c37756e674db5aa508d8f667069c21cdba757afd` |
| Family label | `VisionBot` |
| File name | `9` |
| File type | `elf` |
| First seen | `2026-12-19 01:52:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a22a3d854cceaf195f0b11f61a8903d2` |
| SHA-1 | `b7fd4bbf5d6ffed38d3acf493a872f9bb79c4794` |
| SHA-256 | `35d0467c074a9b6826767700c37756e674db5aa508d8f667069c21cdba757afd` |
| SHA3-384 | `da5bc2880c2264a80ce9fe4237a92e3ac5a285d66c2c11f4dbb821523f4fd435cc513a59fdcc25e548993140d60e5496` |
| TLSH | `T1247606627F89DE4FD2A421368AA6C23433C67D0081A061379756F71D1FBE2A1CD5BED8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:UnBs0pA6ssy6eV0bQfraD6LxYvMcRbpRC5uqRHHEt5EJ:UvryzMEk8uqRnEjEJ` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_080_35d0467c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35d0467c074a9b6826767700c37756e674db5aa508d8f667069c21cdba757afd"
    family = "VisionBot"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:10"
  condition:
    hash.sha256(0, filesize) == "35d0467c074a9b6826767700c37756e674db5aa508d8f667069c21cdba757afd"
}
```

### Sample 81: `a33fb011656afad4`

| Field | Value |
|---|---|
| SHA-256 | `a33fb011656afad405972a236a2be04599fbd82351484e1ae5eb92635028ecad` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-19 01:52:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1f69f329661c2373ee6bd355fa2d7235` |
| SHA-1 | `1da6363aec9acfa4b205abedb2a1f9c51bdfc65e` |
| SHA-256 | `a33fb011656afad405972a236a2be04599fbd82351484e1ae5eb92635028ecad` |
| SHA3-384 | `a4a0d33d1dfe876d9d3f572f664ba7d69c747cb5ec273228cecb7ab17088d0c327527732bea4072522b5c40d9959147d` |
| TLSH | `T1BE837C86F7C3E5F2EC9215B2803B57638732E526A03AEB45C7292C35DD62910D72B36C` |
| TELFHASH | `t14a5156f63e6a08fcb340ac4d9b0e5f839b15ea37153071ba44e2295537f78a5d1b0835` |
| SSDEEP | `1536:6dp57wM4UC71kZMH2lsbMdFUm1mTSG+MEDZG7v:E/7Fi71k8YsAd1m+GFp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_a33fb011
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a33fb011656afad405972a236a2be04599fbd82351484e1ae5eb92635028ecad"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:06"
  condition:
    hash.sha256(0, filesize) == "a33fb011656afad405972a236a2be04599fbd82351484e1ae5eb92635028ecad"
}
```

### Sample 82: `2eb08577f1d2e9f0`

| Field | Value |
|---|---|
| SHA-256 | `2eb08577f1d2e9f0159693dbdcd657f90bbbe7b90c5f42062f01fabac9d7fb96` |
| Family label | `VisionBot` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-19 01:52:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d5e14db67cf6fe7cdb619bc7ab6e1e33` |
| SHA-1 | `331705549195587291aab29078cf7c363cb02f37` |
| SHA-256 | `2eb08577f1d2e9f0159693dbdcd657f90bbbe7b90c5f42062f01fabac9d7fb96` |
| SHA3-384 | `894ce0510959405c652bf9dbbe64ac730151203ca5cf53291856a8a4bcd2eb97efeb0a888abd2ebf700782abfee167b4` |
| TLSH | `T13E9533A674280DA2D4F46CAE531FBB7D7F04B978867E186A0F010476BF997210F7E885` |
| SSDEEP | `49152:/ycbn7z1MnZpxvXCa4X5yJK5lgl1KmAFlyy/4WtpNo8:qcbnXUNfCVxe+lx9o8` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_082_2eb08577
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2eb08577f1d2e9f0159693dbdcd657f90bbbe7b90c5f42062f01fabac9d7fb96"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:04"
  condition:
    hash.sha256(0, filesize) == "2eb08577f1d2e9f0159693dbdcd657f90bbbe7b90c5f42062f01fabac9d7fb96"
}
```

### Sample 83: `5861e2d97bb9d651`

| Field | Value |
|---|---|
| SHA-256 | `5861e2d97bb9d6517f306897c906b346fab15c05aa1d1cdb535103ab8766563c` |
| Family label | `VisionBot` |
| File name | `kworker_u8` |
| File type | `elf` |
| First seen | `2026-12-19 01:50:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ce70cc83b3296896022e0e69f5e81c6` |
| SHA-1 | `e7e60415bc8bab4b0c5f615269a53c622f19f21c` |
| SHA-256 | `5861e2d97bb9d6517f306897c906b346fab15c05aa1d1cdb535103ab8766563c` |
| SHA3-384 | `39e8cc813b5d520b9acad0b255a43d1abd6a48fadaf737e8e0ce61a4c4d920882155ab4ab4327d2d0968ff6ec5e664f3` |
| TLSH | `T1D09533A0F64085CFD9C41F9D98E0F8AF72BEE9A6F0F8170596C720E76C865006D5BD92` |
| SSDEEP | `49152:vbDLIbgcnQjY4gMQgV7eNULJtBY4f7MA5533S:vbDLIbNnqY4dQsCNULK4f7MYnS` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_083_5861e2d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5861e2d97bb9d6517f306897c906b346fab15c05aa1d1cdb535103ab8766563c"
    family = "VisionBot"
    file_name = "kworker_u8"
    file_type = "elf"
    first_seen = "2026-12-19 01:50:06"
  condition:
    hash.sha256(0, filesize) == "5861e2d97bb9d6517f306897c906b346fab15c05aa1d1cdb535103ab8766563c"
}
```

### Sample 84: `2cdb41ea2117279f`

| Field | Value |
|---|---|
| SHA-256 | `2cdb41ea2117279f40135e6d54f72f6278538a768737816c09438ea63dc8dbf2` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-19 01:49:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1baa0dc5beb3e0d0f3cb45a4540cec2a` |
| SHA-1 | `b83f4697347d2a4667d0f8d65e1b87ea59867084` |
| SHA-256 | `2cdb41ea2117279f40135e6d54f72f6278538a768737816c09438ea63dc8dbf2` |
| SHA3-384 | `28041acf7467df4498d20b4d116ca9d4a820a5cfb6716cd7b1150aafd844eba0f0d66bd6ee1f0d87ba96cc53448b92f2` |
| TLSH | `T19F661997B8D24952C4E83677B8BE81C433631EBA8B8756166D05FE383EBE1D90E34714` |
| TELFHASH | `t199d05e569f2d63ccabc04891084c42295fc03ffc23e0af58ce9d11590e154ca74f9064` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:R4tFOs+oIyMiCRgGC+6OsVkePd9OKUe4NBDDtrToLV4KOBlMspEg5EM:qtFOyDeeGlhsVxOKUe4znt+4KO1EM` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_084_2cdb41ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cdb41ea2117279f40135e6d54f72f6278538a768737816c09438ea63dc8dbf2"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-19 01:49:22"
  condition:
    hash.sha256(0, filesize) == "2cdb41ea2117279f40135e6d54f72f6278538a768737816c09438ea63dc8dbf2"
}
```

### Sample 85: `2bb7a555885b59b9`

| Field | Value |
|---|---|
| SHA-256 | `2bb7a555885b59b984ef68ff5583e895078c0ca04c8e5b71b1a87e85c4a69aa9` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-19 01:49:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bcf12fa55e244ed5afc9d367c4863bc` |
| SHA-1 | `18cd86a8ac28009b33a19d8e479e19315f878bc6` |
| SHA-256 | `2bb7a555885b59b984ef68ff5583e895078c0ca04c8e5b71b1a87e85c4a69aa9` |
| SHA3-384 | `792dff074318fef66a72693631ef0eaca7541da7687c9baadadf3c82f6c9631cdf4dd30b39e54f31d4fd705aaa3346b4` |
| TLSH | `T12B95332CE4168C97E61049FB69BECA01B01EF09A6FE07C9F8E1749796E051F017AF476` |
| SSDEEP | `49152:DRXI/7i2u6olbwdqKUG7dc9AcM/RrDsl8HQ:DRXj2u6AOUSdc9inQ4Q` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_085_2bb7a555
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bb7a555885b59b984ef68ff5583e895078c0ca04c8e5b71b1a87e85c4a69aa9"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-19 01:49:06"
  condition:
    hash.sha256(0, filesize) == "2bb7a555885b59b984ef68ff5583e895078c0ca04c8e5b71b1a87e85c4a69aa9"
}
```

### Sample 86: `6acc84bc8f384e01`

| Field | Value |
|---|---|
| SHA-256 | `6acc84bc8f384e019985335d12045fcfc5de0559442df39a58e9917f311e4c26` |
| Family label | `VisionBot` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-19 01:49:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1592aa393fd38528d3d764a55901474` |
| SHA-1 | `dcfc2efaa1fe64fb354392d78f106ffec7994903` |
| SHA-256 | `6acc84bc8f384e019985335d12045fcfc5de0559442df39a58e9917f311e4c26` |
| SHA3-384 | `faf314f1c99a0295bacb9ee376e7197b414effcff72b5d568a2938f07d3b1daa6230f62c0f9743b61350ea5692d6b7a5` |
| TLSH | `T176A53312C078B2D9A74D8062AB7483728ED58D56AB14B0B1399C87D10D47EE8EED37DF` |
| SSDEEP | `49152:B1oxDpeV4aziiU5bGN9mO8Q4/RvncFSTU+OAUQMqqSDS12UJeP:BCxIV4uiiU5KN9mO8Q4/1cFekcF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_086_6acc84bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6acc84bc8f384e019985335d12045fcfc5de0559442df39a58e9917f311e4c26"
    family = "VisionBot"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-19 01:49:03"
  condition:
    hash.sha256(0, filesize) == "6acc84bc8f384e019985335d12045fcfc5de0559442df39a58e9917f311e4c26"
}
```

### Sample 87: `5fdb6bfb8f76325a`

| Field | Value |
|---|---|
| SHA-256 | `5fdb6bfb8f76325a15f59097bfd6857e66872c6d0af171eceb18f77dd3b5347c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 01:46:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `222ccf5cb7770fcfec122bb3c30a2830` |
| SHA-1 | `16c56cc2fcb692b311872423f6ea80606ea6e69b` |
| SHA-256 | `5fdb6bfb8f76325a15f59097bfd6857e66872c6d0af171eceb18f77dd3b5347c` |
| SHA3-384 | `3008be923bf68342d7b8d9c7830cdc668b3496d606dcf91cb3791bd33f2e8c6e2e98e50b60483278ca6f40548e43d885` |
| TLSH | `T1A0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSK:SDjxB4m5n8XlaPWi+d+a4TjxQP4g` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_087_5fdb6bfb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fdb6bfb8f76325a15f59097bfd6857e66872c6d0af171eceb18f77dd3b5347c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:46:08"
  condition:
    hash.sha256(0, filesize) == "5fdb6bfb8f76325a15f59097bfd6857e66872c6d0af171eceb18f77dd3b5347c"
}
```

### Sample 88: `f052fabe1e114b55`

| Field | Value |
|---|---|
| SHA-256 | `f052fabe1e114b55566fc1985f5d083d8e1ad39db6a6c2860fd97fe9e2a6d7b4` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-19 01:46:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `91f5eb195ae5f6c9ba30044a510a54b4` |
| SHA-1 | `af0ddcd171d5891bd6d90ffc2fcc40c9f6948105` |
| SHA-256 | `f052fabe1e114b55566fc1985f5d083d8e1ad39db6a6c2860fd97fe9e2a6d7b4` |
| SHA3-384 | `f5e3107ede5a99392487f805bf50d1cab712a877f114fcb6942ed3347fad85402371b13d443341c2fb7833024cac5f96` |
| TLSH | `T159D3F7C7F900E9FAFC09E3374853050AB230BBA649525A777257353EED3A0990577E8A` |
| SSDEEP | `3072:qLfloCv3bSvnH1jBxFj0YAkXPV/jbiwLjKX+yNAt50:qdvWvnVjdTAkXtLm+yN+0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_f052fabe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f052fabe1e114b55566fc1985f5d083d8e1ad39db6a6c2860fd97fe9e2a6d7b4"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-19 01:46:06"
  condition:
    hash.sha256(0, filesize) == "f052fabe1e114b55566fc1985f5d083d8e1ad39db6a6c2860fd97fe9e2a6d7b4"
}
```

### Sample 89: `99ab90c5a8d9c574`

| Field | Value |
|---|---|
| SHA-256 | `99ab90c5a8d9c574df97fe85761b28a4ed41861d5bd8cc4be2bce90101b5dfa0` |
| Family label | `Mirai` |
| File name | `arm6` |
| File type | `elf` |
| First seen | `2026-12-19 01:46:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1e534e6ccaf8f88b5a94940a596dd0a` |
| SHA-1 | `1ba798cfa3bc42ecd48283286a5f6cf447910b09` |
| SHA-256 | `99ab90c5a8d9c574df97fe85761b28a4ed41861d5bd8cc4be2bce90101b5dfa0` |
| SHA3-384 | `3e8f5d292b170643346fb9fa2f8f8558fbf3b6284a9153d052763343dddf39dd4176e63d2d0941d6a47208bff9cefbf6` |
| TLSH | `T15AD3F856F8819B16D5C151BAFE0E024E77131B3CE2DE7312AD24AB34778B8BB0E3A515` |
| SSDEEP | `3072:1UdDgLLfbzsdngaxK5bHLvCLbofbJFUP:164Lf3smaIVLvTfb7UP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_99ab90c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99ab90c5a8d9c574df97fe85761b28a4ed41861d5bd8cc4be2bce90101b5dfa0"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-19 01:46:03"
  condition:
    hash.sha256(0, filesize) == "99ab90c5a8d9c574df97fe85761b28a4ed41861d5bd8cc4be2bce90101b5dfa0"
}
```

### Sample 90: `ccda50c65b73d05d`

| Field | Value |
|---|---|
| SHA-256 | `ccda50c65b73d05d5f71092e87a0b55d5b4555ea8f8d8eecf026bbae91793cd3` |
| Family label | `VisionBot` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-19 01:43:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ae67ed7b001ecbdf4710753b3a7320c6` |
| SHA-1 | `7d76babbd4e0c94080f39f60b0ef2e0014a7988b` |
| SHA-256 | `ccda50c65b73d05d5f71092e87a0b55d5b4555ea8f8d8eecf026bbae91793cd3` |
| SHA3-384 | `510331be532251091e33ea323b6b7b314577c5a07845f8396cad9ec83667e9f3eaab296252bc9c3b8f146d7af148c981` |
| TLSH | `T17C9533B207AC5DE916D7EA78D00DA284318497ECB276C2A871776D0BDC4A04F5AC3E5F` |
| TELFHASH | `t110b0023d03d642b2164ca706514cd2a5057b4535cc553dfa9cf405f51ad34b366e65c0` |
| SSDEEP | `49152:DKBcj/7MVvViFnYCkwIui7Tyy50q0VxO3pRX:DKBUWOnVkPl6pO5RX` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_090_ccda50c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ccda50c65b73d05d5f71092e87a0b55d5b4555ea8f8d8eecf026bbae91793cd3"
    family = "VisionBot"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-19 01:43:06"
  condition:
    hash.sha256(0, filesize) == "ccda50c65b73d05d5f71092e87a0b55d5b4555ea8f8d8eecf026bbae91793cd3"
}
```

### Sample 91: `00d0494b7f72b216`

| Field | Value |
|---|---|
| SHA-256 | `00d0494b7f72b216e7bd002b771a83bcd0cc424110c02c4af884a3274181817b` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-19 01:42:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d167bcc72ff0e109cae2f291d8d986e8` |
| SHA-1 | `1420b829831f4a3fe9d76dac1f753d299d41da21` |
| SHA-256 | `00d0494b7f72b216e7bd002b771a83bcd0cc424110c02c4af884a3274181817b` |
| SHA3-384 | `5c16367dfd771309b4d1268fc54fa0ac15004ce90d40c1110db72f6d383259b24069359bcfe5edaf996b63febcbc7dab` |
| TLSH | `T194041A46E7408B13C0D627BAFBDF43117323AB58D7A76305A528ABF43F8679A4F26105` |
| TELFHASH | `t16121e19660ac826a6e712c28dd785bf105168b222351bf35ef1ac9c42c2b003f964c5f` |
| SSDEEP | `3072:m2ILTxSP7sWcaeLZPq2qtOpaqM5e/sU9jSLpTAokM/RKCzufNAmjN2L+o2jwZn:mTxw4jaeLZPzzpLM5e/sU9jSlpkM/RFj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_00d0494b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00d0494b7f72b216e7bd002b771a83bcd0cc424110c02c4af884a3274181817b"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-19 01:42:10"
  condition:
    hash.sha256(0, filesize) == "00d0494b7f72b216e7bd002b771a83bcd0cc424110c02c4af884a3274181817b"
}
```

### Sample 92: `b258861a812742fe`

| Field | Value |
|---|---|
| SHA-256 | `b258861a812742fe6df917732df6ed36530e7fb3a7948c646793993eb12742fd` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 01:42:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3bc85e60c1b1e6e64aa76bdd6d66e9b7` |
| SHA-1 | `b1598d957dd1e4f21e537b6899146f57d6ea4903` |
| SHA-256 | `b258861a812742fe6df917732df6ed36530e7fb3a7948c646793993eb12742fd` |
| SHA3-384 | `f02d0869997f95776df00f2c379780e5c793abd87f9bf686a59fc5469367700cd3b275e12725023c2f736ab3c022b4f9` |
| TLSH | `T1B6556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSS:SDjxB4m5n8XlaPWi+d+a4TjxQP4M` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_092_b258861a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b258861a812742fe6df917732df6ed36530e7fb3a7948c646793993eb12742fd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:42:07"
  condition:
    hash.sha256(0, filesize) == "b258861a812742fe6df917732df6ed36530e7fb3a7948c646793993eb12742fd"
}
```

### Sample 93: `3ab13741cc8b2d4d`

| Field | Value |
|---|---|
| SHA-256 | `3ab13741cc8b2d4d5ac560d87b97e987dde61380d82e244c7afe58ae50230405` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-19 01:42:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9a9c1244b62e54cabebdba0c79c1b120` |
| SHA-1 | `bc475b0f1ea1806d99ea2b668d5dc96e0ea9755a` |
| SHA-256 | `3ab13741cc8b2d4d5ac560d87b97e987dde61380d82e244c7afe58ae50230405` |
| SHA3-384 | `0f80eb7fadc7fa5a4bddc23ae8705a375d9618b41972fd47b96809b93d6a58eba286b1d510bdfd3b7a8df4ac5b83308b` |
| TLSH | `T1FA556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSu:SDjxB4m5n8XlaPWi+d+a4TjxQP40` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_093_3ab13741
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ab13741cc8b2d4d5ac560d87b97e987dde61380d82e244c7afe58ae50230405"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:42:05"
  condition:
    hash.sha256(0, filesize) == "3ab13741cc8b2d4d5ac560d87b97e987dde61380d82e244c7afe58ae50230405"
}
```

### Sample 94: `1ff0e01a835aa322`

| Field | Value |
|---|---|
| SHA-256 | `1ff0e01a835aa32208053bb92a3448fd8b3ebcd270039a16cbdae60835a8af7c` |
| Family label | `VisionBot` |
| File name | `7` |
| File type | `elf` |
| First seen | `2026-12-19 01:40:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `411148d93d8d8d84a966222c457900e6` |
| SHA-1 | `58a5d48ed2ffbf3ebb404ba4f3049fa59d5d61e2` |
| SHA-256 | `1ff0e01a835aa32208053bb92a3448fd8b3ebcd270039a16cbdae60835a8af7c` |
| SHA3-384 | `1d17cbaa8ddcffc3ae77f90d04a0451e50b7e8b36d98f9dda2a02a53336b4541397c0fa807d5fd596de0caef09907a4f` |
| TLSH | `T1AF7618236B6CEB0EC62521341DB1CAE467691C8A41DB9527B385F30DE9F20BC596ECF1` |
| TELFHASH | `t158a00273099a5d8d65640eb45d2cf204aaf4dc57d1380d1cbf145dc7812d815235d4ba` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:xUiwfc61SABidcGuAb0B5/bL6nkdgunEjE7:xUO61SABidcGuAb0B5/bL6nspnf7` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_094_1ff0e01a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ff0e01a835aa32208053bb92a3448fd8b3ebcd270039a16cbdae60835a8af7c"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-19 01:40:04"
  condition:
    hash.sha256(0, filesize) == "1ff0e01a835aa32208053bb92a3448fd8b3ebcd270039a16cbdae60835a8af7c"
}
```

### Sample 95: `7317ec7556b43645`

| Field | Value |
|---|---|
| SHA-256 | `7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e` |
| Family label | `VisionBot` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-19 01:37:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `119a5091777caf27971336685daa364a` |
| SHA-1 | `ae76d7e837d0961ce08d43daba899763f4f3b4be` |
| SHA-256 | `7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e` |
| SHA3-384 | `d13c85e52b0c186260011a267ab52a26f04c5c2c52f5fe9f518384bd7788ccaf5c3595cac2e0588e221f087875718984` |
| TLSH | `T158666B55BC1DB462D5CD76742F6253883339BC499F81C3272A24BB7CA9F27588F232A1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ji29l/WTQR5XWCQy+ejerYRAaGKtpo8+V4uP6L4NejdOhE35Ev:jz9l/W8mCPdjerYRA5Ktpt+yKENEv` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_095_7317ec75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e"
    family = "VisionBot"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:31"
  condition:
    hash.sha256(0, filesize) == "7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e"
}
```

### Sample 96: `8a33219812029245`

| Field | Value |
|---|---|
| SHA-256 | `8a33219812029245b15290307c8c8d4ca84ca9d77e5e733f7d495e0c941bb40a` |
| Family label | `VisionBot` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-19 01:37:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12a629bdda81919b031227e9d843cb31` |
| SHA-1 | `61fabaedc6f1322f8bb1936c93c24f32b3e85219` |
| SHA-256 | `8a33219812029245b15290307c8c8d4ca84ca9d77e5e733f7d495e0c941bb40a` |
| SHA3-384 | `5cc3f214efaa6d7adab2da53e5963277f0f91df652984de314f1edb6d8f479b5a38318f6345a13c1b7ef422107f821dd` |
| TLSH | `T106660897B8D24942C5E83637B8BE81C433630EB98B8B56566D05FE383EBE1D90E35714` |
| TELFHASH | `t1c3d05e478f4c63dca7d254a0844c42289ec53efc4250bb988e5d62890e0aac63097050` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:UC8r/hJj9ykq2FC0kuvZrojl7N37Xp2uI43k+yGbYdefqYVEg5EG:d8fQ4ChqZEP7QuI41bYdeSoEG` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_096_8a332198
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a33219812029245b15290307c8c8d4ca84ca9d77e5e733f7d495e0c941bb40a"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:26"
  condition:
    hash.sha256(0, filesize) == "8a33219812029245b15290307c8c8d4ca84ca9d77e5e733f7d495e0c941bb40a"
}
```

### Sample 97: `6bbe601d3428c383`

| Field | Value |
|---|---|
| SHA-256 | `6bbe601d3428c3834e8deb3fa2346b46e03bbd5445651a3450ac8d4d82d26934` |
| Family label | `unknown` |
| File name | `dl.sh` |
| File type | `sh` |
| First seen | `2026-12-19 01:37:14` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3367d8f3ff063980fe5aa14ade21ccd5` |
| SHA-1 | `907fc61b51db2883a583a6bf719d1510c9e42bb6` |
| SHA-256 | `6bbe601d3428c3834e8deb3fa2346b46e03bbd5445651a3450ac8d4d82d26934` |
| SHA3-384 | `396a03b980aee6c052647e8435dd54e020d34ffee2144ea9504fe27fc269b8246b96ddb5f9558675f864a335c3ed06f9` |
| TLSH | `T1041138CAB3F0F033E149957A6388B224C8C3916742D0D524B05DB8302F8A4A4F8F6E02` |
| SSDEEP | `12:o54mHteFLXHMS+FnEhmaN/cyjE2r28OnUGzRbZx++CtZkm1vudxf2bSpbEFFjtEE:w4AteFjMhhmE4SxDZ3av+4OpEkUEq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_6bbe601d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bbe601d3428c3834e8deb3fa2346b46e03bbd5445651a3450ac8d4d82d26934"
    family = "unknown"
    file_name = "dl.sh"
    file_type = "sh"
    first_seen = "2026-12-19 01:37:14"
  condition:
    hash.sha256(0, filesize) == "6bbe601d3428c3834e8deb3fa2346b46e03bbd5445651a3450ac8d4d82d26934"
}
```

### Sample 98: `cb1bcc11f36e297b`

| Field | Value |
|---|---|
| SHA-256 | `cb1bcc11f36e297bb0afa0780c415ef2a75b47c5092169fdc199ae09e32dd00e` |
| Family label | `VisionBot` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-19 01:37:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `987da942ca7177c2079f5bd1f78c99e4` |
| SHA-1 | `2f90a4905e34dbe76c971a0a2b77bc49414aa794` |
| SHA-256 | `cb1bcc11f36e297bb0afa0780c415ef2a75b47c5092169fdc199ae09e32dd00e` |
| SHA3-384 | `85022311bb0498294e6392bdbf03df59837f5409c996b0a2634f1e18e44e202bab897447398ad4a51da8688d1ff7633e` |
| TLSH | `T1D09533298F90DA357507BB3B1A3B8C105E847B71529B3E117E7CBEA9347528B31C61E8` |
| SSDEEP | `49152:zmJgaZ6W160H9/Lu2x2e+nAA5RLfqgRcS1zwa:i6C6M60HNu2kxnv59NBB` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_098_cb1bcc11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb1bcc11f36e297bb0afa0780c415ef2a75b47c5092169fdc199ae09e32dd00e"
    family = "VisionBot"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:10"
  condition:
    hash.sha256(0, filesize) == "cb1bcc11f36e297bb0afa0780c415ef2a75b47c5092169fdc199ae09e32dd00e"
}
```

### Sample 99: `404e6bb88937f708`

| Field | Value |
|---|---|
| SHA-256 | `404e6bb88937f70877073ef5ce637f4aa2b0bbf2e092d405c5bd535130edf23d` |
| Family label | `VisionBot` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-19 01:37:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b40a3fe8bc79cf5f366587a05e333ca` |
| SHA-1 | `a4b6b58032e95d28090eb5daee8a725e883e7b49` |
| SHA-256 | `404e6bb88937f70877073ef5ce637f4aa2b0bbf2e092d405c5bd535130edf23d` |
| SHA3-384 | `81db02fcd7986bc51b608ab8c04f6fb2ba935555d9826e426c413461364831d0b069f429a45eba1f119af0dc3ccf416e` |
| TLSH | `T16695339A8B5B54254D227CA1D109004B557A00FFF3A647B75FCBAEBD1DAEF02C8933A4` |
| TELFHASH | `t136b001eb02a643e533053108b48e83b742e9d616475bb5bd14a035818d809b3422479c` |
| SSDEEP | `49152:ZzaFeDgJ1lFWeNgVKb05t4KRAoCAyAAQFQfQNbdVc/FIbh:ZQeDK1l4eN3w5POoZICditI` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_099_404e6bb8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "404e6bb88937f70877073ef5ce637f4aa2b0bbf2e092d405c5bd535130edf23d"
    family = "VisionBot"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:07"
  condition:
    hash.sha256(0, filesize) == "404e6bb88937f70877073ef5ce637f4aa2b0bbf2e092d405c5bd535130edf23d"
}
```

### Sample 100: `dda8a667a146e47c`

| Field | Value |
|---|---|
| SHA-256 | `dda8a667a146e47c727dad9e9b7bc2e4c54fad6a89c2597c5e3909704a9b4ce7` |
| Family label | `VisionBot` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-19 01:37:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83aac4912ffdf76d85b562531beb1a45` |
| SHA-1 | `445d7515c4877756994a6481223e41263af2c499` |
| SHA-256 | `dda8a667a146e47c727dad9e9b7bc2e4c54fad6a89c2597c5e3909704a9b4ce7` |
| SHA3-384 | `25ccb8cc5539aff2aac8cd805be3789a233d5e42b56196abb15eb413a05a801462385f726921f94cdb9534bdecd46921` |
| TLSH | `T1819533831FA4F8F04BE3CB84F986903B2D2D637E66355A97C525D930C8B2EA8D5D84D4` |
| SSDEEP | `49152:qxiDsxlikgE7qGyswRZmqDE3EMPAGfFw/6Dm0bU9q2i:qisAoq1aqo3ETwDm0Q9qD` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_100_dda8a667
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dda8a667a146e47c727dad9e9b7bc2e4c54fad6a89c2597c5e3909704a9b4ce7"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:04"
  condition:
    hash.sha256(0, filesize) == "dda8a667a146e47c727dad9e9b7bc2e4c54fad6a89c2597c5e3909704a9b4ce7"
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
 * Generated: 2026-12-19T05:26:33.495193+00:00
 */

rule MalwareBazaar_unknown_001_a935d1c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a935d1c4a1a39d16ab097b4e6bf36466a3a920289f3bdee12ae048b2db9007a4"
    family = "unknown"
    file_name = "5b187eb963cb5b467b86d5e02088f41184619563a93753ea2eb3c29c6b3e5092.zip"
    file_type = "zip"
    first_seen = "2026-12-19 05:18:48"
  condition:
    hash.sha256(0, filesize) == "a935d1c4a1a39d16ab097b4e6bf36466a3a920289f3bdee12ae048b2db9007a4"
}

rule MalwareBazaar_unknown_002_5ecf93a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ecf93a947ff712d81b0dc1c793b76b14e8ca9280a1a3dd5531d5732cb477ad6"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 05:09:03"
  condition:
    hash.sha256(0, filesize) == "5ecf93a947ff712d81b0dc1c793b76b14e8ca9280a1a3dd5531d5732cb477ad6"
}

rule MalwareBazaar_Mirai_003_c02c48e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c02c48e4583c822fef30b5c5ee08ed2600d4667715ac17a7797a155688451808"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-19 05:04:05"
  condition:
    hash.sha256(0, filesize) == "c02c48e4583c822fef30b5c5ee08ed2600d4667715ac17a7797a155688451808"
}

rule MalwareBazaar_unknown_004_5ab29913
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1"
    family = "unknown"
    file_name = "5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1.bin"
    file_type = "exe"
    first_seen = "2026-12-19 05:03:06"
  condition:
    hash.sha256(0, filesize) == "5ab29913a59b31f543ae2200d23a354950fb001eac47d4eeb57639d4bebdcdc1"
}

rule MalwareBazaar_unknown_005_b6bc7612
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b6bc761209dd20e2f2e1f1d1e0138d15c50986fc6bfa122eeef5663d8b3e6c9a"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 04:48:04"
  condition:
    hash.sha256(0, filesize) == "b6bc761209dd20e2f2e1f1d1e0138d15c50986fc6bfa122eeef5663d8b3e6c9a"
}

rule MalwareBazaar_Mirai_006_3258c34d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011"
    family = "Mirai"
    file_name = "3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011"
    file_type = "elf"
    first_seen = "2026-12-19 04:37:30"
  condition:
    hash.sha256(0, filesize) == "3258c34d4606d08291c98071798c41bcfec3395e340652bd859fbeaefe950011"
}

rule MalwareBazaar_Mirai_007_df212af7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df212af74c47759857660989217f69a7d22cb4244841209abac910eaa9e9b87e"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-19 04:33:03"
  condition:
    hash.sha256(0, filesize) == "df212af74c47759857660989217f69a7d22cb4244841209abac910eaa9e9b87e"
}

rule MalwareBazaar_unknown_008_c7272e56
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea"
    family = "unknown"
    file_name = "c7272e56a30802a2.bin"
    file_type = "exe"
    first_seen = "2026-12-19 04:24:27"
  condition:
    hash.sha256(0, filesize) == "c7272e56a30802a26a923df4fed31bdf508495ba0d5edc975c6760c44340afea"
}

rule MalwareBazaar_unknown_009_7c126dba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788"
    family = "unknown"
    file_name = "579d956d0297d67a3bcd084c0ece80c259f5401c3a13fa174231dee49e9e8f3e.zip"
    file_type = "zip"
    first_seen = "2026-12-19 03:37:28"
  condition:
    hash.sha256(0, filesize) == "7c126dba9fc75dfeef69d7967620efa9d314253de4f8fdc43acbb468515bd788"
}

rule MalwareBazaar_unknown_010_e3244be1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3"
    family = "unknown"
    file_name = "updctl-arm64"
    file_type = "elf"
    first_seen = "2026-12-19 03:34:11"
  condition:
    hash.sha256(0, filesize) == "e3244be1b9a1a41c0af965484f445607f727d81bbeeb1a1b3eb2f84499da0ef3"
}

rule MalwareBazaar_unknown_011_2b2cb31f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d"
    family = "unknown"
    file_name = "fleetd-arm64"
    file_type = "elf"
    first_seen = "2026-12-19 03:32:49"
  condition:
    hash.sha256(0, filesize) == "2b2cb31fe53e5ff2314d4d9c133d6937bba0ce5d11f4e5668f0036e3d77b6d9d"
}

rule MalwareBazaar_unknown_012_965f5dda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6"
    family = "unknown"
    file_name = "fleetd-mips"
    file_type = "elf"
    first_seen = "2026-12-19 02:50:25"
  condition:
    hash.sha256(0, filesize) == "965f5dda5fceaf79b22f3201232a3f6465e62c4fd77bda32a73a8f415a3bc7f6"
}

rule MalwareBazaar_unknown_013_b3942c1e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3942c1e01fe35e8fbdcb3234a4dd7bc73a55ac7e35f1ae527f4594b6617a999"
    family = "unknown"
    file_name = "fleetd-armv7"
    file_type = "elf"
    first_seen = "2026-12-19 02:49:39"
  condition:
    hash.sha256(0, filesize) == "b3942c1e01fe35e8fbdcb3234a4dd7bc73a55ac7e35f1ae527f4594b6617a999"
}

rule MalwareBazaar_unknown_014_e9a80c08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9a80c08a9985c2f28097017d33f2463c28af76451c65379096ef414b219484c"
    family = "unknown"
    file_name = "updctl-mips"
    file_type = "elf"
    first_seen = "2026-12-19 02:47:03"
  condition:
    hash.sha256(0, filesize) == "e9a80c08a9985c2f28097017d33f2463c28af76451c65379096ef414b219484c"
}

rule MalwareBazaar_ConnectWise_015_dc7bc9ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb"
    family = "ConnectWise"
    file_name = "dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb.msi"
    file_type = "msi"
    first_seen = "2026-12-19 02:46:50"
  condition:
    hash.sha256(0, filesize) == "dc7bc9ffd6c92d3d25350a4d4f3b64578195e4fce008d5dd5bfad57f9babd8eb"
}

rule MalwareBazaar_unknown_016_bdfab7a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdfab7a35690885dbacc242f283971187aa27a87862d0cd12e1fec925738397b"
    family = "unknown"
    file_name = "updctl-armv7"
    file_type = "elf"
    first_seen = "2026-12-19 02:46:06"
  condition:
    hash.sha256(0, filesize) == "bdfab7a35690885dbacc242f283971187aa27a87862d0cd12e1fec925738397b"
}

rule MalwareBazaar_ConnectWise_017_2b602340
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff"
    family = "ConnectWise"
    file_name = "2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:41:02"
  condition:
    hash.sha256(0, filesize) == "2b6023409fd76c6ca8cb7e7900814afab1e228bca2ed829fdaf5ba7cb20a0bff"
}

rule MalwareBazaar_ConnectWise_018_b98dc50f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595"
    family = "ConnectWise"
    file_name = "b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:36:03"
  condition:
    hash.sha256(0, filesize) == "b98dc50f411af38bd6802352c5b45704b74d43ad7ae30e97fd3baf4e524b5595"
}

rule MalwareBazaar_Hajime_019_be0d71e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0"
    family = "Hajime"
    file_name = "be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0"
    file_type = "elf"
    first_seen = "2026-12-19 02:35:29"
  condition:
    hash.sha256(0, filesize) == "be0d71e049014b421f45c74ae5f22ab452c2a889e80d985466ef61e84ee1e2e0"
}

rule MalwareBazaar_unknown_020_055487bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7"
    family = "unknown"
    file_name = "055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:44"
  condition:
    hash.sha256(0, filesize) == "055487bc16485ed5d628451fdcdbe7e1cbb8b3e15b350dcb724b743c10f149d7"
}

rule MalwareBazaar_Snowlight_021_e0f2e33a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41"
    family = "Snowlight"
    file_name = "e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:39"
  condition:
    hash.sha256(0, filesize) == "e0f2e33a8aa261ed8feec1fe35766954559e9bb451e66adef2fcd048d47a8c41"
}

rule MalwareBazaar_Snowlight_022_ec9cb239
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b"
    family = "Snowlight"
    file_name = "ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:35"
  condition:
    hash.sha256(0, filesize) == "ec9cb239182cd7e666d36decb2dcca2498374cf292e3c0b43094c1471ea8aa6b"
}

rule MalwareBazaar_Snowlight_023_b22f6e16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4"
    family = "Snowlight"
    file_name = "b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:28:28"
  condition:
    hash.sha256(0, filesize) == "b22f6e164a7877ae7a48556d676492a70adb7ccc2c82a25e86cbc72616c0bdf4"
}

rule MalwareBazaar_Snowlight_024_14107ceb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8"
    family = "Snowlight"
    file_name = "14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:27:35"
  condition:
    hash.sha256(0, filesize) == "14107ceb203331f177495580639918362da99eec2a4524e2151737bd24a4b8a8"
}

rule MalwareBazaar_CoinMiner_025_8cab4842
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879"
    family = "CoinMiner"
    file_name = "8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:27:30"
  condition:
    hash.sha256(0, filesize) == "8cab4842c283ade73c5c022618c67160834a1b2fcd49f7e1e424321c57068879"
}

rule MalwareBazaar_Mirai_026_9181ec39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1"
    family = "Mirai"
    file_name = "phantom.arm5"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:25"
  condition:
    hash.sha256(0, filesize) == "9181ec39741cf6693ea7a29c99399d9c6c095b1dd2db5dfcea0170add26fc8d1"
}

rule MalwareBazaar_Mirai_027_855ff47e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3"
    family = "Mirai"
    file_name = "phantom.arm"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:23"
  condition:
    hash.sha256(0, filesize) == "855ff47e9c1256e252d2d6a313cd4d4ee2a6ce3339309f8e14986c92ae169cd3"
}

rule MalwareBazaar_Mirai_028_62cf5b34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0"
    family = "Mirai"
    file_name = "phantom.ppc"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:20"
  condition:
    hash.sha256(0, filesize) == "62cf5b3431cef1d1d3bba5b770965f0666adcc4fc08c2d765096054b998684a0"
}

rule MalwareBazaar_Mirai_029_cb4d303b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86"
    family = "Mirai"
    file_name = "phantom.sh4"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:18"
  condition:
    hash.sha256(0, filesize) == "cb4d303bfdc13019ae9016f22e03509a95c3a7597d6ed944fd863fafce5c2b86"
}

rule MalwareBazaar_Mirai_030_8feefe46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6"
    family = "Mirai"
    file_name = "phantom.mips"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:16"
  condition:
    hash.sha256(0, filesize) == "8feefe4687d5232b2c128c992a5883c3f023783dae4440b4e45476c4fcfaf6d6"
}

rule MalwareBazaar_Mirai_031_cebedf87
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e"
    family = "Mirai"
    file_name = "phantom.mpsl"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:13"
  condition:
    hash.sha256(0, filesize) == "cebedf87d04eb019ce3ef058b4a72c21000d63a3c9c92a44f3da5ef017daf11e"
}

rule MalwareBazaar_Mirai_032_fc1020bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e"
    family = "Mirai"
    file_name = "phantom.x86"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:11"
  condition:
    hash.sha256(0, filesize) == "fc1020bdf94bdd4b5b662ec37347c8edcb5b0859e7071c56b1d584616db28c7e"
}

rule MalwareBazaar_Mirai_033_6a43b046
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817"
    family = "Mirai"
    file_name = "phantom.arm64"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:08"
  condition:
    hash.sha256(0, filesize) == "6a43b0465ccbb5ad8f482c8bd941dce3da7d95d775702f769994f7f62955c817"
}

rule MalwareBazaar_Mirai_034_b5beb709
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4"
    family = "Mirai"
    file_name = "phantom.x86_64"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:06"
  condition:
    hash.sha256(0, filesize) == "b5beb70982e4093c3e6957f5761f90be3930c4e2b50b7342c0aab5bb17be3ce4"
}

rule MalwareBazaar_Mirai_035_fce983ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fce983ecc7f661f64b441ff0d5e6481d8263361e0a2f24597c7d4707de12393b"
    family = "Mirai"
    file_name = "phantom.arm6"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:03"
  condition:
    hash.sha256(0, filesize) == "fce983ecc7f661f64b441ff0d5e6481d8263361e0a2f24597c7d4707de12393b"
}

rule MalwareBazaar_Snowlight_036_2654d227
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4"
    family = "Snowlight"
    file_name = "2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:26:00"
  condition:
    hash.sha256(0, filesize) == "2654d227ad3ee2674358ab03bbae2e2db5de0b4a3d9b9bb54a9fc930182148a4"
}

rule MalwareBazaar_unknown_037_1ee6b570
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ee6b570bb8ca84f27ce09a2efe908280745d41c1f1e32ff72164142ad5d5858"
    family = "unknown"
    file_name = "1ee6b570bb8ca84f.bin"
    file_type = "exe"
    first_seen = "2026-12-19 02:25:16"
  condition:
    hash.sha256(0, filesize) == "1ee6b570bb8ca84f27ce09a2efe908280745d41c1f1e32ff72164142ad5d5858"
}

rule MalwareBazaar_unknown_038_ae0f7236
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823"
    family = "unknown"
    file_name = "ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:22:35"
  condition:
    hash.sha256(0, filesize) == "ae0f723623d7e104b4d65cb173c5e58e6b939c9539d30befe0cecad30e8e4823"
}

rule MalwareBazaar_unknown_039_fbc627af
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3"
    family = "unknown"
    file_name = "fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:22:29"
  condition:
    hash.sha256(0, filesize) == "fbc627aff0ab0266f5e6692511e1f7ad9a214f05a88856bcad5456c5b83035c3"
}

rule MalwareBazaar_Snowlight_040_ad711fe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac"
    family = "Snowlight"
    file_name = "ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:22:25"
  condition:
    hash.sha256(0, filesize) == "ad711fe3fc23c39e0328a88333370b6bdde8130ce81d835817369e3340d8f0ac"
}

rule MalwareBazaar_Snowlight_041_c2218246
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b"
    family = "Snowlight"
    file_name = "c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:17"
  condition:
    hash.sha256(0, filesize) == "c2218246ccb70f8f31322f634ef96e392236b866002c1e713a9169e25595be1b"
}

rule MalwareBazaar_Snowlight_042_a90221a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d"
    family = "Snowlight"
    file_name = "a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:12"
  condition:
    hash.sha256(0, filesize) == "a90221a9227031aa9231068626e774539b47e2f206c17168652525639c3fbd3d"
}

rule MalwareBazaar_Snowlight_043_f65cad75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40"
    family = "Snowlight"
    file_name = "f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:08"
  condition:
    hash.sha256(0, filesize) == "f65cad75a79262a1218fcc7814c5b411a5d85185c752c3db5346ef4a13688e40"
}

rule MalwareBazaar_Snowlight_044_82b58a0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7"
    family = "Snowlight"
    file_name = "82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:21:03"
  condition:
    hash.sha256(0, filesize) == "82b58a0fe0b60949ba4fb54b31cca2dae862cb212d94a44d7d1b67403c128af7"
}

rule MalwareBazaar_Mirai_045_b70745d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23"
    family = "Mirai"
    file_name = "b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:20:59"
  condition:
    hash.sha256(0, filesize) == "b70745d46b43d1c4ca6a97a17cc759d8f23d0759151af3479811880979510d23"
}

rule MalwareBazaar_unknown_046_2c029357
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6"
    family = "unknown"
    file_name = "2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:16:00"
  condition:
    hash.sha256(0, filesize) == "2c0293570694bd69c3370b93ec8807f5cca4c3cff9c4b8304cd595fda063cda6"
}

rule MalwareBazaar_unknown_047_055977a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1"
    family = "unknown"
    file_name = "055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:13:25"
  condition:
    hash.sha256(0, filesize) == "055977a6c99892137c74939ae4159060d49034d0a33442001cf29fc7522f92d1"
}

rule MalwareBazaar_Snowlight_048_5a54e219
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed"
    family = "Snowlight"
    file_name = "5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:12:33"
  condition:
    hash.sha256(0, filesize) == "5a54e21989a6eaba1d4a9c66e0417774c3b8dfc7a6617e22847f95d1be1892ed"
}

rule MalwareBazaar_Snowlight_049_4f77a080
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7"
    family = "Snowlight"
    file_name = "4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:12:27"
  condition:
    hash.sha256(0, filesize) == "4f77a080e6159296ea5794b2086f1981ccd35604bebb6b830ba31ec6e26884a7"
}

rule MalwareBazaar_unknown_050_f9f438a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603"
    family = "unknown"
    file_name = "f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:12:22"
  condition:
    hash.sha256(0, filesize) == "f9f438a2a833f14f860095ef7516f84477814b2312a4032f606141272184d603"
}

rule MalwareBazaar_unknown_051_254f1115
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c"
    family = "unknown"
    file_name = "254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:37"
  condition:
    hash.sha256(0, filesize) == "254f11154ea9c850d31bc853a093e8426aa8268e0f4d4def4b5edbcbce0ebe9c"
}

rule MalwareBazaar_unknown_052_7f320961
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07"
    family = "unknown"
    file_name = "7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:33"
  condition:
    hash.sha256(0, filesize) == "7f3209615eadbd2304ea3f624db12bda2d5853b1f013e35a889e4223fb1aaa07"
}

rule MalwareBazaar_unknown_053_a12f5c68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05"
    family = "unknown"
    file_name = "a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:29"
  condition:
    hash.sha256(0, filesize) == "a12f5c68032dffa863abd81b975a6a205bf4e8352872e32f287af7ca2ee10a05"
}

rule MalwareBazaar_Snowlight_054_95046310
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f"
    family = "Snowlight"
    file_name = "95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:28"
  condition:
    hash.sha256(0, filesize) == "95046310d0735b6ad14a6e2fb46c78541543fbf681b57eea3a0cd8504c33200f"
}

rule MalwareBazaar_Snowlight_055_5f2aeb1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1"
    family = "Snowlight"
    file_name = "5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:24"
  condition:
    hash.sha256(0, filesize) == "5f2aeb1f39bd6f7cf5c2ccda8c3393503dbfcd78dc272461660290f9aab47bd1"
}

rule MalwareBazaar_Snowlight_056_4b54e586
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a"
    family = "Snowlight"
    file_name = "4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:19"
  condition:
    hash.sha256(0, filesize) == "4b54e5861026719b3a9f9dc82e2e68f9760ff3ed13c4050949059b76a6a7ec7a"
}

rule MalwareBazaar_Prometei_057_d772b88b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d772b88b216ec851e64b10abf310c7705d234b73c466510d8645b76da024c604"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 02:08:03"
  condition:
    hash.sha256(0, filesize) == "d772b88b216ec851e64b10abf310c7705d234b73c466510d8645b76da024c604"
}

rule MalwareBazaar_Snowlight_058_1d1ca98b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427"
    family = "Snowlight"
    file_name = "1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:07:27"
  condition:
    hash.sha256(0, filesize) == "1d1ca98b456e1d24ce0c9857d14eb94d67f84f35c20ca6f860613761fcf47427"
}

rule MalwareBazaar_njrat_059_454bf7f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa"
    family = "njrat"
    file_name = "454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa.exe"
    file_type = "exe"
    first_seen = "2026-12-19 02:07:18"
  condition:
    hash.sha256(0, filesize) == "454bf7f117db95b19dd0fac2857dc6f9900b95d2c4b22231fe10e912929cc1aa"
}

rule MalwareBazaar_Snowlight_060_da182033
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf"
    family = "Snowlight"
    file_name = "da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:06:08"
  condition:
    hash.sha256(0, filesize) == "da1820337b1268d29a2d0f7838efd9887878b19ab4e38a01bb5d57376c975edf"
}

rule MalwareBazaar_Snowlight_061_fce14469
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b"
    family = "Snowlight"
    file_name = "fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:06:03"
  condition:
    hash.sha256(0, filesize) == "fce1446999d2f677531c890fb847103e44f50f994a7220a9e429c02318cd802b"
}

rule MalwareBazaar_Snowlight_062_da7602a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775"
    family = "Snowlight"
    file_name = "da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775.elf"
    file_type = "elf"
    first_seen = "2026-12-19 02:05:59"
  condition:
    hash.sha256(0, filesize) == "da7602a64426a43c743d2e5a09bdf5762accc92c785aca5f46522ac7c33c2775"
}

rule MalwareBazaar_Prometei_063_d7758d16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7758d1629ca16941cbafc147dcc880a478ba40172fc48b05b4071f7a582be52"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 02:04:04"
  condition:
    hash.sha256(0, filesize) == "d7758d1629ca16941cbafc147dcc880a478ba40172fc48b05b4071f7a582be52"
}

rule MalwareBazaar_WARDENStealer_064_161aafd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e"
    family = "WARDENStealer"
    file_name = "161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e.msi"
    file_type = "msi"
    first_seen = "2026-12-19 02:03:21"
  condition:
    hash.sha256(0, filesize) == "161aafd52fbe5db4d9d14b2a3e301d6d088d763ac355e3ba1d4cd6f16876f58e"
}

rule MalwareBazaar_Prometei_065_44ca7e35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44ca7e350bc53533d87092f4b405ef80f4a1c7a235f1af21abfc2aa02f085ecd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 02:03:05"
  condition:
    hash.sha256(0, filesize) == "44ca7e350bc53533d87092f4b405ef80f4a1c7a235f1af21abfc2aa02f085ecd"
}

rule MalwareBazaar_VisionBot_066_057affee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "057affee3e296fba2fb9af22877d5c9c530f1041c5c7cb8f1cc9ced83fff5dec"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-19 02:02:08"
  condition:
    hash.sha256(0, filesize) == "057affee3e296fba2fb9af22877d5c9c530f1041c5c7cb8f1cc9ced83fff5dec"
}

rule MalwareBazaar_VisionBot_067_440e28b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "440e28b5769f94c947ba316ed3eebe2a1d46eb0ee435c3f7e4eb20ba1b418226"
    family = "VisionBot"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-19 02:02:04"
  condition:
    hash.sha256(0, filesize) == "440e28b5769f94c947ba316ed3eebe2a1d46eb0ee435c3f7e4eb20ba1b418226"
}

rule MalwareBazaar_unknown_068_e61d00a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e61d00a89fb7244ab6bb91ac510081a0e8674b06c7232a5d0850283c7951971f"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2026-12-19 01:58:10"
  condition:
    hash.sha256(0, filesize) == "e61d00a89fb7244ab6bb91ac510081a0e8674b06c7232a5d0850283c7951971f"
}

rule MalwareBazaar_Prometei_069_38a0b595
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "38a0b5958b42147250341a53771fff76134ff599f64881b0e40d9347a81a2a9d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:15"
  condition:
    hash.sha256(0, filesize) == "38a0b5958b42147250341a53771fff76134ff599f64881b0e40d9347a81a2a9d"
}

rule MalwareBazaar_VisionBot_070_c5e15c25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5e15c259707be0dd47ff492a95b5fe53c80450402e4a2342b725227ac695325"
    family = "VisionBot"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:12"
  condition:
    hash.sha256(0, filesize) == "c5e15c259707be0dd47ff492a95b5fe53c80450402e4a2342b725227ac695325"
}

rule MalwareBazaar_VisionBot_071_74e17c9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74e17c9ec8c7c006589096bbd826031a364f831ec5a8d3e8c0b6b52b44633f6a"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:09"
  condition:
    hash.sha256(0, filesize) == "74e17c9ec8c7c006589096bbd826031a364f831ec5a8d3e8c0b6b52b44633f6a"
}

rule MalwareBazaar_Mirai_072_385f12a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "385f12a494accfcc5fa4bdb2ab4ad5bf3e968d74193392584315bcd5d37cebe5"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:06"
  condition:
    hash.sha256(0, filesize) == "385f12a494accfcc5fa4bdb2ab4ad5bf3e968d74193392584315bcd5d37cebe5"
}

rule MalwareBazaar_Mirai_073_c5b58104
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5b5810480b0fe97b9c90fec893dd63b7f247694ab667f70c00e400b27509948"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-19 01:57:04"
  condition:
    hash.sha256(0, filesize) == "c5b5810480b0fe97b9c90fec893dd63b7f247694ab667f70c00e400b27509948"
}

rule MalwareBazaar_unknown_074_52aaca21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "52aaca210f04fe41fdf373a16aac8fb21faadaef1547f0b352e100409c36cf0a"
    family = "unknown"
    file_name = "fleetd-amd64"
    file_type = "elf"
    first_seen = "2026-12-19 01:56:32"
  condition:
    hash.sha256(0, filesize) == "52aaca210f04fe41fdf373a16aac8fb21faadaef1547f0b352e100409c36cf0a"
}

rule MalwareBazaar_Mirai_075_435e1a7c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "435e1a7cf048b4b6081310f2c5c511915b1872ff11f9dbc3f24cb085989bc264"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-19 01:53:10"
  condition:
    hash.sha256(0, filesize) == "435e1a7cf048b4b6081310f2c5c511915b1872ff11f9dbc3f24cb085989bc264"
}

rule MalwareBazaar_VisionBot_076_761543c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "761543c631a083fc563a1186a1b8c89dfa6dd2b716378eff544197df8f1167ba"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-19 01:53:07"
  condition:
    hash.sha256(0, filesize) == "761543c631a083fc563a1186a1b8c89dfa6dd2b716378eff544197df8f1167ba"
}

rule MalwareBazaar_VisionBot_077_def2dda8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "def2dda8103d69ae14120b0f06c2e0febaf73e9995f3cd8b218c8321fbec417d"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:23"
  condition:
    hash.sha256(0, filesize) == "def2dda8103d69ae14120b0f06c2e0febaf73e9995f3cd8b218c8321fbec417d"
}

rule MalwareBazaar_Mirai_078_a156e7c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:15"
  condition:
    hash.sha256(0, filesize) == "a156e7c7e54ea96b893bf7e17a2665ddf166a0bda7595c673a7fc3825eda7851"
}

rule MalwareBazaar_Prometei_079_41199888
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "411998887634cb7f07bff2362f29d575e097c726845005e07a9430ed7080bf22"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:12"
  condition:
    hash.sha256(0, filesize) == "411998887634cb7f07bff2362f29d575e097c726845005e07a9430ed7080bf22"
}

rule MalwareBazaar_VisionBot_080_35d0467c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35d0467c074a9b6826767700c37756e674db5aa508d8f667069c21cdba757afd"
    family = "VisionBot"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:10"
  condition:
    hash.sha256(0, filesize) == "35d0467c074a9b6826767700c37756e674db5aa508d8f667069c21cdba757afd"
}

rule MalwareBazaar_Mirai_081_a33fb011
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a33fb011656afad405972a236a2be04599fbd82351484e1ae5eb92635028ecad"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:06"
  condition:
    hash.sha256(0, filesize) == "a33fb011656afad405972a236a2be04599fbd82351484e1ae5eb92635028ecad"
}

rule MalwareBazaar_VisionBot_082_2eb08577
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2eb08577f1d2e9f0159693dbdcd657f90bbbe7b90c5f42062f01fabac9d7fb96"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-19 01:52:04"
  condition:
    hash.sha256(0, filesize) == "2eb08577f1d2e9f0159693dbdcd657f90bbbe7b90c5f42062f01fabac9d7fb96"
}

rule MalwareBazaar_VisionBot_083_5861e2d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5861e2d97bb9d6517f306897c906b346fab15c05aa1d1cdb535103ab8766563c"
    family = "VisionBot"
    file_name = "kworker_u8"
    file_type = "elf"
    first_seen = "2026-12-19 01:50:06"
  condition:
    hash.sha256(0, filesize) == "5861e2d97bb9d6517f306897c906b346fab15c05aa1d1cdb535103ab8766563c"
}

rule MalwareBazaar_VisionBot_084_2cdb41ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cdb41ea2117279f40135e6d54f72f6278538a768737816c09438ea63dc8dbf2"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-19 01:49:22"
  condition:
    hash.sha256(0, filesize) == "2cdb41ea2117279f40135e6d54f72f6278538a768737816c09438ea63dc8dbf2"
}

rule MalwareBazaar_VisionBot_085_2bb7a555
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bb7a555885b59b984ef68ff5583e895078c0ca04c8e5b71b1a87e85c4a69aa9"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-19 01:49:06"
  condition:
    hash.sha256(0, filesize) == "2bb7a555885b59b984ef68ff5583e895078c0ca04c8e5b71b1a87e85c4a69aa9"
}

rule MalwareBazaar_VisionBot_086_6acc84bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6acc84bc8f384e019985335d12045fcfc5de0559442df39a58e9917f311e4c26"
    family = "VisionBot"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-19 01:49:03"
  condition:
    hash.sha256(0, filesize) == "6acc84bc8f384e019985335d12045fcfc5de0559442df39a58e9917f311e4c26"
}

rule MalwareBazaar_Prometei_087_5fdb6bfb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fdb6bfb8f76325a15f59097bfd6857e66872c6d0af171eceb18f77dd3b5347c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:46:08"
  condition:
    hash.sha256(0, filesize) == "5fdb6bfb8f76325a15f59097bfd6857e66872c6d0af171eceb18f77dd3b5347c"
}

rule MalwareBazaar_Mirai_088_f052fabe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f052fabe1e114b55566fc1985f5d083d8e1ad39db6a6c2860fd97fe9e2a6d7b4"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-19 01:46:06"
  condition:
    hash.sha256(0, filesize) == "f052fabe1e114b55566fc1985f5d083d8e1ad39db6a6c2860fd97fe9e2a6d7b4"
}

rule MalwareBazaar_Mirai_089_99ab90c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99ab90c5a8d9c574df97fe85761b28a4ed41861d5bd8cc4be2bce90101b5dfa0"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-19 01:46:03"
  condition:
    hash.sha256(0, filesize) == "99ab90c5a8d9c574df97fe85761b28a4ed41861d5bd8cc4be2bce90101b5dfa0"
}

rule MalwareBazaar_VisionBot_090_ccda50c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ccda50c65b73d05d5f71092e87a0b55d5b4555ea8f8d8eecf026bbae91793cd3"
    family = "VisionBot"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-19 01:43:06"
  condition:
    hash.sha256(0, filesize) == "ccda50c65b73d05d5f71092e87a0b55d5b4555ea8f8d8eecf026bbae91793cd3"
}

rule MalwareBazaar_Mirai_091_00d0494b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00d0494b7f72b216e7bd002b771a83bcd0cc424110c02c4af884a3274181817b"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-19 01:42:10"
  condition:
    hash.sha256(0, filesize) == "00d0494b7f72b216e7bd002b771a83bcd0cc424110c02c4af884a3274181817b"
}

rule MalwareBazaar_Prometei_092_b258861a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b258861a812742fe6df917732df6ed36530e7fb3a7948c646793993eb12742fd"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:42:07"
  condition:
    hash.sha256(0, filesize) == "b258861a812742fe6df917732df6ed36530e7fb3a7948c646793993eb12742fd"
}

rule MalwareBazaar_Prometei_093_3ab13741
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ab13741cc8b2d4d5ac560d87b97e987dde61380d82e244c7afe58ae50230405"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-19 01:42:05"
  condition:
    hash.sha256(0, filesize) == "3ab13741cc8b2d4d5ac560d87b97e987dde61380d82e244c7afe58ae50230405"
}

rule MalwareBazaar_VisionBot_094_1ff0e01a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ff0e01a835aa32208053bb92a3448fd8b3ebcd270039a16cbdae60835a8af7c"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-19 01:40:04"
  condition:
    hash.sha256(0, filesize) == "1ff0e01a835aa32208053bb92a3448fd8b3ebcd270039a16cbdae60835a8af7c"
}

rule MalwareBazaar_VisionBot_095_7317ec75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e"
    family = "VisionBot"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:31"
  condition:
    hash.sha256(0, filesize) == "7317ec7556b436458ed73b69b5150fc2870601d10783562eb603c4c337e2c52e"
}

rule MalwareBazaar_VisionBot_096_8a332198
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a33219812029245b15290307c8c8d4ca84ca9d77e5e733f7d495e0c941bb40a"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:26"
  condition:
    hash.sha256(0, filesize) == "8a33219812029245b15290307c8c8d4ca84ca9d77e5e733f7d495e0c941bb40a"
}

rule MalwareBazaar_unknown_097_6bbe601d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bbe601d3428c3834e8deb3fa2346b46e03bbd5445651a3450ac8d4d82d26934"
    family = "unknown"
    file_name = "dl.sh"
    file_type = "sh"
    first_seen = "2026-12-19 01:37:14"
  condition:
    hash.sha256(0, filesize) == "6bbe601d3428c3834e8deb3fa2346b46e03bbd5445651a3450ac8d4d82d26934"
}

rule MalwareBazaar_VisionBot_098_cb1bcc11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb1bcc11f36e297bb0afa0780c415ef2a75b47c5092169fdc199ae09e32dd00e"
    family = "VisionBot"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:10"
  condition:
    hash.sha256(0, filesize) == "cb1bcc11f36e297bb0afa0780c415ef2a75b47c5092169fdc199ae09e32dd00e"
}

rule MalwareBazaar_VisionBot_099_404e6bb8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "404e6bb88937f70877073ef5ce637f4aa2b0bbf2e092d405c5bd535130edf23d"
    family = "VisionBot"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:07"
  condition:
    hash.sha256(0, filesize) == "404e6bb88937f70877073ef5ce637f4aa2b0bbf2e092d405c5bd535130edf23d"
}

rule MalwareBazaar_VisionBot_100_dda8a667
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dda8a667a146e47c727dad9e9b7bc2e4c54fad6a89c2597c5e3909704a9b4ce7"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-19 01:37:04"
  condition:
    hash.sha256(0, filesize) == "dda8a667a146e47c727dad9e9b7bc2e4c54fad6a89c2597c5e3909704a9b4ce7"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
