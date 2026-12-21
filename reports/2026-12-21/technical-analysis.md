# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-21

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 677 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 677 |
| Unique family labels | 11 |
| Unique file types | 8 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 43 |
| VisionBot | 27 |
| Mirai | 10 |
| Prometei | 5 |
| ConnectWise | 5 |
| RustyStealer | 3 |
| Hajime | 3 |
| WannaCry | 1 |
| Loki | 1 |
| Meterpreter | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 54 |
| exe | 33 |
| zip | 4 |
| sh | 3 |
| msi | 2 |
| apk | 2 |
| dll | 1 |
| macho | 1 |

## Per-Sample Analysis

### Sample 1: `c36776d60ad932d4`

| Field | Value |
|---|---|
| SHA-256 | `c36776d60ad932d40efd25dd407b634443a2056a7fc268aad8629805be3886ed` |
| Family label | `unknown` |
| File name | `Bооtsехеc64.exe` |
| File type | `exe` |
| First seen | `2026-12-21 05:52:22` |
| Reporter | `AmadeyHunter` |
| Tags | `exe, remus, remusstealer, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38282c14ed8df2a854cac3eb6cb5df24` |
| SHA-1 | `13b073083a1c3b748efca82817f4e7ccacfdff34` |
| SHA-256 | `c36776d60ad932d40efd25dd407b634443a2056a7fc268aad8629805be3886ed` |
| SHA3-384 | `c2ebc574323957c45806a76096a1cc14ba1cb9ff7b92e5434867b6978316b94a48d70591f93403c151b6fb4e6b8c5368` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T16DB75B47699152F8C5AAD734C1B64232B670B84CD73637E75E80EB702F727D0AA79B80` |
| SSDEEP | `49152:hrFJ0X0oe3FrQcxziwzj5GwPpr9R2AnYmkanFIh93U3P0hNycljhWJr0x9H23VNd:L8NZPIrCivP0URjd1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_c36776d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c36776d60ad932d40efd25dd407b634443a2056a7fc268aad8629805be3886ed"
    family = "unknown"
    file_name = "Bооtsехеc64.exe"
    file_type = "exe"
    first_seen = "2026-12-21 05:52:22"
  condition:
    hash.sha256(0, filesize) == "c36776d60ad932d40efd25dd407b634443a2056a7fc268aad8629805be3886ed"
}
```

### Sample 2: `52a595ae77666dea`

| Field | Value |
|---|---|
| SHA-256 | `52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7` |
| Family label | `unknown` |
| File name | `52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7.exe` |
| File type | `exe` |
| First seen | `2026-12-21 05:41:18` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ccee3f4c68d045eb5fa362f5dcc0df8a` |
| SHA-1 | `ff7b72b2ccbe50d8f412ee3c5f38b6a95e672b9e` |
| SHA-256 | `52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7` |
| SHA3-384 | `13026fa5c82d7ea6428b767baa709e6b285bb9ef3d3bb7bab8524dcb4271495b92635de696611c4225548c6e9689c31a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C63609487650B58EC61FCE73A9D45C60EF607CAF470BF20B68973AEC592D58ACF940A1` |
| SSDEEP | `49152:GlaJqW1w+3uJ1X4eTk/V/zMrfaNPhFc3PtaGromFp8f5aJcghFS:5nwx45hE+PhutaGkcp8foC` |
| ICON-DHASH | `b671f0f4d4d2e2e5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_52a595ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7"
    family = "unknown"
    file_name = "52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7.exe"
    file_type = "exe"
    first_seen = "2026-12-21 05:41:18"
  condition:
    hash.sha256(0, filesize) == "52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7"
}
```

### Sample 3: `c4416a19f8f93a8f`

| Field | Value |
|---|---|
| SHA-256 | `c4416a19f8f93a8f7f5cfdcb061a44cfccd307706118fbd54b63fc353d1802f4` |
| Family label | `unknown` |
| File name | `enable-shader.zip` |
| File type | `zip` |
| First seen | `2026-12-21 05:33:09` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, dropbox, infostealer, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2ed9abe59b5a42a427a0f9ec0243270` |
| SHA-1 | `de376d0c52bc7e42c9c01b2be94c552ec9a08663` |
| SHA-256 | `c4416a19f8f93a8f7f5cfdcb061a44cfccd307706118fbd54b63fc353d1802f4` |
| SHA3-384 | `f1f552c608469086768971a762713ad98d68407df9fc5c3d6c47875cbbf41c7e6e0cda8d42cf66ff698a48a4b397c6fd` |
| TLSH | `T1309302E8C22AE03DF03A5ABB2D9105446F929D5C69BCF52E150E566128CF6F60F125CF` |
| SSDEEP | `1536:875vSy9gTqJtE6odz+ASxDdsj+gC1unf+k+YN35/PMBwcYsubhMpr6K9U:8NvSy9guJh4+Ns+P455MLehMn9U` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_c4416a19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4416a19f8f93a8f7f5cfdcb061a44cfccd307706118fbd54b63fc353d1802f4"
    family = "unknown"
    file_name = "enable-shader.zip"
    file_type = "zip"
    first_seen = "2026-12-21 05:33:09"
  condition:
    hash.sha256(0, filesize) == "c4416a19f8f93a8f7f5cfdcb061a44cfccd307706118fbd54b63fc353d1802f4"
}
```

### Sample 4: `5c4319e8b946ca13`

| Field | Value |
|---|---|
| SHA-256 | `5c4319e8b946ca134dff3d22ee7ce6d7cdbe6cc73796132961fb1965194ec672` |
| Family label | `unknown` |
| File name | `copy-game.zip` |
| File type | `zip` |
| First seen | `2026-12-21 05:33:03` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, dropbox, infostealer, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `805c37f242b813d739aee9f3cdd94153` |
| SHA-1 | `ead548d03d8949967546b028fb68bef8b5bcf165` |
| SHA-256 | `5c4319e8b946ca134dff3d22ee7ce6d7cdbe6cc73796132961fb1965194ec672` |
| SHA3-384 | `2f8fc41a6caa12a0d6a7c599ae8151841779522a76bd05826fdff42e5bc95abcbb7b36acdc49826f4fce5de4d8b40b5d` |
| TLSH | `T17E93120DC07DE669E207C97702F3998A2D754135E3C4733D1264B4656AF91EB0B825BF` |
| SSDEEP | `1536:3S7M2CKKiRvDJM6Zu4tdodz+ASxDdswjrSfG5wGzyomNsw9FPj0F/NyUqXuuguKT:3QscdZX4+Ntrjf+RPFPj0HyRuu9K7Xeo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_5c4319e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c4319e8b946ca134dff3d22ee7ce6d7cdbe6cc73796132961fb1965194ec672"
    family = "unknown"
    file_name = "copy-game.zip"
    file_type = "zip"
    first_seen = "2026-12-21 05:33:03"
  condition:
    hash.sha256(0, filesize) == "5c4319e8b946ca134dff3d22ee7ce6d7cdbe6cc73796132961fb1965194ec672"
}
```

### Sample 5: `ad9e68dc6ccb6753`

| Field | Value |
|---|---|
| SHA-256 | `ad9e68dc6ccb6753ba4f48d677a4b979ab28c8fdc2baf6480f02d6912129845b` |
| Family label | `unknown` |
| File name | `TrojanDownloader.exe` |
| File type | `exe` |
| First seen | `2026-12-21 05:24:24` |
| Reporter | `Kejult` |
| Tags | `downloader, exe, trojan` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc14f5d109b3c94b7f784a51c8b7c2e9` |
| SHA-1 | `16f4a6cdb7296ef3265cc207dfe14e2945fc0b64` |
| SHA-256 | `ad9e68dc6ccb6753ba4f48d677a4b979ab28c8fdc2baf6480f02d6912129845b` |
| SHA3-384 | `0d2d45d473bfa94e2d70d324fd7680669c62c30269ca2d4aa42d4e15a9960ca88759d19fb25716fafc8ac92cdcaa2fd5` |
| IMPHASH | `e3e80a143805ea18936c8f612e25d363` |
| TLSH | `T1FF963366B3E559F4FDB7E13C9A220668A7723C410721D5EB02D88B523E336F42935B63` |
| SSDEEP | `196608:nr2eZCVurHQ/uhHToAUPNfGU5vXvgdFxPL8dIOZ+:nUu0mhHTodRGkXkFNQPA` |
| ICON-DHASH | `c6c2ccc4f4e0e0f8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_ad9e68dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad9e68dc6ccb6753ba4f48d677a4b979ab28c8fdc2baf6480f02d6912129845b"
    family = "unknown"
    file_name = "TrojanDownloader.exe"
    file_type = "exe"
    first_seen = "2026-12-21 05:24:24"
  condition:
    hash.sha256(0, filesize) == "ad9e68dc6ccb6753ba4f48d677a4b979ab28c8fdc2baf6480f02d6912129845b"
}
```

### Sample 6: `8e62fc18d81c7c5a`

| Field | Value |
|---|---|
| SHA-256 | `8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6` |
| Family label | `unknown` |
| File name | `8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6` |
| File type | `elf` |
| First seen | `2026-12-21 05:03:20` |
| Reporter | `anonymous` |
| Tags | `cowrie, elf, honeypot, MIPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ed54a8f0aa13c3806ebfbb2c79d0842` |
| SHA-1 | `47265d3797256d797940b88ee67c313c2365584a` |
| SHA-256 | `8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6` |
| SHA3-384 | `f308d271f585eccafec22e66da30e18a03ec8078e7b6e526cf328ee6c190a8edb26710317f22706b42eddd28978bd412` |
| TLSH | `T16DD0A9CF8B3003D2E100FA38091382072B1B49888351020EF6147291EFC470E0AAA190` |
| SSDEEP | `6:BBAAlbpzk1b62R/8HAVmIEHl5xP+EF5xCX5quaE:BBAYzk1b6U/wsg5x2g5xCX5jP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_8e62fc18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6"
    family = "unknown"
    file_name = "8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6"
    file_type = "elf"
    first_seen = "2026-12-21 05:03:20"
  condition:
    hash.sha256(0, filesize) == "8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6"
}
```

### Sample 7: `17bf0469539a699c`

| Field | Value |
|---|---|
| SHA-256 | `17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8` |
| Family label | `Prometei` |
| File name | `17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8` |
| File type | `elf` |
| First seen | `2026-12-21 04:49:42` |
| Reporter | `c2hunter` |
| Tags | `elf, Prometei, wraith` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43ee129384c51ebcfc0ecab918359bca` |
| SHA-1 | `2c69f1423ec295eca5d025089d91c451e42e6885` |
| SHA-256 | `17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8` |
| SHA3-384 | `267873c187fd6d4a1321f5b2740df3d42090f5dff4c45656586f119ae25f5aa3449ebb96627e7d1dfedf55b74a21a854` |
| TLSH | `T168A4237EBAE3213FF8259970770F75CAD010A0E89A6F0A7B931C6A138B3D4525D75872` |
| SSDEEP | `12288:qooQepOXnbyu+aDL9nS19GEMFz3D9p4FRVeTm7H8Vaa1:zo7peVVnSizT9pqHoVaa1` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_007_17bf0469
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8"
    family = "Prometei"
    file_name = "17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8"
    file_type = "elf"
    first_seen = "2026-12-21 04:49:42"
  condition:
    hash.sha256(0, filesize) == "17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8"
}
```

### Sample 8: `84b33e9ea50f8768`

| Field | Value |
|---|---|
| SHA-256 | `84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1` |
| Family label | `Prometei` |
| File name | `k.php` |
| File type | `elf` |
| First seen | `2026-12-21 04:17:48` |
| Reporter | `adliwahid` |
| Tags | `Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa6695e59cf01ba0cbf741703cad6479` |
| SHA-1 | `a7b7084ab92cf15ebd8ac8413d5f65c7ca4e8a6f` |
| SHA-256 | `84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1` |
| SHA3-384 | `1529f1ed2061a684d84ae9298164dfcea5a4977d601c014d8e6567c5f9cfe42336a4c82bcfa874e065e0b24965479038` |
| TLSH | `T111556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS+:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_008_84b33e9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1"
    family = "Prometei"
    file_name = "k.php"
    file_type = "elf"
    first_seen = "2026-12-21 04:17:48"
  condition:
    hash.sha256(0, filesize) == "84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1"
}
```

### Sample 9: `d523c937e05ee918`

| Field | Value |
|---|---|
| SHA-256 | `d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4` |
| Family label | `unknown` |
| File name | `d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6.zip` |
| File type | `zip` |
| First seen | `2026-12-21 04:14:24` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, telnet, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5371738b7fada9ba58bddae08c6a50ca` |
| SHA-1 | `8ca282ffad35f85ab745c9071d25dcd12be68866` |
| SHA-256 | `d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4` |
| SHA3-384 | `44688268ab3e3740afaf2e3b310d24dd394eba2d1badedd200f41571cee1d46957b2bcc9d2cc8c4c3549d4a147249e09` |
| TLSH | `T19321E9B0376C9B9BD55A2A768A4E2508D2B07524C1861AFC315C40A60C302617BD25C9` |
| SSDEEP | `24:1zLLnZuMYNopODXxPv4gDcSw8Naw4RSvjhoxnH6XlvV8cEunQwjLLlRzLLL:1rsLNwyZTw8Naw0Yho1H2lt81unQwjLD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_d523c937
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4"
    family = "unknown"
    file_name = "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6.zip"
    file_type = "zip"
    first_seen = "2026-12-21 04:14:24"
  condition:
    hash.sha256(0, filesize) == "d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4"
}
```

### Sample 10: `78dd3a2b3d3858dc`

| Field | Value |
|---|---|
| SHA-256 | `78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-21 04:11:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d2689b18f1cff2ade5dc158334ef335` |
| SHA-1 | `99b0885aed1500e800908e879a68dce34c4650df` |
| SHA-256 | `78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4` |
| SHA3-384 | `ee665abfac3c51ce8417559f71cbf5d2a8a78da00370b5f1dc2006d703f9fd2f32fc770efc50b232dd7ce273adbc1f7c` |
| TLSH | `T179C59E47F5B104ACD5AAC838834FE073E624B8954156763F3BC05B102F7AE669F4DBA2` |
| SSDEEP | `49152:Ml/PrVy6Fwk6hKXxysaeAVMYXzrBZwIU6inAbDt:oUVMx/a3RZP+up` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_78dd3a2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 04:11:03"
  condition:
    hash.sha256(0, filesize) == "78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4"
}
```

### Sample 11: `88e027b9573ac66a`

| Field | Value |
|---|---|
| SHA-256 | `88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547` |
| Family label | `WannaCry` |
| File name | `88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547` |
| File type | `dll` |
| First seen | `2026-12-21 04:11:01` |
| Reporter | `zam89` |
| Tags | `dll, honeypot, trojan.wannawannacry, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc8828bdaf3157ea4cd4d0cec391170c` |
| SHA-1 | `4f73007aa6b133eff2fd50493db6c24138da1abd` |
| SHA-256 | `88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547` |
| SHA3-384 | `361be16bd13b217bab6899af393fefba0eb5fec29f1b665a122d4a90b323bc149f1e1b7d22d56a55140245e2ca814180` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T196364A01D1E51AA0D9F20AF726BADB10933E6F45995BA66E1222510F0C77F0CDDE6F2C` |
| SSDEEP | `49152:JnAQqMSPbcBVv/1INRx+TSqTdX1HkQo6SAARdhnvxJM0H9:dDqPoBl1aRxcSUDk36SAEdhvxWa9` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_011_88e027b9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547"
    family = "WannaCry"
    file_name = "88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547"
    file_type = "dll"
    first_seen = "2026-12-21 04:11:01"
  condition:
    hash.sha256(0, filesize) == "88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547"
}
```

### Sample 12: `b42da3489c35c5cf`

| Field | Value |
|---|---|
| SHA-256 | `b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b` |
| Family label | `ConnectWise` |
| File name | `b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b.msi` |
| File type | `msi` |
| First seen | `2026-12-21 04:01:20` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8638c2ddd7e869605b9eed4c58242ab5` |
| SHA-1 | `b217836be6023602a419611bd3ff04246db66630` |
| SHA-256 | `b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b` |
| SHA3-384 | `3f68a11c791d19a3e0e306f69ac7a32a8cec3a722b6f396ce602247d186db3f28da360beb5fd6a04600afe3c79647ed8` |
| TLSH | `T1B8A6232027F99129F1FA0639EE3992B529767D14DB23C06F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:9MOo/K6Sdr3tTiCFKpj10wMOo/K6Sdr3t+MOo/K6Sdr3tFMOo/K6Sdr3t:9yK6cR1K70wyK6cUyK6c7yK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_012_b42da348
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b"
    family = "ConnectWise"
    file_name = "b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b.msi"
    file_type = "msi"
    first_seen = "2026-12-21 04:01:20"
  condition:
    hash.sha256(0, filesize) == "b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b"
}
```

### Sample 13: `b687bcc124e4cab1`

| Field | Value |
|---|---|
| SHA-256 | `b687bcc124e4cab1747616bf3edfaede073797c10af970f475ae48ff6a9dbaca` |
| Family label | `unknown` |
| File name | `e-Tax.apk` |
| File type | `apk` |
| First seen | `2026-12-21 04:00:12` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `770facc367bea0f1e6f004b7a47a76ad` |
| SHA-1 | `0f080362b476dfa36fec8eb0f2d7ce6780379781` |
| SHA-256 | `b687bcc124e4cab1747616bf3edfaede073797c10af970f475ae48ff6a9dbaca` |
| SHA3-384 | `2bfde0baf5776df9014f59c321c80e859a9406db1734e842db2e1963811189f4d0dd8c4d37f43aeeafcadd8a2a07fa07` |
| TLSH | `T16F67335BFFC8A87AC4F283350935A721650B9C31CB63A6C79914723C68F76D45E89ACC` |
| SSDEEP | `786432:sP1IOBtYX9v5It+nlL4xh7MS3aDHPOtbSr4S/YAlvZshdYrz/UHKM:sPvtYX9hG+nlL4/KIb0YAsPYraF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_b687bcc1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b687bcc124e4cab1747616bf3edfaede073797c10af970f475ae48ff6a9dbaca"
    family = "unknown"
    file_name = "e-Tax.apk"
    file_type = "apk"
    first_seen = "2026-12-21 04:00:12"
  condition:
    hash.sha256(0, filesize) == "b687bcc124e4cab1747616bf3edfaede073797c10af970f475ae48ff6a9dbaca"
}
```

### Sample 14: `25e23b1ac9e9689d`

| Field | Value |
|---|---|
| SHA-256 | `25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844` |
| Family label | `Loki` |
| File name | `972AD636D43B74B7E978226F86F46FE7.exe` |
| File type | `exe` |
| First seen | `2026-12-21 03:35:07` |
| Reporter | `abuse_ch` |
| Tags | `exe, Loki` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `972ad636d43b74b7e978226f86f46fe7` |
| SHA-1 | `0cb74638565749c9299145186523d7a61169ddf4` |
| SHA-256 | `25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844` |
| SHA3-384 | `01942050721d0ccaab88a67d9489a025c7cc30b26608c17e145e97691e28353f048d33e286ae06be1627cfa279e66522` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1255552331175C898CAE50435849D9A99169CBB02B4F6DDBF3ED263AA4F1422FD339DB0` |
| SSDEEP | `12288:NtRtL008lGvs8VU1E9ZUEHLE5d0R0jlVgRnDHR9X/JhNXU42a8T:NtRtwVGv0glErpuHPJb` |

#### Technical Assessment

- The sample is tracked as `Loki` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Loki_014_25e23b1a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844"
    family = "Loki"
    file_name = "972AD636D43B74B7E978226F86F46FE7.exe"
    file_type = "exe"
    first_seen = "2026-12-21 03:35:07"
  condition:
    hash.sha256(0, filesize) == "25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844"
}
```

### Sample 15: `3e82e2f593c14775`

| Field | Value |
|---|---|
| SHA-256 | `3e82e2f593c14775a374fbde41cd8f225896e0b4d1d10a159845e9c4b3b356c9` |
| Family label | `unknown` |
| File name | `3e82e2f593c14775.bin` |
| File type | `exe` |
| First seen | `2026-12-21 03:25:05` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `615dfe9d5f26d0d557668502228872c5` |
| SHA-1 | `4e9a59f0abf30d05357888b0b1e8f37868508600` |
| SHA-256 | `3e82e2f593c14775a374fbde41cd8f225896e0b4d1d10a159845e9c4b3b356c9` |
| SHA3-384 | `e307f61acd287af5af368d628107bbe24f61965f65c4a0523ba0913f90a5d2cedb38844e5f23e0e0c674cfc5475f0f31` |
| IMPHASH | `80af0fc8307a2f6f78c112065185fd04` |
| TLSH | `T187E53A0AAA7941E1C0BAD17CC583652BFC7134A6833267D776999B172F237E4E93E700` |
| SSDEEP | `24576:aI5Gasaa4tOwdCtskOl+QifvkDqnnkZxOXOfnLKIAeo2SCohwRvi/TGaTEGxmQl:aI5iec2/As2n6IOfnOVeo+oL/q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_3e82e2f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e82e2f593c14775a374fbde41cd8f225896e0b4d1d10a159845e9c4b3b356c9"
    family = "unknown"
    file_name = "3e82e2f593c14775.bin"
    file_type = "exe"
    first_seen = "2026-12-21 03:25:05"
  condition:
    hash.sha256(0, filesize) == "3e82e2f593c14775a374fbde41cd8f225896e0b4d1d10a159845e9c4b3b356c9"
}
```

### Sample 16: `fbe8c9ca858c35c0`

| Field | Value |
|---|---|
| SHA-256 | `fbe8c9ca858c35c0e0fea0129930134a6392f32239a592e8fa2b165249fd54da` |
| Family label | `unknown` |
| File name | `reborn.x86_64` |
| File type | `elf` |
| First seen | `2026-12-21 03:15:41` |
| Reporter | `PixelSlimepup` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01640970c38991c224b619b2ff6ddbd3` |
| SHA-1 | `f981e023d6fe40f2e7eaf2ec5fd1351f5fc1a224` |
| SHA-256 | `fbe8c9ca858c35c0e0fea0129930134a6392f32239a592e8fa2b165249fd54da` |
| SHA3-384 | `39f09e7fba8b81a95730eecf8f2e30b093d49aff59682c5b0b27a90229b215d6b3c56418757e5d3c1a91f293fa4a74da` |
| TLSH | `T12712A53393B068BDED55C4F04B3F221493F3F0DE46757F2268789662A80E7191A32156` |
| TELFHASH | `t1aaa00230d6296053078f2025c314ba21189351da45701d403b2d65dc1904d465d42811` |
| SSDEEP | `96:G5sYSYyGpDxPmzzt6FCQc4a40uDDikfaf2H3bRsOQ:Gs2lY6FCQc4b0u/ikfDH3d` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_fbe8c9ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbe8c9ca858c35c0e0fea0129930134a6392f32239a592e8fa2b165249fd54da"
    family = "unknown"
    file_name = "reborn.x86_64"
    file_type = "elf"
    first_seen = "2026-12-21 03:15:41"
  condition:
    hash.sha256(0, filesize) == "fbe8c9ca858c35c0e0fea0129930134a6392f32239a592e8fa2b165249fd54da"
}
```

### Sample 17: `c08d24847802ebbb`

| Field | Value |
|---|---|
| SHA-256 | `c08d24847802ebbb0f7621ed249fc7f08143d9406cb6f10fd75f779152a282fe` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-21 03:15:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df758b06f93d834e2141d1445fb79d88` |
| SHA-1 | `d35e81c495816c1c2f2f60924631a8cc1d4df068` |
| SHA-256 | `c08d24847802ebbb0f7621ed249fc7f08143d9406cb6f10fd75f779152a282fe` |
| SHA3-384 | `4bff918199791675acfd3422c6a271d9451ae7f04d26a247888b86bf1b9f3209f5e9dc61d0edbc2649fb4af078052872` |
| TLSH | `T197C59E47F5B104ACD5AAC838834FE073E624B8954156763F3BC05B102F7AE669F4DBA2` |
| SSDEEP | `49152:Ml/PrVy6Fwk6hKXxysaeAVMYXzrBZwIU6inAbDB:oUVMx/a3RZP+ul` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_c08d2484
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c08d24847802ebbb0f7621ed249fc7f08143d9406cb6f10fd75f779152a282fe"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 03:15:04"
  condition:
    hash.sha256(0, filesize) == "c08d24847802ebbb0f7621ed249fc7f08143d9406cb6f10fd75f779152a282fe"
}
```

### Sample 18: `2e258b55d5bca676`

| Field | Value |
|---|---|
| SHA-256 | `2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4` |
| Family label | `unknown` |
| File name | `2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4.exe` |
| File type | `exe` |
| First seen | `2026-12-21 03:08:45` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1489ed0fdc1702fd85b347b7aae2792c` |
| SHA-1 | `00704473a5be66e675f76a00622500f030cd401a` |
| SHA-256 | `2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4` |
| SHA3-384 | `813d326476c9f76c0e234d5c881b2ada8cbb57875d65cfce1833f63731b7d9d2110ce1c9f2d6c3177739912b57952c5f` |
| TLSH | `T161E5233867A90C59E98766B218215191DB38F1DBC948BC4A3BAC01CC9F4D5CCD9B1EFB` |
| SSDEEP | `49152:D0DniEzRiM24m5sJGWHZYOVN1FSk1/N0jcSBBY9QyBIl2s3ztwkK97XOec4wD:DynnV04/YQNGg0ZIfXs3pw3975c4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_2e258b55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4"
    family = "unknown"
    file_name = "2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4.exe"
    file_type = "exe"
    first_seen = "2026-12-21 03:08:45"
  condition:
    hash.sha256(0, filesize) == "2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4"
}
```

### Sample 19: `53e6f3c3cc9a8018`

| Field | Value |
|---|---|
| SHA-256 | `53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd` |
| Family label | `unknown` |
| File name | `53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd.elf` |
| File type | `elf` |
| First seen | `2026-12-21 03:03:36` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bb3d092d764fb87d09f2d246c0cdca44` |
| SHA-1 | `91405b64f065aaee994f3653e510556be6df4fba` |
| SHA-256 | `53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd` |
| SHA3-384 | `0f94b47172dc497b73fddbfef0fbdf8def4d596b7ad57764b0abfe932f24385c856ecf9e9d9b7625a23daa8baf5e182e` |
| TLSH | `T19CC58D07F6A104A8D9AECC74C34FA173E769B4854326776B6FD49B002F2AE909F1DB11` |
| TELFHASH | `t180e262a6c7dc3f8c6bf4c3485285060facdd22a46234aed9df2e77c71a55662270d4b2` |
| SSDEEP | `49152:NzmDHliZl/djIU6iHmkjmszRARx1XEfZQiomK372d32VqFhnSOFHw:1s+GkCvz72aqFhRw` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_53e6f3c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd"
    family = "unknown"
    file_name = "53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd.elf"
    file_type = "elf"
    first_seen = "2026-12-21 03:03:36"
  condition:
    hash.sha256(0, filesize) == "53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd"
}
```

### Sample 20: `2abe75342be195fc`

| Field | Value |
|---|---|
| SHA-256 | `2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122` |
| Family label | `Mirai` |
| File name | `wj0s.arm64` |
| File type | `elf` |
| First seen | `2026-12-21 03:00:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eece287cdb50086b81e697990ac03381` |
| SHA-1 | `9640c30fbadcecf29e5d073dc5d0c45b35400f11` |
| SHA-256 | `2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122` |
| SHA3-384 | `eaafa834bd97fa598ebed3a8e2ecf4c47ecd6ccdd7715ae504c3f4de5a8836a0ea0cdaf9ad528b11b4919f913399a9e9` |
| TLSH | `T1C6457C69FE0F3882D3C6D2759B4E93D4702BB1BED16360A375C2010CD98DD9E86B29D9` |
| SSDEEP | `12288:B0abJsiQHFtPF6jWTCOCOoHyT9tekFgC9uqLAQ7q2I59zX7B:aabuHtQKg2t9FB9uqV7OL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_2abe7534
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122"
    family = "Mirai"
    file_name = "wj0s.arm64"
    file_type = "elf"
    first_seen = "2026-12-21 03:00:05"
  condition:
    hash.sha256(0, filesize) == "2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122"
}
```

### Sample 21: `859ba25a7fa4ed31`

| Field | Value |
|---|---|
| SHA-256 | `859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b` |
| Family label | `unknown` |
| File name | `859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:58:44` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8985d2dfaff822ad87bc37d5f54642e2` |
| SHA-1 | `acdefc46c58550bf82fb4d30d750ca4ad7c55ad4` |
| SHA-256 | `859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b` |
| SHA3-384 | `04aec772c2d715c4c2b9e426c9cf1569b1d881da368a13c5955d64bf6dff31deffcfdbd29c56a0cba2a90e72659ff8f3` |
| IMPHASH | `1a387c42740c4d428ba294316e0e4fff` |
| TLSH | `T13A3322D233D51CD9E569573941FB823136BDF5E086334B2B4120B2361E72E827EB672A` |
| SSDEEP | `768:MunNjIT3vHL+gJxcxzTyiIHdimj+aHceicdm:HnNkvL9xcxIH1L8S4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_859ba25a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b"
    family = "unknown"
    file_name = "859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:58:44"
  condition:
    hash.sha256(0, filesize) == "859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b"
}
```

### Sample 22: `49ed3fe96639210a`

| Field | Value |
|---|---|
| SHA-256 | `49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c` |
| Family label | `unknown` |
| File name | `49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:58:39` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e7374ede33b4dbe49c6beaed4b1d13d9` |
| SHA-1 | `8ec787fc1f45c57c8c5792ae895d9197350e53dc` |
| SHA-256 | `49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c` |
| SHA3-384 | `378c312af495d6531366bad26758d81830b8813a15457ed7d6e6e276fd76a51cc2cde6211204697e7d518a6a1927bc6a` |
| IMPHASH | `f791cd4a748ccd343b08474c3039d254` |
| TLSH | `T1B44331D673D50CD9E66A573841FB8231377DF9D086334B1B0120B2361E66E823EA772A` |
| SSDEEP | `768:5zo71v7BmWA8ufxf1P7mHv7Tvuc46XuGHite0DHd:do71v7B68Sxf1qHHWcYGMH9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_49ed3fe9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c"
    family = "unknown"
    file_name = "49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:58:39"
  condition:
    hash.sha256(0, filesize) == "49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c"
}
```

### Sample 23: `83ace6f5dc94fa47`

| Field | Value |
|---|---|
| SHA-256 | `83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389` |
| Family label | `unknown` |
| File name | `83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:58:35` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f842b9d4bca28e2d8a16f4bc9cf85899` |
| SHA-1 | `1a7daa4be6138ae71d77f356b8457836e130cac6` |
| SHA-256 | `83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389` |
| SHA3-384 | `0a9fbe07d75ef9ff4edc61b37583cdf7351ed33128cb32f98755298de857f65f1d633a86dfaaa817010197a27db49e75` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T137919646A3A48726E0BA8B7428F3431127B1F7508937C75DB8A8171D6C223544963EF1` |
| SSDEEP | `48:6hWTenJDIkp5APJsJV/a46b01cOulUv5qXSfbNtm:5enJDZpF/aIsSvbzNt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_83ace6f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389"
    family = "unknown"
    file_name = "83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:58:35"
  condition:
    hash.sha256(0, filesize) == "83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389"
}
```

### Sample 24: `a963d55c8b1a99f0`

| Field | Value |
|---|---|
| SHA-256 | `a963d55c8b1a99f01f4c5e5cdbe5ef4efa6011ee5d00f3d4104f6a2bdc562634` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-21 02:57:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7d60bf3a956adafa49919ec53680c38` |
| SHA-1 | `2a645fe25f3e03b200b5cd34b5c04c7ff495018d` |
| SHA-256 | `a963d55c8b1a99f01f4c5e5cdbe5ef4efa6011ee5d00f3d4104f6a2bdc562634` |
| SHA3-384 | `6b25e25c5d6bf81b1d837a4ce80d74129b09d54705d3ffaebfc87fa6d0f4975aaecbc924adbdaf14f1f0c958dd2e3673` |
| TLSH | `T10AC59E47F5B104ACD5AAC838834FE073E624B8954156763F3BC05B102F7AE669F4DBA2` |
| SSDEEP | `49152:Ml/PrVy6Fwk6hKXxysaeAVMYXzrBZwIU6inAbDP:oUVMx/a3RZP+ub` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_a963d55c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a963d55c8b1a99f01f4c5e5cdbe5ef4efa6011ee5d00f3d4104f6a2bdc562634"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 02:57:03"
  condition:
    hash.sha256(0, filesize) == "a963d55c8b1a99f01f4c5e5cdbe5ef4efa6011ee5d00f3d4104f6a2bdc562634"
}
```

### Sample 25: `92aa755e49e10ece`

| Field | Value |
|---|---|
| SHA-256 | `92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da` |
| Family label | `unknown` |
| File name | `92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:56:04` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bbf902c1ed9abf2dd9a40825f44d0a6a` |
| SHA-1 | `b3cdee49b1798ce2714c0297a97714f0c7d0ec8e` |
| SHA-256 | `92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da` |
| SHA3-384 | `6f624e0fb5a7ed4c2bc77aaa73ac347cf27cde8786bc11f3c216654c401be349976a1ba201feacfbc4a16a02896cefe7` |
| IMPHASH | `0eb759fbd2a649d90d1ef95763f1a704` |
| TLSH | `T148546CC5BBC69CEAC619463589EF43393738F6D016974B274938B2340E23AD1BEC7616` |
| SSDEEP | `3072:nCPJmM3d8bzmEoDSttB+NuJrHEqmxOQrEibcXgxM4r15pNiakQs3weSj:GJLA7plkJxOSb59zUSj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_92aa755e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da"
    family = "unknown"
    file_name = "92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:56:04"
  condition:
    hash.sha256(0, filesize) == "92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da"
}
```

### Sample 26: `f53e10b026592c6d`

| Field | Value |
|---|---|
| SHA-256 | `f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63` |
| Family label | `unknown` |
| File name | `f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:55:58` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `539f6c957bec5b97405bc455b651f2b5` |
| SHA-1 | `e7a26961a2831bd9fd2447e5942bdd8ddecfdaa3` |
| SHA-256 | `f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63` |
| SHA3-384 | `03c03a439ea7bceabe40564c814ac811cde81343ba6b911524b129d51bd5d9a457fdacebda2f3554f88a7978b066d7be` |
| IMPHASH | `f791cd4a748ccd343b08474c3039d254` |
| TLSH | `T1564342D673D50CD9E26A573841FB8231367DF9E086334B1B0530B2321E66E813EA672A` |
| SSDEEP | `768:dZJ9/Y/W1nuzxfCVbmHGUPuc46XuknBCte0DHd:F9/YynmxfC8Ht2cYkiH9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_f53e10b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63"
    family = "unknown"
    file_name = "f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:55:58"
  condition:
    hash.sha256(0, filesize) == "f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63"
}
```

### Sample 27: `459d4cd83b9997cb`

| Field | Value |
|---|---|
| SHA-256 | `459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e` |
| Family label | `unknown` |
| File name | `459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:53:29` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `183a9617dc4b0c7e29b5670f115bb1e5` |
| SHA-1 | `680accaf655d3d804d9aa1fd43a30d628b194840` |
| SHA-256 | `459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e` |
| SHA3-384 | `d21c953afd563887ea0e24122ba5f2241e42c12256f6da908f54928f36cee8c6e80b0639a2f08afd123f9f84fdbf98bd` |
| IMPHASH | `4f0ba62c14423794e06d9161d3d089b2` |
| TLSH | `T1D14322D273D55CD9E269573941FB8231367DF9E086334B1B0120B6321E72E863EA672A` |
| SSDEEP | `768:ZW18N2d/1yg4+pfWMQmHcPfwU4/0seicHd:y8NSn4sfWM5HAj4/0sS9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_459d4cd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e"
    family = "unknown"
    file_name = "459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:53:29"
  condition:
    hash.sha256(0, filesize) == "459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e"
}
```

### Sample 28: `004e276b8df76bf3`

| Field | Value |
|---|---|
| SHA-256 | `004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1` |
| Family label | `unknown` |
| File name | `004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:52:42` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4142d162a9f1f152367ff92e1bf992eb` |
| SHA-1 | `8695d5b5c9b0c9d2e9f4d2b25ab9a93e24f4ad0b` |
| SHA-256 | `004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1` |
| SHA3-384 | `c6f4594b130ee7b146c2339465070713e2188d2bf6cea670ac9d2c370d2fcba7f5d686270ee9e6cebe1674a6a6a75b00` |
| IMPHASH | `07277ffb424258a5dec4fde20ca32117` |
| TLSH | `T1A1546CC5BBC66CEAC619463589EF43293738F6D016974F274928B2340E23AD1BEC7617` |
| SSDEEP | `3072:03aUk0fjm82AZAStQud+NkfVxfI1krjib7qgkM4r15pKSyBV0B2k5Sj:0uY5QUWafI1HbU9IUSj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_004e276b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1"
    family = "unknown"
    file_name = "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:42"
  condition:
    hash.sha256(0, filesize) == "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1"
}
```

### Sample 29: `1c6e09dbd804e96a`

| Field | Value |
|---|---|
| SHA-256 | `1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a` |
| Family label | `unknown` |
| File name | `1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:52:37` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b815a55f94406df0c45e6d6aae08a42b` |
| SHA-1 | `eea2e81d80f5ee08785699a528bcdf6256be701f` |
| SHA-256 | `1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a` |
| SHA3-384 | `bbba2d511e8b63cd3cb21b6d5750942e4885257b189f886ca0a95c1e4e9623abfcb5b8878da3a5b7673344567382d278` |
| IMPHASH | `fb213f38df41b3005a3b41d2d7537f72` |
| TLSH | `T1AED3AE1778226EF9C4218030CA06BE56F8767E45073489FB53F6793D2E76BE19AB7600` |
| SSDEEP | `3072:qyJ2GNTuSUz1GDv7mBiRbqzQQKT7DpMOsckIm56jimTqUnxbeQ:qBeOz1gaBiRQ3m/pm/56jiGLR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_1c6e09db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a"
    family = "unknown"
    file_name = "1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:37"
  condition:
    hash.sha256(0, filesize) == "1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a"
}
```

### Sample 30: `f29f7035f1641e7d`

| Field | Value |
|---|---|
| SHA-256 | `f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941` |
| Family label | `unknown` |
| File name | `f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:52:33` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad83bb11772417a0251b858f40564615` |
| SHA-1 | `6ada18e48a0050fc088cc8fd69821a4a7e1b8b7a` |
| SHA-256 | `f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941` |
| SHA3-384 | `73bce81d77e935b129ae8632ac0391d615df37bd12a9535f1eeeb06899622f1c40412f3df21e983adc481e3a58ce5242` |
| IMPHASH | `4f0ba62c14423794e06d9161d3d089b2` |
| TLSH | `T1664342D273D50CD9E265573941FB8231367DF9E086334B2B4530B6361E62E823EA772A` |
| SSDEEP | `768:tAGdpI+BL+gUTfTJ0WPZmHtaTXj4DVkeicHd:yGdpI4LsfTJHUH2z4DVkS9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_f29f7035
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941"
    family = "unknown"
    file_name = "f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:33"
  condition:
    hash.sha256(0, filesize) == "f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941"
}
```

### Sample 31: `395a978d8af95074`

| Field | Value |
|---|---|
| SHA-256 | `395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d` |
| Family label | `unknown` |
| File name | `395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:52:27` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `249c5fd3aefeb5fc6292d37c1b29217c` |
| SHA-1 | `6288b5f6662a461ed51779c8b3f56b5016cf6202` |
| SHA-256 | `395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d` |
| SHA3-384 | `a4129dba285dd6b084e07d370ed78bd44dc071a0361817c8aa8240c99beb4009e7e7139eda4ad71b3adedb288c07f825` |
| IMPHASH | `36f6a13b3a50a98f0b4828ddbcca8454` |
| TLSH | `T12533170F3283A0ECC12AC97486E74F315B73F86541B56B2F43A9EA311D29D562F3A95C` |
| SSDEEP | `768:uyz+auzl4uQoEUU3wwb52cHQezlMm8+guyiMO4p7jZoQj00m4w22lRcaAB8bY:9zAlZhSlHQOhNujrmG2y8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_395a978d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d"
    family = "unknown"
    file_name = "395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:27"
  condition:
    hash.sha256(0, filesize) == "395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d"
}
```

### Sample 32: `a88c38eb3326b21c`

| Field | Value |
|---|---|
| SHA-256 | `a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329` |
| Family label | `unknown` |
| File name | `a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:51:10` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b92ebca2103a4684494a58da9f219edf` |
| SHA-1 | `d272738b95718002a3a398ea01f4ecb68c1f72db` |
| SHA-256 | `a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329` |
| SHA3-384 | `ab18d2618cec8a61528ac801d025786b73188287efc5103d0773474d97288e495c9cb35efd879bb32b7308587594fd9a` |
| IMPHASH | `d52a6c187274805816bc560c1416b66f` |
| TLSH | `T1AB847C2AD7A405BCE22790B9CE635D41E7767C0A03E15DDF07948EA25E37EE41B3A312` |
| SSDEEP | `6144:GUvTn82Hdpug4ZElyWZ1FSHEAj9xv2DbKA0RRKPnnXALr/YzXfDHcKipBgzF:JH1CiDbaRRewf/YLfCYF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_a88c38eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329"
    family = "unknown"
    file_name = "a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:51:10"
  condition:
    hash.sha256(0, filesize) == "a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329"
}
```

### Sample 33: `c04daf19d859f0e2`

| Field | Value |
|---|---|
| SHA-256 | `c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9` |
| Family label | `unknown` |
| File name | `c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:51:02` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3707a94629e2ae3d2a397fa339cf59f4` |
| SHA-1 | `6210bec28a72448e27927613e5ace5def48b3562` |
| SHA-256 | `c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9` |
| SHA3-384 | `59ebf09c3174e5b8d7badc5f1471494798c4f594707dec016e77ea9046020d2c6a5671c2d3e59c6881ed2488e3bdef2d` |
| IMPHASH | `582d97336734ce7292f94f618f540a22` |
| TLSH | `T1A5F4268336C76CFAD9531B3944EF53366734FEA08B6A8B674454E6320C236D0AE5BB50` |
| SSDEEP | `12288:Hd16QB9nS/4oFL5WmX/zrBb9GMQFMSHzi66W2b:qQLnSNF8GJkni66W2b` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_c04daf19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9"
    family = "unknown"
    file_name = "c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:51:02"
  condition:
    hash.sha256(0, filesize) == "c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9"
}
```

### Sample 34: `e5d55a9f8a8c58bb`

| Field | Value |
|---|---|
| SHA-256 | `e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e` |
| Family label | `RustyStealer` |
| File name | `e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:50:56` |
| Reporter | `Tuxxin` |
| Tags | `exe, RustyStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64ff1c52835688431bfe2ad8e0e7301b` |
| SHA-1 | `c678c766686783445436a464e710f32a621d2380` |
| SHA-256 | `e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e` |
| SHA3-384 | `8b94d2c033ec024a10ad95dfb98ce3c75a65b902118f3fd95768eac8f485b7f5ade0790ffc05b3c7f4536d4a7be13b15` |
| IMPHASH | `b1bc61341bbaa8aa09e49a4c054aa8d8` |
| TLSH | `T13E654C47D3A581FCC06DC478834AA637FA71BC8A4834B96F2BD44B222F65F509B1DB19` |
| SSDEEP | `24576:blr3Q+lOWw+i0cHnhwMpY03pJ93yhDTwIPV6g:RQ+EWNtcHhwMa03pJ9ChHwIPV` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_034_e5d55a9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e"
    family = "RustyStealer"
    file_name = "e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:50:56"
  condition:
    hash.sha256(0, filesize) == "e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e"
}
```

### Sample 35: `303b9ddfcbf541b9`

| Field | Value |
|---|---|
| SHA-256 | `303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8` |
| Family label | `RustyStealer` |
| File name | `303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:48:36` |
| Reporter | `Tuxxin` |
| Tags | `exe, RustyStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `75d62af3f6f3ffd6a3a9ff442ff85128` |
| SHA-1 | `149a4a6976fc2d6f88c785d5b1428f3302630433` |
| SHA-256 | `303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8` |
| SHA3-384 | `6d2eb8c236307623eb24e08c555027c7dd433dec6894faabb2b89432f6b35772961c793896a7945647aba2ad9979ca81` |
| IMPHASH | `b1bc61341bbaa8aa09e49a4c054aa8d8` |
| TLSH | `T149654C47D3A581FCC06DC478834AA637FA71BC8A4834B96F2BD44B222F65F509B1DB19` |
| SSDEEP | `24576:blr3Q+lOWw+i0cHnhwMpY03pJ93yhDTwIPV6gD:RQ+EWNtcHhwMa03pJ9ChHwIPVL` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_035_303b9ddf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8"
    family = "RustyStealer"
    file_name = "303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:48:36"
  condition:
    hash.sha256(0, filesize) == "303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8"
}
```

### Sample 36: `d03d1eb4ebb30f81`

| Field | Value |
|---|---|
| SHA-256 | `d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e` |
| Family label | `unknown` |
| File name | `d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:48:32` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2a1d7e82944d1ec79fe24dc64f61d080` |
| SHA-1 | `c2dcccc4613ce5c357d807fe9a869345e0e910ec` |
| SHA-256 | `d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e` |
| SHA3-384 | `6196b79546d6a04fd742f5d7a40e4a983067dfa1586ef56502e738f512f158c0c0117f03550f2bb08aa814c6be3d9afc` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T188564A03ECA545E9C0AAE23189779252BB71BC495B3123D72BA0F7382F76BD06E75350` |
| SSDEEP | `49152:KHYbyXT0MbaeCuv4zkTKm91+Qv41jO8vjbC2BpfQF3IFYVzKyNyzOfkfK7K9Kvm/:KQq33Wj5jW2/o7+q8mmr7E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_d03d1eb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e"
    family = "unknown"
    file_name = "d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:48:32"
  condition:
    hash.sha256(0, filesize) == "d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e"
}
```

### Sample 37: `0cbcba6e68aadc18`

| Field | Value |
|---|---|
| SHA-256 | `0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5` |
| Family label | `RustyStealer` |
| File name | `0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:48:26` |
| Reporter | `Tuxxin` |
| Tags | `exe, RustyStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fe3cdf23e3cb9abce0f3a1037646a095` |
| SHA-1 | `0f9afc3921f70fb267ea5189be77ec52d1bbe002` |
| SHA-256 | `0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5` |
| SHA3-384 | `2d5f3723469ead637d9a6de93ed07409c9545f5e95225d717abcba51ecd4db3c344d9167cfd69dec663de18da282ed98` |
| TLSH | `T12F654C43D3A581F8C06EC478834AAA33F772BC8A4835796F1BE44B612F25F509B1DB19` |
| SSDEEP | `24576:sH0XnKxVHhSsaKNwOM+Kp0Uw4ZFOvvgbdj:bnarSstNwJ+Kp0UfZFOvg` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_037_0cbcba6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5"
    family = "RustyStealer"
    file_name = "0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:48:26"
  condition:
    hash.sha256(0, filesize) == "0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5"
}
```

### Sample 38: `19a1c8626bef4d1f`

| Field | Value |
|---|---|
| SHA-256 | `19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1` |
| Family label | `unknown` |
| File name | `19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1` |
| File type | `exe` |
| First seen | `2026-12-21 02:45:35` |
| Reporter | `jstrosch` |
| Tags | `exe, x64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d91a2892b6b97c010dfad1b7a7ecdbf` |
| SHA-1 | `b06413a6c0181cf5adc1bad34ac52f109a22d204` |
| SHA-256 | `19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1` |
| SHA3-384 | `937f26c907393416424b27add589e4cd58b36ca1679e845da1637e814175d98d5a2df4fba515f531a7e449e1143449f1` |
| IMPHASH | `36f6a13b3a50a98f0b4828ddbcca8454` |
| TLSH | `T11533094B328365ECC22BCA7486E71E305B77F86540745B2F03E9DA311E29E563F3A958` |
| SSDEEP | `768:TSDOjMQp4YQoEUUUYKRDBH/ezlMS8+guycMO/ijqoQj01Aijk+8gxbY:4vQpjllFH/OFXajuzOoO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_19a1c862
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1"
    family = "unknown"
    file_name = "19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1"
    file_type = "exe"
    first_seen = "2026-12-21 02:45:35"
  condition:
    hash.sha256(0, filesize) == "19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1"
}
```

### Sample 39: `8c02e5407cb9a12e`

| Field | Value |
|---|---|
| SHA-256 | `8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56` |
| Family label | `unknown` |
| File name | `8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56` |
| File type | `exe` |
| First seen | `2026-12-21 02:44:07` |
| Reporter | `jstrosch` |
| Tags | `exe, x64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fbf56e238c5c391413e717aa8a4430cc` |
| SHA-1 | `932208e112bdaf3a77be54935b95c115b0b8e93b` |
| SHA-256 | `8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56` |
| SHA3-384 | `cbf5f96e381309f23cd38031d89c6568298434a6b15241ab8df37dcafd35868f7f3f34119e31df10c0d5eeaf475233ad` |
| IMPHASH | `36f6a13b3a50a98f0b4828ddbcca8454` |
| TLSH | `T15233194B328365ECC22BCA7486E71E305B77F86540745B2F03E9DA311E29E563F3A958` |
| SSDEEP | `768:6SolObMQp4YQoEUUUYKRDBH/ezlMS8+guycMO/ijqoQj01Aijk+agxbY:YBQpjllFH/OFXajuzOuO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_8c02e540
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56"
    family = "unknown"
    file_name = "8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56"
    file_type = "exe"
    first_seen = "2026-12-21 02:44:07"
  condition:
    hash.sha256(0, filesize) == "8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56"
}
```

### Sample 40: `d851b045cdb89d69`

| Field | Value |
|---|---|
| SHA-256 | `d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e` |
| Family label | `Meterpreter` |
| File name | `d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:43:40` |
| Reporter | `Tuxxin` |
| Tags | `exe, Meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d8cee45d37e86dd98c6be5964c7a1e9` |
| SHA-1 | `0a02ab7b28bdbc7cf25c18b63a2252bce62c72ac` |
| SHA-256 | `d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e` |
| SHA3-384 | `b436b21f60b48e782753c63ee4db3e057c4d15ea3f30cdd84b0eebfa74ad7964aca4e468e90980f589644702dbc34b4f` |
| IMPHASH | `a1bf23d2873e09bc84f44c621351223b` |
| TLSH | `T1F4447D5A37A408B9EAB7823ECA435A0AD7F178460751D7CF076447AB2F13BD1663E321` |
| SSDEEP | `3072:H8hKaLJW6+oDbuLWCWm44vq1DBKCgbgeuaTzCIwB0dL5AHBfyONqz3xDMLFcOb+U:HGK+tKRTuDBUKHBfvkz3CLmiuSsTC` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_040_d851b045
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e"
    family = "Meterpreter"
    file_name = "d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:43:40"
  condition:
    hash.sha256(0, filesize) == "d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e"
}
```

### Sample 41: `ffba046635fbaef1`

| Field | Value |
|---|---|
| SHA-256 | `ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41` |
| Family label | `unknown` |
| File name | `ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:43:34` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1434e561bb6d6f08e7fa314856aa374` |
| SHA-1 | `01467bb6b3ef8a20efb33775bc2d94b4a6efa4e5` |
| SHA-256 | `ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41` |
| SHA3-384 | `c5a64f48bcd279e3b103902f654a2afa85306702f793fb3e3a4f181f31a59d16d38f32519d7be0441d0762f97af826a4` |
| IMPHASH | `390c2885a6ed2b60329b6b797b12904b` |
| TLSH | `T1D1F53374F1184FE3E3D5A978309B226C230FAEB8866F406453955CCE27FA566F60B1D2` |
| SSDEEP | `98304:N+rjSaKZRtI+YdLfZPcOHEetjFXB8DfWgGRbKhe:N+rjyZRt4dDZPdHEel6fWRlKg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_ffba0466
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41"
    family = "unknown"
    file_name = "ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:43:34"
  condition:
    hash.sha256(0, filesize) == "ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41"
}
```

### Sample 42: `f71c465ec5d6585f`

| Field | Value |
|---|---|
| SHA-256 | `f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210` |
| Family label | `unknown` |
| File name | `f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:43:28` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e1467bf0bc5acd204a841b76105f362` |
| SHA-1 | `60c33d4d5360b846ff8e9e5bdc212a294f1ac082` |
| SHA-256 | `f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210` |
| SHA3-384 | `4186076024dcee334accf253d6849c3b5527fe8701a6ab1ba5073e48b7f6f399a8ead7267660aaa030e24715198bb96a` |
| IMPHASH | `3a3643ded1fedfee82a3324c3db3bf43` |
| TLSH | `T1FA569D26B7A401E8C87AC53CC6469A13E7F2B81A5370A7DB17B0567A1F336D45E3EB10` |
| SSDEEP | `98304:GqFp6S568NMyOefiH7cXdHkByf1WCseto4tMQXfXDox+Sxw427x2vHkZvfl3TDQU:GRC/NM0rDoxrix2PkZvdAv5n1gpgQ` |
| ICON-DHASH | `f8e4b4d959d6c678` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_f71c465e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210"
    family = "unknown"
    file_name = "f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:43:28"
  condition:
    hash.sha256(0, filesize) == "f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210"
}
```

### Sample 43: `e8456e551df65156`

| Field | Value |
|---|---|
| SHA-256 | `e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810` |
| Family label | `unknown` |
| File name | `e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810` |
| File type | `exe` |
| First seen | `2026-12-21 02:40:06` |
| Reporter | `jstrosch` |
| Tags | `exe, x64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ecfc36e9c095ef2247e84e5414ca76cc` |
| SHA-1 | `30c3fa0c81ec6aa41f520542f89cefc9ede5c324` |
| SHA-256 | `e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810` |
| SHA3-384 | `693b90fa9a503773c26964ceca83c7847390f86364cbd64aa54d2ea722ee919fcf55d3ea3d057738442bc893e1cbf62c` |
| IMPHASH | `36f6a13b3a50a98f0b4828ddbcca8454` |
| TLSH | `T122446DC2BBC2ACEAC115463589BB4329337DF6D007975B070939B2301E17AE5BE9761B` |
| SSDEEP | `3072:Dpjl/fKMu6cAPRgzvhzx+cfUBSiIS4G8TCUWiRCAJWVB9l:DLc+gzb+vSjH3TddMB9l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_e8456e55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810"
    family = "unknown"
    file_name = "e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810"
    file_type = "exe"
    first_seen = "2026-12-21 02:40:06"
  condition:
    hash.sha256(0, filesize) == "e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810"
}
```

### Sample 44: `02e5b85bccd3c0c1`

| Field | Value |
|---|---|
| SHA-256 | `02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461` |
| Family label | `unknown` |
| File name | `02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461.apk` |
| File type | `apk` |
| First seen | `2026-12-21 02:39:52` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed, TAJAPPS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `576b1dd9641355c143d89fec1986fba8` |
| SHA-1 | `4922808bdfa62097d5af6ef41319c45025833fde` |
| SHA-256 | `02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461` |
| SHA3-384 | `7cb2deed8dd2d133ac4ed07a1781c971d5e676abadfd36c1daf52a33f1b21c9c5fb4c3e5c77a2a4e021b23378623511b` |
| TLSH | `T150C63377C78AD9B7F40315308C5223729A9C4AF296501B7F2DEF404AF2E6A6BD741A4C` |
| SSDEEP | `196608:iRrxDrvyT0C/45gthEcZPZndwv1wHA9W2B6yaSdXC0DU6d1RCQH/jx1VZ/e+RLMd:0VPyT0kdZ41wgI2hY0o6d1RCo91VZVRi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_02e5b85b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461"
    family = "unknown"
    file_name = "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461.apk"
    file_type = "apk"
    first_seen = "2026-12-21 02:39:52"
  condition:
    hash.sha256(0, filesize) == "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461"
}
```

### Sample 45: `9e9e8013245d8f42`

| Field | Value |
|---|---|
| SHA-256 | `9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53` |
| Family label | `ConnectWise` |
| File name | `9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:35:56` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61cfda57f0244b75a31df631f763961a` |
| SHA-1 | `54b5d907dd705576ab99fd8fd7d2912b42f26da1` |
| SHA-256 | `9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53` |
| SHA3-384 | `dc71c1a9f1573bc877d2ead71c22c56901286b72f72e398fa3c79c741c4c4e1fb3d7955fee76a981d7a593b4a5f65fab` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1F7D61211B3EA44B5D2BB0A38D8BA92659631BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:KGYfefPAT8f9ha0TmKqssjjT8f9haET8f9haDT8f9haP:KPK9haim9ssnK9haEK9haDK9haP` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_045_9e9e8013
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53"
    family = "ConnectWise"
    file_name = "9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:35:56"
  condition:
    hash.sha256(0, filesize) == "9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53"
}
```

### Sample 46: `15ae3390c516044c`

| Field | Value |
|---|---|
| SHA-256 | `15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb` |
| Family label | `unknown` |
| File name | `15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb.bin` |
| File type | `macho` |
| First seen | `2026-12-21 02:33:35` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a7aa5f9c92f601e91f9d6adb1312374` |
| SHA-1 | `b4061ce6fcda6a88c15faa8ef3b867867198c94a` |
| SHA-256 | `15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb` |
| SHA3-384 | `94b57b6c97c5acc59bf7ecec85f1c474ea945ee6a78d05035ade83a653f30bde637a8ac6fc9148874b66ee966859c11b` |
| TLSH | `T124A4E9BB12B9A025C4D554B43387B2F3FC19F91026D30C957F929BB28EF9684591EB0B` |
| SSDEEP | `6144:lD+6IqTP/Fj4bqE2wFMByzVTzgw/rYvShS69abz:9Teh2wG+4wDYahJ2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_15ae3390
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb"
    family = "unknown"
    file_name = "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb.bin"
    file_type = "macho"
    first_seen = "2026-12-21 02:33:35"
  condition:
    hash.sha256(0, filesize) == "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb"
}
```

### Sample 47: `205f08c1a3ed29ab`

| Field | Value |
|---|---|
| SHA-256 | `205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1` |
| Family label | `unknown` |
| File name | `205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1.msi` |
| File type | `msi` |
| First seen | `2026-12-21 02:33:29` |
| Reporter | `Tuxxin` |
| Tags | `msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11468bae5d76f688b375e431a6914e92` |
| SHA-1 | `0299fe8a91ba25fdfd721dea44a4b2277b84db97` |
| SHA-256 | `205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1` |
| SHA3-384 | `2805435bc96a4617d5ca8f589879086e4e8eafbad3903ae9ac5a4f2dbd6e8c2c9a85ede0b53e3fdac0d8ae1377998e5d` |
| TLSH | `T1FE22C7867601C933C1406B358652474A9BBA2C00CF8B13077BBDB39D6FBA1E476A97F5` |
| SSDEEP | `192:xSAz4wvQCvL5kx4VRvLBeA51Q5SX30E8yA:xSAMQjXrV5mSXV8yA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_205f08c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1"
    family = "unknown"
    file_name = "205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1.msi"
    file_type = "msi"
    first_seen = "2026-12-21 02:33:29"
  condition:
    hash.sha256(0, filesize) == "205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1"
}
```

### Sample 48: `19d4cccf2b8b3b02`

| Field | Value |
|---|---|
| SHA-256 | `19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599` |
| Family label | `Mirai` |
| File name | `19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599.elf` |
| File type | `elf` |
| First seen | `2026-12-21 02:31:02` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `729991ff59c2515e83a315c55db2c0ab` |
| SHA-1 | `e4037ed947fcc551302330406f7f55967c0e8fcc` |
| SHA-256 | `19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599` |
| SHA3-384 | `76b732b69ef16f880e47c0108b2be9c8bf169eca7b9f2897c027e8af64e96a9e86be5e9e8d2d31ed7fed9e7108e72459` |
| TLSH | `T1D6347E56E9408E23C0D2277AB6AF414A3332A758E3DB72068D286FB437C766F5E37505` |
| TELFHASH | `t161419ba10f5b553a1b15dabc84d83399499cb351d641df23ef1c846c613989be8acf0f` |
| SSDEEP | `6144:WA/7PUA08iKLRBe7wfIg/gaDIsnKai3b2NrbqbdM/9wLhmsNC2U3h:WAIA08iKL2wfJ/gaDIsnKaiGuq/e9msm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_19d4cccf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599"
    family = "Mirai"
    file_name = "19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:31:02"
  condition:
    hash.sha256(0, filesize) == "19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599"
}
```

### Sample 49: `b1bdf582cfb8e1bb`

| Field | Value |
|---|---|
| SHA-256 | `b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff` |
| Family label | `Mirai` |
| File name | `b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff.elf` |
| File type | `elf` |
| First seen | `2026-12-21 02:30:57` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ebd4389d68f03fac141d5fd0062d1e65` |
| SHA-1 | `e4051471717fa7746dec6a4251a29719f4d41a30` |
| SHA-256 | `b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff` |
| SHA3-384 | `cb3629cb212f81da55bfe5f7f6b4780a9a92cb233c444f3bf544144a60b8a62b912fc470a6525ca9f072c10dfed65d5a` |
| TLSH | `T1BAE34C45BC91CA22C6D222BBFA3D118C332653E8D3EB71479E345B2827CA56F1E37545` |
| TELFHASH | `t15e51f135efd916fcb3d3c1e4caeaa13a55f931ad5b042576891cdb2e1d029c2712ac03` |
| SSDEEP | `3072:/X+S1jeTKNOAeR1dZoVLQ+tn/ry2hmFcfDaW8zVr1QfUN:ljeZAeRPZoVLQOrSVrifg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_b1bdf582
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff"
    family = "Mirai"
    file_name = "b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:30:57"
  condition:
    hash.sha256(0, filesize) == "b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff"
}
```

### Sample 50: `897a0f1706d45c4a`

| Field | Value |
|---|---|
| SHA-256 | `897a0f1706d45c4aaa78d8005b720d1bf5363b076106b950acc60989ced3b7e2` |
| Family label | `unknown` |
| File name | `65f3cee0dd426e9cc42f0ad13e4e1e5421ac326680ccf40c85694be4777458b1.zip` |
| File type | `zip` |
| First seen | `2026-12-21 02:29:04` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, telnet, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1296b5e30a2b5832b728544c965f9dec` |
| SHA-1 | `f8ea227242b88c48a04c8e0d2ed659b6aa63dea0` |
| SHA-256 | `897a0f1706d45c4aaa78d8005b720d1bf5363b076106b950acc60989ced3b7e2` |
| SHA3-384 | `5ae30480fe06372f4265b3a80e38db589517d93f028c0dc861d93c050aee3a9d49b007053545233801019a7237580479` |
| TLSH | `T1F11161536EF49792DCB31A7062BB0A644AF36E48284D13ED0A41B40A1CB9BC0DF894F1` |
| SSDEEP | `24:3Rh/j47bBgDjJoTbovHkeUSnV0a4HQ0X8aE9bD5A0drRh4:rj4xSooMLS74jXg9btA0dQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_897a0f17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "897a0f1706d45c4aaa78d8005b720d1bf5363b076106b950acc60989ced3b7e2"
    family = "unknown"
    file_name = "65f3cee0dd426e9cc42f0ad13e4e1e5421ac326680ccf40c85694be4777458b1.zip"
    file_type = "zip"
    first_seen = "2026-12-21 02:29:04"
  condition:
    hash.sha256(0, filesize) == "897a0f1706d45c4aaa78d8005b720d1bf5363b076106b950acc60989ced3b7e2"
}
```

### Sample 51: `e80018cd441152a8`

| Field | Value |
|---|---|
| SHA-256 | `e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606` |
| Family label | `VisionBot` |
| File name | `e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606` |
| File type | `elf` |
| First seen | `2026-12-21 02:28:35` |
| Reporter | `jstrosch` |
| Tags | `DDoS, elf, Go, mips, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b2d9d2be7f9e2a6d14012f2f1927657` |
| SHA-1 | `35e20eff4a95e7291fae07e98655cf92e8fc05fd` |
| SHA-256 | `e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606` |
| SHA3-384 | `36cafd774bea4a599fc4a93922d11087956823b1dd37667c2588cdd002086f8e9ca7f578d8b94e5b735afdee7c467712` |
| TLSH | `T14576F7627F89DE4FD2A431368AA6C23833C57D0081A0613A9756F71D1FBE2A5CD5BDC8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:bGBsvrgXaemteLJvQ4raD6LxYvMcRbpRZ6a9HHEt5EW:bOjmOOEkka9nEjEW` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_051_e80018cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606"
    family = "VisionBot"
    file_name = "e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606"
    file_type = "elf"
    first_seen = "2026-12-21 02:28:35"
  condition:
    hash.sha256(0, filesize) == "e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606"
}
```

### Sample 52: `08fe94d52db5f1cb`

| Field | Value |
|---|---|
| SHA-256 | `08fe94d52db5f1cbe35096869e85b955d058d108ecd3b53e9e2f206285ebcf10` |
| Family label | `VisionBot` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-21 02:22:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2cbc70cb742bfaa15f05a0ce5217300` |
| SHA-1 | `96d78223daf5da40d1e0c43e62fe0ce34e2fcc96` |
| SHA-256 | `08fe94d52db5f1cbe35096869e85b955d058d108ecd3b53e9e2f206285ebcf10` |
| SHA3-384 | `43b711b456ffde59ea19dddb76d8e94d93d655be507df28291e32619a3410c4c99db18c91df3bae1b0f8a2046314297c` |
| TLSH | `T15A953368095FD1A2FDB1D8C72C1D872D6271BF3B060EABE1D548E2A4A9F3552C40E5BC` |
| TELFHASH | `t125b002a10fed4feadf738d4aad5a214d07e316327ce5112915a2037bf4d3e34111559a` |
| SSDEEP | `49152:7ceHaPrWlr8JEQ5yhb93SpbSmZQnCEBKzGNL:7cl6F8Xyhb93rO+dd` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_052_08fe94d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08fe94d52db5f1cbe35096869e85b955d058d108ecd3b53e9e2f206285ebcf10"
    family = "VisionBot"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-21 02:22:05"
  condition:
    hash.sha256(0, filesize) == "08fe94d52db5f1cbe35096869e85b955d058d108ecd3b53e9e2f206285ebcf10"
}
```

### Sample 53: `b05e910884ae4ec2`

| Field | Value |
|---|---|
| SHA-256 | `b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1` |
| Family label | `ConnectWise` |
| File name | `b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:21:05` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `332238c273f2b482d3412d4aba1fc4b8` |
| SHA-1 | `e4e0d590d8843194ff0407973a1e96c504b0709e` |
| SHA-256 | `b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1` |
| SHA3-384 | `dafaf67ab2d945486441ea61308a50cb06a3b29940d08f809dc1d4ca7471e4eb42e0a2f472a0c1d2b53dc106f1404c87` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T147D61211B3EA44B5D2BB0A38D8BA92659631BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:6GYfefPfT8f9haWTmKqssjuT8f9haET8f9harT8f9haE:6QK9hasm9ssiK9haEK9harK9haE` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_053_b05e9108
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1"
    family = "ConnectWise"
    file_name = "b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:21:05"
  condition:
    hash.sha256(0, filesize) == "b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1"
}
```

### Sample 54: `cf1adecc2ed78ee8`

| Field | Value |
|---|---|
| SHA-256 | `cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c` |
| Family label | `ConnectWise` |
| File name | `cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:20:57` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc2a8418e055fb0f0fd27923ce2cc999` |
| SHA-1 | `208d389c6b79904e7ca4c69d845c14c547eb89a9` |
| SHA-256 | `cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c` |
| SHA3-384 | `1f95fb20491ac0a5eac6cefc74442bba64301f96b65bb0f7fe44ea77e3bf1623a6bfae19fc002679ba26172a3e092421` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T136D61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| SSDEEP | `196608:VmfefPaMOo/K6Sdr3tSiCFKpj10pMOo/K6Sdr3t+MOo/K6Sdr3tLMOo/K6Sdr3ty:AyK6ck1K70pyK6cUyK6c1yK6cM` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_054_cf1adecc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c"
    family = "ConnectWise"
    file_name = "cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:20:57"
  condition:
    hash.sha256(0, filesize) == "cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c"
}
```

### Sample 55: `ad6b9905dee86004`

| Field | Value |
|---|---|
| SHA-256 | `ad6b9905dee86004babf419c60ad1b3c2826fb23a88b527053af0026c0ea50a2` |
| Family label | `unknown` |
| File name | `mv` |
| File type | `sh` |
| First seen | `2026-12-21 02:19:05` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01f7a54c29bd758de5c4dbbb258dfd2b` |
| SHA-1 | `070f45fd9a63b877aa1adfce937a6674f3320cb9` |
| SHA-256 | `ad6b9905dee86004babf419c60ad1b3c2826fb23a88b527053af0026c0ea50a2` |
| SHA3-384 | `941a33573d8e8eb44a835f4fabe245a3e787974e3032aba5601cb925c73d535128cd2ce2345bea4e3b475fff0c2061b4` |
| TLSH | `T15A51F1F2FCA08D76B88C843C738D66A258830D7B48253D59B08BF8347E6D0A8745AB70` |
| SSDEEP | `48:qhHx9SrtXnxeVTqlnSghtiKspvIJPetUMG/VWeIUH0hTkMMmH2UZli9AC19tM8:ugxeVTqlnjZO3rSUhaUZSM8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_ad6b9905
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad6b9905dee86004babf419c60ad1b3c2826fb23a88b527053af0026c0ea50a2"
    family = "unknown"
    file_name = "mv"
    file_type = "sh"
    first_seen = "2026-12-21 02:19:05"
  condition:
    hash.sha256(0, filesize) == "ad6b9905dee86004babf419c60ad1b3c2826fb23a88b527053af0026c0ea50a2"
}
```

### Sample 56: `5f3391183b57a8a2`

| Field | Value |
|---|---|
| SHA-256 | `5f3391183b57a8a2086035e8ac751671bbcc75956f70eb35e10d685379cae280` |
| Family label | `VisionBot` |
| File name | `l9` |
| File type | `elf` |
| First seen | `2026-12-21 02:18:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f1130c9cde86bc8a47a8737b17604493` |
| SHA-1 | `96aa3b076ce18570f58808f9393523b4471798ce` |
| SHA-256 | `5f3391183b57a8a2086035e8ac751671bbcc75956f70eb35e10d685379cae280` |
| SHA3-384 | `6cb17ca948e05f5ed8f2634c9d670c5bf63091c2288cc7f1b31c702e9e664385f1989e8580e140c83e0889121a659d79` |
| TLSH | `T15276F7527F48DE4FD2A421368AE6C23837D67D0185F060369652F71D2FBA2B09D1BED8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:iMYHOV9xffxfaqRpBY86qMYx7g3bpRCA89SHHEt5En:RvfhpBFdkEEnEjEn` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_056_5f339118
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f3391183b57a8a2086035e8ac751671bbcc75956f70eb35e10d685379cae280"
    family = "VisionBot"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-21 02:18:10"
  condition:
    hash.sha256(0, filesize) == "5f3391183b57a8a2086035e8ac751671bbcc75956f70eb35e10d685379cae280"
}
```

### Sample 57: `31e513888ccd76cc`

| Field | Value |
|---|---|
| SHA-256 | `31e513888ccd76ccf8b9e6e4bfa3baadf3e880e55b9a713ee56f977f0c21838f` |
| Family label | `VisionBot` |
| File name | `2` |
| File type | `elf` |
| First seen | `2026-12-21 02:18:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2962cf106360ad92ae9b3e4e31b09b42` |
| SHA-1 | `e89bcfe4e696fa6be74d3f27ad500b3b1918361f` |
| SHA-256 | `31e513888ccd76ccf8b9e6e4bfa3baadf3e880e55b9a713ee56f977f0c21838f` |
| SHA3-384 | `2b69374dc5ffc25d27dcab22b5185cfbc8be2d0cda9d6c57206698c676c46c132392882155a1d4bd6e0d1ef3e69435ef` |
| TLSH | `T1B0A533897D3DDFF2C5E9DB119AA6C84EA5AD047AD3E0B314047C2C364838B4A67ED6D0` |
| SSDEEP | `49152:f3pCAJVUQRWU8rtcL33WBOHQfD/w3QpZy+YzTuZOPiRZl8qrI:f5v7FROpunWBVjDZy7AOPiRZlG` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_057_31e51388
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31e513888ccd76ccf8b9e6e4bfa3baadf3e880e55b9a713ee56f977f0c21838f"
    family = "VisionBot"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-21 02:18:07"
  condition:
    hash.sha256(0, filesize) == "31e513888ccd76ccf8b9e6e4bfa3baadf3e880e55b9a713ee56f977f0c21838f"
}
```

### Sample 58: `06866aa6a423b81f`

| Field | Value |
|---|---|
| SHA-256 | `06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7` |
| Family label | `Mirai` |
| File name | `.Sarmhf` |
| File type | `elf` |
| First seen | `2026-12-21 02:18:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `28a2a9d2544d6962db3198da0ba4b55b` |
| SHA-1 | `1f87a4088668d82a91591fce3ea384ab967fa79e` |
| SHA-256 | `06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7` |
| SHA3-384 | `c5f9354aadb11b451b7d8e79798eb0bab7bbb8ed7e397e4bed6ad2a0862b539515178f3a2194821f039fda961ea35022` |
| TLSH | `T1CB53FA55F480CA52C6E426BAFD9D119C33531BB8D2DD7202DE106E3536EB99E0F3BA42` |
| TELFHASH | `t15de0c227dfa109cc3baa02ac60e5d43f457130cc0d98206b07695b5f8d86a017638833` |
| SSDEEP | `1536:fRdpSSw/pXQDXWWsR7vUZ7OvXJU9u5RGks:fzgNXrZ7v+M4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_06866aa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7"
    family = "Mirai"
    file_name = ".Sarmhf"
    file_type = "elf"
    first_seen = "2026-12-21 02:18:05"
  condition:
    hash.sha256(0, filesize) == "06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7"
}
```

### Sample 59: `24c9f082963596f4`

| Field | Value |
|---|---|
| SHA-256 | `24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df` |
| Family label | `unknown` |
| File name | `24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df.elf` |
| File type | `elf` |
| First seen | `2026-12-21 02:17:33` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c89e87077916450dbbc36ff715b2cd5e` |
| SHA-1 | `0e759fb22f3fc226eaf6d33497bad94cdf8b73c6` |
| SHA-256 | `24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df` |
| SHA3-384 | `ed6f377d5664bd6b1f631f8f14d2f46ddea039a6f4194d827ebc1de4c0ea28b31d87a7f654ed67f47df46e642256c303` |
| TLSH | `T16EB65A1BFC6515E4C0ADC57189B69212BB32BC490B3537D72B90F6382F76BD4AAB9310` |
| TELFHASH | `t19c52777509bc35b1b69ada10b3a2b4f495332da576f538b10063e984efc1e801ce687b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:OESoDIxsUAJlCJFYcJtSl9kU2KgfPybFyRDQRJ5dfZswOSdDIYt72LPn9JRtXetB:O6bUA4FYceRUJMdfei2zety93E6VEb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_24c9f082
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df"
    family = "unknown"
    file_name = "24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:17:33"
  condition:
    hash.sha256(0, filesize) == "24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df"
}
```

### Sample 60: `2236c893c7294964`

| Field | Value |
|---|---|
| SHA-256 | `2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8` |
| Family label | `Mirai` |
| File name | `.Sarm` |
| File type | `elf` |
| First seen | `2026-12-21 02:17:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1dff8bd82d0b1c8e8e974113532ef9ef` |
| SHA-1 | `04effab91fc37743978a2574b7ea62cedc2528a7` |
| SHA-256 | `2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8` |
| SHA3-384 | `45a838af056df1c5f58015d1e9ae84a6b72398de33cd5ea5e85c79b70ece10732903f2cd190713e8b1bbc4161f65d674` |
| TLSH | `T12A53FA59F880CA62C6E426BAF99D119C33131B78D3DD7201DE10AE3576EF55E0E3B642` |
| TELFHASH | `t1c5e0c253fb522b8c5f96064d43eec81b2966344d16146195cb286e8fde19c41b409532` |
| SSDEEP | `1536:1/9nqDd0kZiFqetqyOA/ck6eGjz79ks+:1/x+d0YUiA/ckjY9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_2236c893
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8"
    family = "Mirai"
    file_name = ".Sarm"
    file_type = "elf"
    first_seen = "2026-12-21 02:17:04"
  condition:
    hash.sha256(0, filesize) == "2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8"
}
```

### Sample 61: `4543766b85eeada7`

| Field | Value |
|---|---|
| SHA-256 | `4543766b85eeada7a31a3b3c580e56fda278b3617f1fa7c7902a18ed417d7181` |
| Family label | `VisionBot` |
| File name | `7` |
| File type | `elf` |
| First seen | `2026-12-21 02:16:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2789cc0d9cfa905762d57c9b1164175f` |
| SHA-1 | `8d67bd5d1b2469af0886a96917ff49c2ddc60240` |
| SHA-256 | `4543766b85eeada7a31a3b3c580e56fda278b3617f1fa7c7902a18ed417d7181` |
| SHA3-384 | `dd0ac626aea831c7ef2caa3701e0567ddffe08dbc2187e37631326f314b76a59a9570a81c1b8cc0c3f3fe2e6605d0e33` |
| TLSH | `T1227628136B59EB0EC62421301DB1CAE42B691C8A42DB9517B396F30DF9F21BC596ECF1` |
| TELFHASH | `t1f4a002230499558d65640bf45d2dfe046af1dc13e1380c1cbe146dcb480c817225d46b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:JpgkpEEISySicxluFhPY8l+UgLFd7rnEjEG:JpeEISySicxluFhPYA+JLD7rnfG` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_061_4543766b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4543766b85eeada7a31a3b3c580e56fda278b3617f1fa7c7902a18ed417d7181"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-21 02:16:07"
  condition:
    hash.sha256(0, filesize) == "4543766b85eeada7a31a3b3c580e56fda278b3617f1fa7c7902a18ed417d7181"
}
```

### Sample 62: `5aa61fcad31adb0b`

| Field | Value |
|---|---|
| SHA-256 | `5aa61fcad31adb0be17e288f8c14deecf266c288f1e48020038445c256be24d6` |
| Family label | `VisionBot` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-21 02:16:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f4243fb6b6adcbc2794437dab46b6d0` |
| SHA-1 | `2bb76e28978a5580a4e7504ad659bbd3c40f2ff5` |
| SHA-256 | `5aa61fcad31adb0be17e288f8c14deecf266c288f1e48020038445c256be24d6` |
| SHA3-384 | `65a8a98493b97b09dcd7fecfd44c8d9a51dc8d091983a203388d0174e31fb92c0272c87274e5663ae6e3310688f26d17` |
| TLSH | `T169A533949F3D573BE50A2B213A2E462FCBDB089DB6728813726449B592179FCCF3C458` |
| SSDEEP | `49152:No56++irLgo2cEtL4xijAJPOZqPTinAhOhl:o6i/I6rP3dEhl` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_062_5aa61fca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5aa61fcad31adb0be17e288f8c14deecf266c288f1e48020038445c256be24d6"
    family = "VisionBot"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-21 02:16:04"
  condition:
    hash.sha256(0, filesize) == "5aa61fcad31adb0be17e288f8c14deecf266c288f1e48020038445c256be24d6"
}
```

### Sample 63: `60595cf0756f61e2`

| Field | Value |
|---|---|
| SHA-256 | `60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886` |
| Family label | `ConnectWise` |
| File name | `60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886.exe` |
| File type | `exe` |
| First seen | `2026-12-21 02:15:58` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9642e46bd51c567f825153e254ddc98e` |
| SHA-1 | `a86222e0b260d5a06c2bf70ea13c20a8fefa7266` |
| SHA-256 | `60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886` |
| SHA3-384 | `456fe7f73c5ecb2ed54fa68e9a7f8873c930b0f8ce2fd04d26e38be2dfc302100cf29d23759f359cddb3120e42a74770` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T13BD61210B3E692B9E1BF0678D83AA2655A75BC054752C3EF53947D692D32BC08B313B3` |
| SSDEEP | `196608:9mfefPTMOo/K6Sdr3t5iCFKpj10iMOo/K6Sdr3t+MOo/K6Sdr3tVMOo/K6Sdr3tY:xyK6cX1K70iyK6cUyK6cryK6cK` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_063_60595cf0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886"
    family = "ConnectWise"
    file_name = "60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:15:58"
  condition:
    hash.sha256(0, filesize) == "60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886"
}
```

### Sample 64: `d21267f93ad4386a`

| Field | Value |
|---|---|
| SHA-256 | `d21267f93ad4386a319c867ce9c4c9944247177a7888ca881d1523bec2963b74` |
| Family label | `VisionBot` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-21 02:14:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e9de8bcc19e01bad334599cf6512df8` |
| SHA-1 | `aaf99cfacb430bd9cdf3e0abd7ba937286ae98b6` |
| SHA-256 | `d21267f93ad4386a319c867ce9c4c9944247177a7888ca881d1523bec2963b74` |
| SHA3-384 | `259fc54b0e1510e43b3ee1f699bbc6ebc92ab0359b54f5bbd4114e6996439b81ecffc9bc2a403e068baf678766716c49` |
| TLSH | `T1C0953324E2C5499538397067B8AC4E697B6DEAC149C7E78A77CC4391FB1EEEF4001C68` |
| TELFHASH | `t16fb001d25bb18b66139a1921b04e6d9e22ec319544d78ad83cd80614c9d09b292174b1` |
| SSDEEP | `49152:G00Z1A2pT7GqHdLuyPKG+wvk+Bk06UTpbB8ljQ07nz2:Gzy2f9LuiX+EBk68jQ07i` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_064_d21267f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d21267f93ad4386a319c867ce9c4c9944247177a7888ca881d1523bec2963b74"
    family = "VisionBot"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-21 02:14:05"
  condition:
    hash.sha256(0, filesize) == "d21267f93ad4386a319c867ce9c4c9944247177a7888ca881d1523bec2963b74"
}
```

### Sample 65: `ea247539623d3119`

| Field | Value |
|---|---|
| SHA-256 | `ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316` |
| Family label | `unknown` |
| File name | `ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316.elf` |
| File type | `elf` |
| First seen | `2026-12-21 02:13:28` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f4a83afb286fc1a65dfaa01b26d41998` |
| SHA-1 | `8e03f311d38be793207b9f28f0ab7c9228a34f1a` |
| SHA-256 | `ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316` |
| SHA3-384 | `659409d2fcc9404ce411e247c4b12507ea8ce367ddb321cd98c1209944302e9ffe4d3040556c60d9f2a8362009f9becc` |
| TLSH | `T10CE12382B9D6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsfLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvSg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_ea247539
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316"
    family = "unknown"
    file_name = "ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:13:28"
  condition:
    hash.sha256(0, filesize) == "ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316"
}
```

### Sample 66: `d5f666057a428744`

| Field | Value |
|---|---|
| SHA-256 | `d5f666057a428744586bfa41c0654b04f13290b653ed780a3169f4939e52a3b2` |
| Family label | `VisionBot` |
| File name | `13` |
| File type | `elf` |
| First seen | `2026-12-21 02:13:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b794507301250826f749e38c4dd3d28` |
| SHA-1 | `3250486463ab233a9f595c08b570591a5f36d50d` |
| SHA-256 | `d5f666057a428744586bfa41c0654b04f13290b653ed780a3169f4939e52a3b2` |
| SHA3-384 | `72bd9334b09039d30482b38e3a044965b5e1e35b5ee9ec0cb3fe4128dccad192282570257035db35917d65db29b1375a` |
| TLSH | `T13076F7C1E991D28AC63D6D31EFE5EFDCD26B2E315D885A4AC9C8F73E18B214480F55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ajiXAEGEuNfJVP1eChObu+9rJBQnB/3r3ITPFz30EBmbvgMuLwKl72HHDt5E2:ajiXAEGEudrP1eMO6BvrpurSnDjE2` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_066_d5f66605
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5f666057a428744586bfa41c0654b04f13290b653ed780a3169f4939e52a3b2"
    family = "VisionBot"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-21 02:13:05"
  condition:
    hash.sha256(0, filesize) == "d5f666057a428744586bfa41c0654b04f13290b653ed780a3169f4939e52a3b2"
}
```

### Sample 67: `7b933345818d6424`

| Field | Value |
|---|---|
| SHA-256 | `7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f` |
| Family label | `Snowlight` |
| File name | `7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f.elf` |
| File type | `elf` |
| First seen | `2026-12-21 02:12:30` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aeaae829c606882201eac8bc05951e4f` |
| SHA-1 | `24ad274f9531626928d265bfc48b20010dacc384` |
| SHA-256 | `7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f` |
| SHA3-384 | `82cd521c51f45a9657369ce3e6b766920879180d5ffeabc9d3ace1288173fdeab3bbb1d9f29208c30ad862cc2d6be917` |
| TLSH | `T1AF123047A2D0CE3FC8D953384467122472B794BEDF629713064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6vH5ML09V1J9G8YmO+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHUZMWT1YmDhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_067_7b933345
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f"
    family = "Snowlight"
    file_name = "7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:12:30"
  condition:
    hash.sha256(0, filesize) == "7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f"
}
```

### Sample 68: `9d6093124592592b`

| Field | Value |
|---|---|
| SHA-256 | `9d6093124592592b7fdb952326d747719af8cfa6cd62be2e60554867e90109d1` |
| Family label | `VisionBot` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-21 02:12:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6fb2e2f3987d729dd2657fd0dff9970c` |
| SHA-1 | `b1bf58c793308d2ae192a689a3d6aaf313d5ff07` |
| SHA-256 | `9d6093124592592b7fdb952326d747719af8cfa6cd62be2e60554867e90109d1` |
| SHA3-384 | `1a08818584adafc78df152dbbffc8d9744cdf60ed1addf05bc76956491a3820e52c3b96671b5ffada800a637ed047899` |
| TLSH | `T15E76F8C1A9A1D24AC63D6D31EFE6EFDCE2672E315CC85A4AC9D8F73E1CB214480B5560` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ToMRSXaOr5kuJDNZt69ilKky50yqw8COOwR5MdOb30EBmJvgDVGwYRp3fRjHHDtW:ToMRSXaOry65ZPw+x1VypPRjnDjEl` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_068_9d609312
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d6093124592592b7fdb952326d747719af8cfa6cd62be2e60554867e90109d1"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-21 02:12:06"
  condition:
    hash.sha256(0, filesize) == "9d6093124592592b7fdb952326d747719af8cfa6cd62be2e60554867e90109d1"
}
```

### Sample 69: `f8dcbea035c790e8`

| Field | Value |
|---|---|
| SHA-256 | `f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b` |
| Family label | `Mirai` |
| File name | `wj0s.arm` |
| File type | `elf` |
| First seen | `2026-12-21 02:12:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43707c6f8fbe2319638a98e8c3caa97e` |
| SHA-1 | `2ef4fb71c3e03c23cba6cdc570a9936e7ebb3d3a` |
| SHA-256 | `f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b` |
| SHA3-384 | `6749d532b82df76c1a7cd26079f8af9d80dd9ff5ba1983b491e9f5780d689d97038d9af8b9e747c767ad4833ff27a18a` |
| TLSH | `T1E9254B96F540CF62C6D024B6B65E96A87313437AD2E77107ED154B343BDB82F0A3BA81` |
| TELFHASH | `t1b2f0a2201d1c11d8a7d0c18a83ebb13f55a23995da1168654f2e370e5d4eec2f00743b` |
| SSDEEP | `24576:pS9bReDkbQg3Hbs2qeblVmfpBH2JgViG:XCQi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_f8dcbea0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b"
    family = "Mirai"
    file_name = "wj0s.arm"
    file_type = "elf"
    first_seen = "2026-12-21 02:12:03"
  condition:
    hash.sha256(0, filesize) == "f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b"
}
```

### Sample 70: `89e9f2b6618d3ba5`

| Field | Value |
|---|---|
| SHA-256 | `89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d` |
| Family label | `Mirai` |
| File name | `89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d.elf` |
| File type | `elf` |
| First seen | `2026-12-21 02:11:02` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5cde2768bfed92de300add477c1a0c8e` |
| SHA-1 | `2cbb3290ea2401c4a286978fc0361ce8bece75a5` |
| SHA-256 | `89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d` |
| SHA3-384 | `53304a29f019db5268ed8190752697bfbb4d0b65ed26d1da4846dd1470533e80994e37fa138825d3cc0fff2aa51829b2` |
| TLSH | `T100E15207E2D5CE72D8CD133846935749213AC86EAB83AF03650C599AEE43BDC7A63752` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFz146Twz7cSym4S2ofahbpZiQ:fsue7c+JsFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_89e9f2b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d"
    family = "Mirai"
    file_name = "89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:11:02"
  condition:
    hash.sha256(0, filesize) == "89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d"
}
```

### Sample 71: `8a87061a7363f3ec`

| Field | Value |
|---|---|
| SHA-256 | `8a87061a7363f3ec3dfe862038d6fc128e48d5c4d6de55b39986e79af98c8884` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-21 02:08:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad8c175d16cac99cdf11ea7ba908bb35` |
| SHA-1 | `cd70b384af5bc36101d020ac4436697877f6a7b8` |
| SHA-256 | `8a87061a7363f3ec3dfe862038d6fc128e48d5c4d6de55b39986e79af98c8884` |
| SHA3-384 | `dbe833662eadbe113b1b64e7674b46409a7afe7d30e1df1aa5252f4723c03429c537cac3df6a0f7dce3401acadf42f37` |
| TLSH | `T1F1660997B8D24992C4E43A77B8BE81C433631EB98B8756566D05FE3C3ABE1D90E34314` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:tHHvl/gfrJxaKHzXkin9bv/QRxuHa1nBMLuA+oV2oYdy+S6Eg5E67:JHUVx5H/9LY3unixoYdjNE67` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_071_8a87061a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a87061a7363f3ec3dfe862038d6fc128e48d5c4d6de55b39986e79af98c8884"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-21 02:08:18"
  condition:
    hash.sha256(0, filesize) == "8a87061a7363f3ec3dfe862038d6fc128e48d5c4d6de55b39986e79af98c8884"
}
```

### Sample 72: `8e00361b9762c970`

| Field | Value |
|---|---|
| SHA-256 | `8e00361b9762c970faa76cc63dbcb8856ad97a8c50606ef7d3f50cfb42e3d7ae` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-21 02:08:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a5f1c472ce28c57cc864840a860fdde` |
| SHA-1 | `b02fa3950d703d538b1bba3105fb47a2f5398db0` |
| SHA-256 | `8e00361b9762c970faa76cc63dbcb8856ad97a8c50606ef7d3f50cfb42e3d7ae` |
| SHA3-384 | `13cbf1abcdc4e13931e696081839ae599320eb8376db9a33c4edb0f73263f31e061ab9fbe7c2fcde943d50adeed668f9` |
| TLSH | `T15F95338498D64CD50500EE608AAE1FCD1B11DDDF5BB0FAA949E77F6FA1297403B0B283` |
| SSDEEP | `49152:GDhBvFUex9gnD+j4VFkx4BRd13SjU1McpoyM6ShkBjRwNx:EBvFUq+nt7ggFMU1TptjeNx` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_072_8e00361b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e00361b9762c970faa76cc63dbcb8856ad97a8c50606ef7d3f50cfb42e3d7ae"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-21 02:08:03"
  condition:
    hash.sha256(0, filesize) == "8e00361b9762c970faa76cc63dbcb8856ad97a8c50606ef7d3f50cfb42e3d7ae"
}
```

### Sample 73: `08e2ed76e2949ce0`

| Field | Value |
|---|---|
| SHA-256 | `08e2ed76e2949ce0b9650e6522071e1b4cc31ccc363b1fcddf263337a814990a` |
| Family label | `Hajime` |
| File name | `i` |
| File type | `elf` |
| First seen | `2026-12-21 02:06:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc9f7de338ec78f0ef9a4461e7dca81d` |
| SHA-1 | `2a73a097ca94f37a6e921d6340d3ab38913f5f6f` |
| SHA-256 | `08e2ed76e2949ce0b9650e6522071e1b4cc31ccc363b1fcddf263337a814990a` |
| SHA3-384 | `2554cf0258415baded9c3a452f9c8af8b602a30b8e5a16e52ffee04d13b44625c0749c3534d0d49fd158ac7d23a7b21b` |
| TLSH | `T10333024623A73BB6857588F1A3F8BF49F14A3EA4DFF55C097C217A58A43236C28C491C` |
| SSDEEP | `1536:yYI0ARqw1qAEW67UIWi7M8gmfmJo0WgswnD6EfT:yYI0ARqw1qAEv7UIFM8oJorFquyT` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_073_08e2ed76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08e2ed76e2949ce0b9650e6522071e1b4cc31ccc363b1fcddf263337a814990a"
    family = "Hajime"
    file_name = "i"
    file_type = "elf"
    first_seen = "2026-12-21 02:06:04"
  condition:
    hash.sha256(0, filesize) == "08e2ed76e2949ce0b9650e6522071e1b4cc31ccc363b1fcddf263337a814990a"
}
```

### Sample 74: `f8c982bc9db31be0`

| Field | Value |
|---|---|
| SHA-256 | `f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f` |
| Family label | `Mirai` |
| File name | `.Smips` |
| File type | `elf` |
| First seen | `2026-12-21 02:04:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22fb38f3a4b14c36c3ac80825d1c66e7` |
| SHA-1 | `f14714799c3933848550c1cbd2ed94cf6d04fc08` |
| SHA-256 | `f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f` |
| SHA3-384 | `068ec41fac2f668456b56746223b14786e24177963eeed5d631393f2885a8e40b79eed67344b8448e25261b8498be441` |
| TLSH | `T1ED831A0B7712CF91D359DA3007B386A756B522A227D28446E36CEE513F6134CA81FF99` |
| TELFHASH | `t175d012300838037482c8cc5d89ecea4420b0a0e7b3642c2bce90c6a0c729e998c01d2c` |
| SSDEEP | `1536:i67L31QyZy3Lzjn0ehhZSQn1tiDnLvRdLOqXbIimKhN2Csj40a:imFQyyLzjXhyMCDnLvRd38qTs7a` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_f8c982bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f"
    family = "Mirai"
    file_name = ".Smips"
    file_type = "elf"
    first_seen = "2026-12-21 02:04:03"
  condition:
    hash.sha256(0, filesize) == "f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f"
}
```

### Sample 75: `273dee5ec530a857`

| Field | Value |
|---|---|
| SHA-256 | `273dee5ec530a8574995543ac98fb68520ba12221a1059329a3741c813a9d0a5` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-21 02:00:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f9a301d03f893bf6f790fc6dd31b2697` |
| SHA-1 | `85bbbfa7e13aa2b3bd985a7ab83e41c95b5e7a0f` |
| SHA-256 | `273dee5ec530a8574995543ac98fb68520ba12221a1059329a3741c813a9d0a5` |
| SHA3-384 | `e9e566411a3d0df62169ab76a5b1a988d304110fd8c88ad1700204598194b5fe7ce94dffe983f540895e6eb2c22d02d9` |
| TLSH | `T136556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSs:SDjxB4m5n8XlaPWi+d+a4TjxQP4q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_075_273dee5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "273dee5ec530a8574995543ac98fb68520ba12221a1059329a3741c813a9d0a5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 02:00:14"
  condition:
    hash.sha256(0, filesize) == "273dee5ec530a8574995543ac98fb68520ba12221a1059329a3741c813a9d0a5"
}
```

### Sample 76: `33f28e499b571b67`

| Field | Value |
|---|---|
| SHA-256 | `33f28e499b571b679ac2fe47948b85a9908adaa0c3606f60769fc4165cfcd1cb` |
| Family label | `VisionBot` |
| File name | `10` |
| File type | `elf` |
| First seen | `2026-12-21 02:00:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bc6a9ca7b957bda4b805295b142640c2` |
| SHA-1 | `429f8e85866205270a8c4c60e713e1e47d078951` |
| SHA-256 | `33f28e499b571b679ac2fe47948b85a9908adaa0c3606f60769fc4165cfcd1cb` |
| SHA3-384 | `c35d6f5c09dddd72c72e54e8c7183afabcd1a322eef6f3c44284b48e35e9a52fea7f8f0b5be7a2d87302878acc1a3324` |
| TLSH | `T137761855AEC26F6BC5CC137485ED625A62543E044BA5032323B4E7EC3E7773CAF9A848` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:XOZ/8ORftyW1tOe4reewHWsaNCPn9JKogf8usY4ucXbHRcORCEg5ES:XeUcfIW1tOe4xwHWsaNCPnyvI6OCES` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_076_33f28e49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33f28e499b571b679ac2fe47948b85a9908adaa0c3606f60769fc4165cfcd1cb"
    family = "VisionBot"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-21 02:00:08"
  condition:
    hash.sha256(0, filesize) == "33f28e499b571b679ac2fe47948b85a9908adaa0c3606f60769fc4165cfcd1cb"
}
```

### Sample 77: `cb1b4ec19802188e`

| Field | Value |
|---|---|
| SHA-256 | `cb1b4ec19802188ed241f196cabf79993288913223f234a91bc42a7010ade48b` |
| Family label | `VisionBot` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-21 01:59:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6970881463f6e7583ca5590a2cb963d` |
| SHA-1 | `8074562085a47c9cd65263a99f5496768cacd5d4` |
| SHA-256 | `cb1b4ec19802188ed241f196cabf79993288913223f234a91bc42a7010ade48b` |
| SHA3-384 | `bc3d8182a9696fadbd91aeffd9194ddd06e5316ca1e3fc1c193e78fe09dc7038d6eb02b29e74d1190a83ab262946a71c` |
| TLSH | `T185660897B8D24982C4E43637B8BE81C433631EB98B8B52566D05FE383EBE5D90E35714` |
| TELFHASH | `t1c3d05e478f4c63dca7d254a0844c42289ec53efc4250bb988e5d62890e0aac63097050` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:sATT02NYQJ+C0P2p8s+KjDOCIs9wFEzdmI44jq8jGoYdMsLEg5Ed:jT9D+3aLDVfJmI44CoYd/Ed` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_077_cb1b4ec1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb1b4ec19802188ed241f196cabf79993288913223f234a91bc42a7010ade48b"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:26"
  condition:
    hash.sha256(0, filesize) == "cb1b4ec19802188ed241f196cabf79993288913223f234a91bc42a7010ade48b"
}
```

### Sample 78: `ceadd538d97c68e9`

| Field | Value |
|---|---|
| SHA-256 | `ceadd538d97c68e9ccc6ba866f6d14b39576e12bf4e13341480bc782c1ddbac9` |
| Family label | `VisionBot` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-21 01:59:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9cd8052c474f7fcfb9528cbcf5ef2a32` |
| SHA-1 | `f0670b24a244d396f547855d3a09495909ed89f5` |
| SHA-256 | `ceadd538d97c68e9ccc6ba866f6d14b39576e12bf4e13341480bc782c1ddbac9` |
| SHA3-384 | `c9f7eed051748c224de8644e14c21edae895338d73cfded2f17116f149746d4b1222996ed428e1dd4d9f33e83ba2a1a2` |
| TLSH | `T142660797B8924942C4E83A77B8BE80C433630EB99BC752566D05FE383EBE5D90E35714` |
| TELFHASH | `t1b3d05eba8f4c279ca3e004804a0e12684ad53efc17507f198f4d12494aa60da30dd176` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:SAlb5enna8E6vTGVgCB13ZNBI4HnH5hj3z+d9trLEg5Eu:SAlIa8LvaZ/I4H33z+7DEu` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_078_ceadd538
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ceadd538d97c68e9ccc6ba866f6d14b39576e12bf4e13341480bc782c1ddbac9"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:22"
  condition:
    hash.sha256(0, filesize) == "ceadd538d97c68e9ccc6ba866f6d14b39576e12bf4e13341480bc782c1ddbac9"
}
```

### Sample 79: `9b5b88beea21746d`

| Field | Value |
|---|---|
| SHA-256 | `9b5b88beea21746dbe9bd9cbd8dff3b9506b303f56669a73c02eddde6b14a3d1` |
| Family label | `unknown` |
| File name | `su9wyp.sh` |
| File type | `sh` |
| First seen | `2026-12-21 01:59:12` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d15c1cfc9afcea9271b5b556d7274b4` |
| SHA-1 | `90b1d6fd7fdcf1088ac25a792369a6c6195ba446` |
| SHA-256 | `9b5b88beea21746dbe9bd9cbd8dff3b9506b303f56669a73c02eddde6b14a3d1` |
| SHA3-384 | `81d450d765b928f15b3b9b99cc70851f7c507e4bd42939ab85a8b924eeeefa466f1744538a22583897fe6228bddc6d23` |
| TLSH | `T1F0D1CCAFB23AD83A399FD83637A099CD8503B4C33C11DD4DB45CA850AF9B941B925738` |
| SSDEEP | `96:5Fin+uKBiqTamLrDCkxwqyWuIRJxQVUlPpHnUgGIGBKuedMD1o+FlG1b3i7dpJCr:rin+uOflB3BWoMDCj3rSe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_9b5b88be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b5b88beea21746dbe9bd9cbd8dff3b9506b303f56669a73c02eddde6b14a3d1"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-21 01:59:12"
  condition:
    hash.sha256(0, filesize) == "9b5b88beea21746dbe9bd9cbd8dff3b9506b303f56669a73c02eddde6b14a3d1"
}
```

### Sample 80: `86fc0fd8f99dc718`

| Field | Value |
|---|---|
| SHA-256 | `86fc0fd8f99dc71895a6218a29dc2bd4be87a724a3157ea5d2fbb0f3e42e4d8e` |
| Family label | `VisionBot` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-21 01:59:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0f2363efc155e5b836b7efd2d0e6301` |
| SHA-1 | `474bc5d1f5cafa81fe7af622bf50ff0453db5d81` |
| SHA-256 | `86fc0fd8f99dc71895a6218a29dc2bd4be87a724a3157ea5d2fbb0f3e42e4d8e` |
| SHA3-384 | `d4a87560a6842b704bf11981d4ef4780b5974b8f0e3ab46e63085ba07583bfc77ec2b8b4bb6e68750afca1873053c335` |
| TLSH | `T19E9533313790218B76BCD672FB6DA36D1384F9288B761C219B44C6642AF14D3BBB817D` |
| SSDEEP | `49152:xVmAdI+OCD47UjU8RHXuxSSlVW5TR/m5IRoQyKVrkcd8:xxdKE4wjUu+xLVW5TR/qcuKVIF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_080_86fc0fd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86fc0fd8f99dc71895a6218a29dc2bd4be87a724a3157ea5d2fbb0f3e42e4d8e"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:10"
  condition:
    hash.sha256(0, filesize) == "86fc0fd8f99dc71895a6218a29dc2bd4be87a724a3157ea5d2fbb0f3e42e4d8e"
}
```

### Sample 81: `7046af7ec583373e`

| Field | Value |
|---|---|
| SHA-256 | `7046af7ec583373e56baede33b3208eb94b5fcbf44ce8dc4ae0d32d62219244b` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-21 01:59:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e29d8cf5578b455a22530b30e92a360` |
| SHA-1 | `cd9311b95ac37d113ef2ebc4a9318fa811e41b9d` |
| SHA-256 | `7046af7ec583373e56baede33b3208eb94b5fcbf44ce8dc4ae0d32d62219244b` |
| SHA3-384 | `a60f4af40568ca32f2bfc39f801f1ae59e12efbfdd6f9cfe2f8c99048e3e119112650418e51e6a220a6bb0f781956d08` |
| TLSH | `T16B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcST:SDjxB4m5n8XlaPWi+d+a4TjxQP4l` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_081_7046af7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7046af7ec583373e56baede33b3208eb94b5fcbf44ce8dc4ae0d32d62219244b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:07"
  condition:
    hash.sha256(0, filesize) == "7046af7ec583373e56baede33b3208eb94b5fcbf44ce8dc4ae0d32d62219244b"
}
```

### Sample 82: `680d8dd9c831a3cb`

| Field | Value |
|---|---|
| SHA-256 | `680d8dd9c831a3cbce06606171adc90b338bd18cfa514dd43a3d70259f970445` |
| Family label | `VisionBot` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-21 01:59:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4bf4a4bd80a50f73a3539794fb1fc6b6` |
| SHA-1 | `6037f83dda88802a157ec27fb600563e1c11f4e0` |
| SHA-256 | `680d8dd9c831a3cbce06606171adc90b338bd18cfa514dd43a3d70259f970445` |
| SHA3-384 | `839a28f8f934ff9e123e8f07a1f69ef7bddd43111217f673f80afff5fc441ab1391bf4542b849e3ce1a3fb11d3b41ef0` |
| TLSH | `T120953301C534E5044DC9743582BE9528CE6784BCDEED826CBB4C495B99BA3EF32F819B` |
| SSDEEP | `49152:TPYOgX5KKGWnJB4uRYFF37cXYscFwG6LW/OK5UtZTH:0PXQKGWf4nFLco/FCf` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_082_680d8dd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "680d8dd9c831a3cbce06606171adc90b338bd18cfa514dd43a3d70259f970445"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:05"
  condition:
    hash.sha256(0, filesize) == "680d8dd9c831a3cbce06606171adc90b338bd18cfa514dd43a3d70259f970445"
}
```

### Sample 83: `0574a3a67c7d5d26`

| Field | Value |
|---|---|
| SHA-256 | `0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382` |
| Family label | `unknown` |
| File name | `0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382` |
| File type | `exe` |
| First seen | `2026-12-21 01:55:41` |
| Reporter | `jstrosch` |
| Tags | `exe, x64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db4707904f1e560e63b2e0da0077438f` |
| SHA-1 | `826d087f6988befc860b815c2f74b3ded86f0914` |
| SHA-256 | `0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382` |
| SHA3-384 | `fb5dd021c0a1ed78f02fa09737014c76e58ea27153de3db9dee397fc9399fbcd5d97a55bb89419a7fd0ba463121ae2fe` |
| IMPHASH | `de70d40e0b65c3910d9e65e6f0c66e3b` |
| TLSH | `T1AC5285E932F95C97EA56923E12D7D222753CF8E017A38B634770B4371B21F9239E1606` |
| SSDEEP | `192:Zv1rzQ19s1oymReX0zYAeAIArqf0NDfF1madjx/XMPe:nlBTphCqfUvmaVxP5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_0574a3a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382"
    family = "unknown"
    file_name = "0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382"
    file_type = "exe"
    first_seen = "2026-12-21 01:55:41"
  condition:
    hash.sha256(0, filesize) == "0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382"
}
```

### Sample 84: `164cf4d5254d4d80`

| Field | Value |
|---|---|
| SHA-256 | `164cf4d5254d4d80b86052d90843d08aaa4d69b6ed242bc5726329d73b9e621e` |
| Family label | `VisionBot` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-21 01:55:26` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f15c6da3d5d29c5b0d1e66109149c0f2` |
| SHA-1 | `7ad83d121c255dc0d8ee075e2d797b30687b77c8` |
| SHA-256 | `164cf4d5254d4d80b86052d90843d08aaa4d69b6ed242bc5726329d73b9e621e` |
| SHA3-384 | `e232569e96c68a1d963ffc300c988d1e6a4f8cfc7db4b9ea2a72826c4739ed1566ec5fbc521e85c64a26f443402ee0d0` |
| TLSH | `T19A664B02FA092F96C91089338AB34E5127B66D946B319753E744F2BEACF33451F56F88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:g60LLOX872sWimXmaj67CjT5zijDOKC5UWrQgwhdhnvR35t1hbNDYvE35EF:DaOX87tmXmau7CvcjDOKC569XpVEF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_084_164cf4d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "164cf4d5254d4d80b86052d90843d08aaa4d69b6ed242bc5726329d73b9e621e"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-21 01:55:26"
  condition:
    hash.sha256(0, filesize) == "164cf4d5254d4d80b86052d90843d08aaa4d69b6ed242bc5726329d73b9e621e"
}
```

### Sample 85: `4c8296e6b17acf57`

| Field | Value |
|---|---|
| SHA-256 | `4c8296e6b17acf57aaa65d9be6977b1cf7e1348f58c07aa546e9b4ba993f87d0` |
| Family label | `VisionBot` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-21 01:55:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2379d67f2122102b303dc1cb1678ded9` |
| SHA-1 | `29db6aba88f096875f45cccbcf8958be2a19e014` |
| SHA-256 | `4c8296e6b17acf57aaa65d9be6977b1cf7e1348f58c07aa546e9b4ba993f87d0` |
| SHA3-384 | `db1fffd1950cbf44f67f76604222356b8c673358ad2fe99f013604c560e97ba1aa9266d1b81a44ef6b47d250c89b095f` |
| TLSH | `T1AA95331B6B3D042CF23AF19C1CB9E56216AB3B5453DD4A3AC48A27BBB359834127531F` |
| SSDEEP | `49152:gQxhtGtkd4sjjVxgOJCepgyeC6kZZutw3naskWd:g2GIZLgBe6k/utw3aid` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_085_4c8296e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c8296e6b17acf57aaa65d9be6977b1cf7e1348f58c07aa546e9b4ba993f87d0"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-21 01:55:05"
  condition:
    hash.sha256(0, filesize) == "4c8296e6b17acf57aaa65d9be6977b1cf7e1348f58c07aa546e9b4ba993f87d0"
}
```

### Sample 86: `bf9ecdc5380c7dc3`

| Field | Value |
|---|---|
| SHA-256 | `bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694` |
| Family label | `Hajime` |
| File name | `bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694` |
| File type | `elf` |
| First seen | `2026-12-21 01:54:30` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48c019616e67bb21d7460f68457d8f88` |
| SHA-1 | `47ea70078c5d64f2d6e5ad3c4d5f5c76de4de2b0` |
| SHA-256 | `bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694` |
| SHA3-384 | `6d5e5adaee75af7617cd0cd12af661a5a17b387f55f4646e53df7e7bfdfaafce66582973b89842f213a5b1fc8485c836` |
| TLSH | `T1F2F0C0F80BC85E23D9F420BDC86D03702702C701D45BF757D00440280C03164AF5E780` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glq+HUZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqXsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_086_bf9ecdc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694"
    family = "Hajime"
    file_name = "bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694"
    file_type = "elf"
    first_seen = "2026-12-21 01:54:30"
  condition:
    hash.sha256(0, filesize) == "bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694"
}
```

### Sample 87: `db3dd42135bc04a3`

| Field | Value |
|---|---|
| SHA-256 | `db3dd42135bc04a38c5ada6c84fee3fddf62eb3baee23faf4f108b2f2522422d` |
| Family label | `unknown` |
| File name | `s.sh` |
| File type | `sh` |
| First seen | `2026-12-21 01:53:09` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82f6c7c77d3503dde08e8a4e15546859` |
| SHA-1 | `10a561b20e0b56733bccfe5d8418d25d8a281d21` |
| SHA-256 | `db3dd42135bc04a38c5ada6c84fee3fddf62eb3baee23faf4f108b2f2522422d` |
| SHA3-384 | `6ff921a8550b860571473b3f67a1b14f754abc6b573bc10e37c6fad9b25d59711f37dde3c794b27176b19d5b7d2da3b8` |
| TLSH | `T1651175AD31761E4A99B0BE32B24B5D8CA309C682B1BBF3329C895D5540DDDA4B106F39` |
| SSDEEP | `12:7zV6CRm7ANCRLAbaCR0ASCR4AaQCRoa7AsCRaAlPCR/LAJPCR+jLApgCR0A5CRne:FhiPLEB044BfoGSaoszh+f80doz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_db3dd421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db3dd42135bc04a38c5ada6c84fee3fddf62eb3baee23faf4f108b2f2522422d"
    family = "unknown"
    file_name = "s.sh"
    file_type = "sh"
    first_seen = "2026-12-21 01:53:09"
  condition:
    hash.sha256(0, filesize) == "db3dd42135bc04a38c5ada6c84fee3fddf62eb3baee23faf4f108b2f2522422d"
}
```

### Sample 88: `a4ce988b85b8da72`

| Field | Value |
|---|---|
| SHA-256 | `a4ce988b85b8da72ccf99b2f9fe5a2744d58415ad36c60c8a822c8500de113ad` |
| Family label | `Hajime` |
| File name | `.i` |
| File type | `elf` |
| First seen | `2026-12-21 01:53:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d03527fcc5dcb04a645a011d263f0298` |
| SHA-1 | `9df91f88fbcfbe21e4d74b2d1e958bb325997485` |
| SHA-256 | `a4ce988b85b8da72ccf99b2f9fe5a2744d58415ad36c60c8a822c8500de113ad` |
| SHA3-384 | `db6db6674f4796130bcc83c4fd9889a4b9c68282a4d733fa88fb3da496df87bab14f2b18fae336418d68ae6fc61db839` |
| TLSH | `T156F2F24732943B33E46249F0D3FDAF8B615A7C24DFEE142BA4513A61707311D24CD81A` |
| SSDEEP | `768:YTYIDfYG6ZmewZ59+Nw1qsREH20j7UNqVwi7M8ghFt:yYI0ARqw1qAEW67UIWi7M8gB` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_088_a4ce988b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4ce988b85b8da72ccf99b2f9fe5a2744d58415ad36c60c8a822c8500de113ad"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-21 01:53:06"
  condition:
    hash.sha256(0, filesize) == "a4ce988b85b8da72ccf99b2f9fe5a2744d58415ad36c60c8a822c8500de113ad"
}
```

### Sample 89: `fe2d566130b22141`

| Field | Value |
|---|---|
| SHA-256 | `fe2d566130b221410a8eb7b62d2cc8a1225969aac45f6bf248bde9c5a6e1dbc4` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-21 01:53:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d3bda7cbf763eb4e64ebc9c83f3f086b` |
| SHA-1 | `15d6e0dbc77f34e92ad80bbe34d8dc2e7bed77c0` |
| SHA-256 | `fe2d566130b221410a8eb7b62d2cc8a1225969aac45f6bf248bde9c5a6e1dbc4` |
| SHA3-384 | `de71900631fc04fe58f41c940d156956e776b03180fd87cd4705e22aa2d321d581e20b71b55181efe3d4a33ae751927f` |
| TLSH | `T144556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSv:SDjxB4m5n8XlaPWi+d+a4TjxQP4B` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_089_fe2d5661
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe2d566130b221410a8eb7b62d2cc8a1225969aac45f6bf248bde9c5a6e1dbc4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 01:53:04"
  condition:
    hash.sha256(0, filesize) == "fe2d566130b221410a8eb7b62d2cc8a1225969aac45f6bf248bde9c5a6e1dbc4"
}
```

### Sample 90: `495904bdc83f67a5`

| Field | Value |
|---|---|
| SHA-256 | `495904bdc83f67a557b9e43d36bb30130c1d68f8bccfa41408737f06338ca336` |
| Family label | `VisionBot` |
| File name | `11` |
| File type | `elf` |
| First seen | `2026-12-21 01:50:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `468be3f0e15b06020440cc185d858bef` |
| SHA-1 | `86bc68706bcc54784b16e21dc58e19169a1f686b` |
| SHA-256 | `495904bdc83f67a557b9e43d36bb30130c1d68f8bccfa41408737f06338ca336` |
| SHA3-384 | `dcf3884fab56278246d05c0c4320e087bc0d8075dd013d7f9a4bddad0c1227a6ab6ed4cd3d9c1c78d8cfa3f80c8799b3` |
| TLSH | `T1AC665B91FB08A126DA4B0B3248B30F74B3506D42D1E4896F570AF76F45B2AF6694FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:6uTsuc19JEcVX/ZoBjFmfR+FhLj21AV/9jOXI9npcRFOunhHHEt5Eq:EjScVX/SjFmF1CA2YZhnEjEq` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_090_495904bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "495904bdc83f67a557b9e43d36bb30130c1d68f8bccfa41408737f06338ca336"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-21 01:50:08"
  condition:
    hash.sha256(0, filesize) == "495904bdc83f67a557b9e43d36bb30130c1d68f8bccfa41408737f06338ca336"
}
```

### Sample 91: `3ea1af79d6b7e7bc`

| Field | Value |
|---|---|
| SHA-256 | `3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7` |
| Family label | `Mirai` |
| File name | `.Sarm64` |
| File type | `elf` |
| First seen | `2026-12-21 01:50:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9bdabc57b88e004dedc20d274f1280db` |
| SHA-1 | `300da0144aecff69b788566f6f8ab9bf2b611879` |
| SHA-256 | `3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7` |
| SHA3-384 | `23b6b5ada87172f1881b2106bb5f804760eea323c97f031ca392298482ccdda0eb8b849e91b0ce32664c36752c73ba04` |
| TLSH | `T10E435BD86B0E6C83C2D7D77EEE5A8F6571267838006DC3796E00320DA1BCD9999F1662` |
| SSDEEP | `1536:oCbmB0OS7cQKQoehTvmlr/Ko/0D6O9h0w7Ob1WWESwcW:oCbmBDS7cQKQoehTeLj0D6O9h0w7OFm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_3ea1af79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7"
    family = "Mirai"
    file_name = ".Sarm64"
    file_type = "elf"
    first_seen = "2026-12-21 01:50:04"
  condition:
    hash.sha256(0, filesize) == "3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7"
}
```

### Sample 92: `4f8a21022c50fb62`

| Field | Value |
|---|---|
| SHA-256 | `4f8a21022c50fb62893d9d7b2c22324c022eabd0b8f5135a75ddfcedf71be053` |
| Family label | `VisionBot` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-21 01:48:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `134f9800fabb06683e2c92f32548f21c` |
| SHA-1 | `c77d61f725a8d1b51a0d610bd8b5379601fa8df8` |
| SHA-256 | `4f8a21022c50fb62893d9d7b2c22324c022eabd0b8f5135a75ddfcedf71be053` |
| SHA3-384 | `e0af72c196992ab5db5468c626f40219952052aa2da759b0421f2c75dc403f1f7278eae44067f40557da1e91a1589403` |
| TLSH | `T1C2660797B8D24982C4E43A37B8BE81C432631EB99B8716566D05FE3C3EBE5D90E34714` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:NYGD6KgBNlwAnsz3Gl2kIJdDtuVnnP3/+QV86Eg5EZ7:NYGDg5Uz37xC3/+mEZ7` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_092_4f8a2102
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f8a21022c50fb62893d9d7b2c22324c022eabd0b8f5135a75ddfcedf71be053"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-21 01:48:21"
  condition:
    hash.sha256(0, filesize) == "4f8a21022c50fb62893d9d7b2c22324c022eabd0b8f5135a75ddfcedf71be053"
}
```

### Sample 93: `05a39d3bd05becee`

| Field | Value |
|---|---|
| SHA-256 | `05a39d3bd05becee622a93f1bbdbabb24997eb31724e0592fda15713b99bf24e` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-21 01:48:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6925027fa608b9d415814e5af229a3a6` |
| SHA-1 | `59f44e8674f54ee6c1ad8f2fb4ba788a4a0ce302` |
| SHA-256 | `05a39d3bd05becee622a93f1bbdbabb24997eb31724e0592fda15713b99bf24e` |
| SHA3-384 | `b951b8d863016f9c49aca5b51a595533a318b4ebd8f6ed56151215a911924721e21201e2674bc56ccea4daf15b8d43cb` |
| TLSH | `T179661897B8D24952C4E83A77B8BE81C433631EB99B8712566D05FE383EBE1D90E34714` |
| TELFHASH | `t199d05e569f2d63ccabc04891084c42295fc03ffc23e0af58ce9d11590e154ca74f9064` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:t4OSiBr1Zu1jHVH7x/tYkCPIzc29KxX/CFElrGVbKOCIE65OkfEg5EI:OOSidjUxllOIznVbKOnEVGEI` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_093_05a39d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05a39d3bd05becee622a93f1bbdbabb24997eb31724e0592fda15713b99bf24e"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-21 01:48:17"
  condition:
    hash.sha256(0, filesize) == "05a39d3bd05becee622a93f1bbdbabb24997eb31724e0592fda15713b99bf24e"
}
```

### Sample 94: `b1a7c878205a37fe`

| Field | Value |
|---|---|
| SHA-256 | `b1a7c878205a37fe6cd49076353935ed916c7fd32807f36c86fa9a1f64c8057f` |
| Family label | `VisionBot` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-21 01:47:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07f5e4fbd259a9c210e2f3810ac7affe` |
| SHA-1 | `d242f74c594400edbbc2aeda0debe631a2573e17` |
| SHA-256 | `b1a7c878205a37fe6cd49076353935ed916c7fd32807f36c86fa9a1f64c8057f` |
| SHA3-384 | `11c3b127ceda344185d02fe3ed238498caab75601041d13502ed765364fec8ba7c81415702a6eb55518923b0b4eed139` |
| TLSH | `T16B9533C9B6A488F90D8EC4D3BAA3F7C9B57E175BAB073066C27424491FF85DAEC24414` |
| SSDEEP | `49152:eFx8c6vo8K0xLrxLauqgyFniIIq1Zp3fn108JdOx:e8T6gkiIIabf108XI` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_094_b1a7c878
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1a7c878205a37fe6cd49076353935ed916c7fd32807f36c86fa9a1f64c8057f"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-21 01:47:10"
  condition:
    hash.sha256(0, filesize) == "b1a7c878205a37fe6cd49076353935ed916c7fd32807f36c86fa9a1f64c8057f"
}
```

### Sample 95: `e1ece6e2f932b33a`

| Field | Value |
|---|---|
| SHA-256 | `e1ece6e2f932b33a90c752424929501b4d5bfbeb9b749a8093f0a60135d25614` |
| Family label | `VisionBot` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-21 01:47:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1725b92f8b6f2e6fdbde109cb90b2ab4` |
| SHA-1 | `be2657506eac626d6ffed71d34676422781ad250` |
| SHA-256 | `e1ece6e2f932b33a90c752424929501b4d5bfbeb9b749a8093f0a60135d25614` |
| SHA3-384 | `d01eb2e89f23eb32cbf1018426bc5c072cb1e9e5b21f84cd25f6eb3227390a8df0ddc584de09578fe489de544e36c53f` |
| TLSH | `T1AB7608277B6CEB0EC624213059B1DAE427691C4A41D79527B386F31DE9F20BC4A6ECF1` |
| TELFHASH | `t199a0022346a655cda6680eb86d2cf304baf0dc26d4780c1cbf141ec7c16c414226f57e` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:sIspCim0tNZPA9K6IxvYYWNG/3j/iASNHTaoMXtSSjj8/2nVp3uuHHEt5EF:/YQHxOVp3/nEjEF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_095_e1ece6e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1ece6e2f932b33a90c752424929501b4d5bfbeb9b749a8093f0a60135d25614"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-21 01:47:07"
  condition:
    hash.sha256(0, filesize) == "e1ece6e2f932b33a90c752424929501b4d5bfbeb9b749a8093f0a60135d25614"
}
```

### Sample 96: `c01fca42f02b64e3`

| Field | Value |
|---|---|
| SHA-256 | `c01fca42f02b64e3b34c019d6415534eb0f2a66096093cfe9832fe7857005ff3` |
| Family label | `VisionBot` |
| File name | `3` |
| File type | `elf` |
| First seen | `2026-12-21 01:47:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `935d03077030909336f91609a18b1318` |
| SHA-1 | `9c26e07844d838d5a1ec9563001466aa837c84ab` |
| SHA-256 | `c01fca42f02b64e3b34c019d6415534eb0f2a66096093cfe9832fe7857005ff3` |
| SHA3-384 | `3d4e6547130c95a926576e1a1835a515034749860bd2207c76089d0dab408af934a95badd97354768e74470eeadbbd1a` |
| TLSH | `T1EC95337296CCB91FD0C7657E51F940908DBA4E13B832FB5E7B9B62B0C27488701A917B` |
| TELFHASH | `t14c90020307ce10d840626650540d27118381526267c58075b2c37093182129020ab409` |
| SSDEEP | `49152:NocLwkgwRm5qfAu+tiwIZH/sAkbg29Nh8vN7+B0LPyAoRhHQxyfGwI:HLwgctiwIZsXKvN+B0LPGK+y` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_096_c01fca42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c01fca42f02b64e3b34c019d6415534eb0f2a66096093cfe9832fe7857005ff3"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-21 01:47:04"
  condition:
    hash.sha256(0, filesize) == "c01fca42f02b64e3b34c019d6415534eb0f2a66096093cfe9832fe7857005ff3"
}
```

### Sample 97: `39b25d3b370aed0a`

| Field | Value |
|---|---|
| SHA-256 | `39b25d3b370aed0a85c6e85b44e8e976ee8fca107709894c1ac7fcddacc19a2f` |
| Family label | `VisionBot` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-21 01:45:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `814d5a8c5d9f82b85715e16f1308ff3f` |
| SHA-1 | `a0a1caeabc4f5ea4fd496882373a5602c1fa3bb3` |
| SHA-256 | `39b25d3b370aed0a85c6e85b44e8e976ee8fca107709894c1ac7fcddacc19a2f` |
| SHA3-384 | `c4edae6b6573e0d82b79542e6c6b59e8a55fbfc7f0da50e7b89de7cddbffb0ff4e82e708b4f62dbc35d6c8de9f4ab243` |
| TLSH | `T1D2660897B9D24992C4E43A77B8BE80C433631EB98B8753166D05FA383EBE5D90E35314` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:vYBYb47akMN9xSCzwGILdwMQiC5CgtDlTk9bmO5PgnfwktqVv6Eg5EV:wBYbkMzxxz7sdJ5w8bmO5YnfwktqVIEV` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_097_39b25d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39b25d3b370aed0a85c6e85b44e8e976ee8fca107709894c1ac7fcddacc19a2f"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-21 01:45:29"
  condition:
    hash.sha256(0, filesize) == "39b25d3b370aed0a85c6e85b44e8e976ee8fca107709894c1ac7fcddacc19a2f"
}
```

### Sample 98: `9d5a1f953603ca18`

| Field | Value |
|---|---|
| SHA-256 | `9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-21 01:45:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e7ab19ded45c1d496326059efa3f1ac` |
| SHA-1 | `776c7363e0b7b733dc7e28090f40627c1b67e354` |
| SHA-256 | `9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2` |
| SHA3-384 | `fb674580071360f9be3b450d5299d0b03fd105bdf82b022817a2c45c15346a55c4c203d56f6cfa021647d9fe80d41cd7` |
| TLSH | `T1D6257C1AB2B2F17CD00BC03457DBCAA25535F47526322D7F36C4DA352EA6CE12369B62` |
| TELFHASH | `t150d159b04af635b0aaebca117353f4b68d7218f522e435a01b266d88dfc5fc00d9681b` |
| SSDEEP | `12288:VlQaVSRuMz283mngjHOBd4H1GvhNckD4d1GezuERUTz1ZWeoKrF2aycX7HPrEHX:hVSLz26mngAhNcksd1bvRblKrxz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_9d5a1f95
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-21 01:45:08"
  condition:
    hash.sha256(0, filesize) == "9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2"
}
```

### Sample 99: `b57d93708b798f62`

| Field | Value |
|---|---|
| SHA-256 | `b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca` |
| Family label | `VisionBot` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-21 01:45:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `117ff4eed6934215e8b6b9aebd229f9a` |
| SHA-1 | `1d9341fab930421033b64bafd09d14f4776a17ad` |
| SHA-256 | `b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca` |
| SHA3-384 | `f56cc0091ef534f9a1f903414ae71708c76ad60decf4f4d815aea28a60e1701ef350d2c2f725f1f68a9cba5ed04ffec6` |
| TLSH | `T1EA953398D7C9768BA9393C59BBD9E2019FEDC93EDB39E2A4721DF06070D048C9887135` |
| SSDEEP | `49152:XCD8jXf1HOQJQognlcu6I06oulhPo3mh7drg0:yDOfjQognlgP6oulhj7d/` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_099_b57d9370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-21 01:45:05"
  condition:
    hash.sha256(0, filesize) == "b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca"
}
```

### Sample 100: `c954401843f2bfca`

| Field | Value |
|---|---|
| SHA-256 | `c954401843f2bfcaf54a2780b74b6f8b8a878380132d5717cc9f78f7755a454f` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-21 01:44:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92446f6f62eb3c82a69f94721219a12a` |
| SHA-1 | `1af126a6605f6f858acd61ffd439c9476e328e58` |
| SHA-256 | `c954401843f2bfcaf54a2780b74b6f8b8a878380132d5717cc9f78f7755a454f` |
| SHA3-384 | `a9e1e2704bfdb7bba3be7de95a22a11d8486bb569a1a8eb244d4f4b588a059f44e7f99d387e19162f1a19689ed6a4554` |
| TLSH | `T1E0665C43FA092FA6C92449334AB34E6127726D446B318752A744F6BFACF73460F56F88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:v3V5Bg9DNXqvBg7xl1SJ9W6piRmjIoL/90ktGnvRZzS1kZsOfzE35En:fDBg9DN6vBaL1q9W6piRmjU7NZsREn` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_100_c9544018
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c954401843f2bfcaf54a2780b74b6f8b8a878380132d5717cc9f78f7755a454f"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-21 01:44:18"
  condition:
    hash.sha256(0, filesize) == "c954401843f2bfcaf54a2780b74b6f8b8a878380132d5717cc9f78f7755a454f"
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
 * Generated: 2026-12-21T05:53:20.247835+00:00
 */

rule MalwareBazaar_unknown_001_c36776d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c36776d60ad932d40efd25dd407b634443a2056a7fc268aad8629805be3886ed"
    family = "unknown"
    file_name = "Bооtsехеc64.exe"
    file_type = "exe"
    first_seen = "2026-12-21 05:52:22"
  condition:
    hash.sha256(0, filesize) == "c36776d60ad932d40efd25dd407b634443a2056a7fc268aad8629805be3886ed"
}

rule MalwareBazaar_unknown_002_52a595ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7"
    family = "unknown"
    file_name = "52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7.exe"
    file_type = "exe"
    first_seen = "2026-12-21 05:41:18"
  condition:
    hash.sha256(0, filesize) == "52a595ae77666dea8f07a7b36ede3da9b497bb2714723769a67a3e97acf8eda7"
}

rule MalwareBazaar_unknown_003_c4416a19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c4416a19f8f93a8f7f5cfdcb061a44cfccd307706118fbd54b63fc353d1802f4"
    family = "unknown"
    file_name = "enable-shader.zip"
    file_type = "zip"
    first_seen = "2026-12-21 05:33:09"
  condition:
    hash.sha256(0, filesize) == "c4416a19f8f93a8f7f5cfdcb061a44cfccd307706118fbd54b63fc353d1802f4"
}

rule MalwareBazaar_unknown_004_5c4319e8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c4319e8b946ca134dff3d22ee7ce6d7cdbe6cc73796132961fb1965194ec672"
    family = "unknown"
    file_name = "copy-game.zip"
    file_type = "zip"
    first_seen = "2026-12-21 05:33:03"
  condition:
    hash.sha256(0, filesize) == "5c4319e8b946ca134dff3d22ee7ce6d7cdbe6cc73796132961fb1965194ec672"
}

rule MalwareBazaar_unknown_005_ad9e68dc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad9e68dc6ccb6753ba4f48d677a4b979ab28c8fdc2baf6480f02d6912129845b"
    family = "unknown"
    file_name = "TrojanDownloader.exe"
    file_type = "exe"
    first_seen = "2026-12-21 05:24:24"
  condition:
    hash.sha256(0, filesize) == "ad9e68dc6ccb6753ba4f48d677a4b979ab28c8fdc2baf6480f02d6912129845b"
}

rule MalwareBazaar_unknown_006_8e62fc18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6"
    family = "unknown"
    file_name = "8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6"
    file_type = "elf"
    first_seen = "2026-12-21 05:03:20"
  condition:
    hash.sha256(0, filesize) == "8e62fc18d81c7c5a80bfeb39102a6052c5aa997a5e4ec94fc45a3427f26cd0b6"
}

rule MalwareBazaar_Prometei_007_17bf0469
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8"
    family = "Prometei"
    file_name = "17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8"
    file_type = "elf"
    first_seen = "2026-12-21 04:49:42"
  condition:
    hash.sha256(0, filesize) == "17bf0469539a699c408cb8f2d30a9251fb49b1d4af2538d2e78125aff0383fd8"
}

rule MalwareBazaar_Prometei_008_84b33e9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1"
    family = "Prometei"
    file_name = "k.php"
    file_type = "elf"
    first_seen = "2026-12-21 04:17:48"
  condition:
    hash.sha256(0, filesize) == "84b33e9ea50f87682ad0d0299131c478672b83258e952216dc366b3c590822a1"
}

rule MalwareBazaar_unknown_009_d523c937
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4"
    family = "unknown"
    file_name = "d0f39d5206a1cf19a41ed73a46f1c46d2ac9198daf5143831ace5b2086fe8ef6.zip"
    file_type = "zip"
    first_seen = "2026-12-21 04:14:24"
  condition:
    hash.sha256(0, filesize) == "d523c937e05ee91815b84542786ffa2bc2f2056b319933d625d39bfc7b72fef4"
}

rule MalwareBazaar_unknown_010_78dd3a2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 04:11:03"
  condition:
    hash.sha256(0, filesize) == "78dd3a2b3d3858dcadbcefe5b3e0e101929f901eb3116454e60a1572265bfcc4"
}

rule MalwareBazaar_WannaCry_011_88e027b9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547"
    family = "WannaCry"
    file_name = "88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547"
    file_type = "dll"
    first_seen = "2026-12-21 04:11:01"
  condition:
    hash.sha256(0, filesize) == "88e027b9573ac66a75a76f3021895b229f58053d47b85d43ccd9b0bd65ce7547"
}

rule MalwareBazaar_ConnectWise_012_b42da348
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b"
    family = "ConnectWise"
    file_name = "b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b.msi"
    file_type = "msi"
    first_seen = "2026-12-21 04:01:20"
  condition:
    hash.sha256(0, filesize) == "b42da3489c35c5cf471ad87f5ba3e86711ba5e8929131c79f4154d52ee301d6b"
}

rule MalwareBazaar_unknown_013_b687bcc1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b687bcc124e4cab1747616bf3edfaede073797c10af970f475ae48ff6a9dbaca"
    family = "unknown"
    file_name = "e-Tax.apk"
    file_type = "apk"
    first_seen = "2026-12-21 04:00:12"
  condition:
    hash.sha256(0, filesize) == "b687bcc124e4cab1747616bf3edfaede073797c10af970f475ae48ff6a9dbaca"
}

rule MalwareBazaar_Loki_014_25e23b1a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844"
    family = "Loki"
    file_name = "972AD636D43B74B7E978226F86F46FE7.exe"
    file_type = "exe"
    first_seen = "2026-12-21 03:35:07"
  condition:
    hash.sha256(0, filesize) == "25e23b1ac9e9689d42ce07700040b81f05c7952be215b2c9019ef52b4ff31844"
}

rule MalwareBazaar_unknown_015_3e82e2f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e82e2f593c14775a374fbde41cd8f225896e0b4d1d10a159845e9c4b3b356c9"
    family = "unknown"
    file_name = "3e82e2f593c14775.bin"
    file_type = "exe"
    first_seen = "2026-12-21 03:25:05"
  condition:
    hash.sha256(0, filesize) == "3e82e2f593c14775a374fbde41cd8f225896e0b4d1d10a159845e9c4b3b356c9"
}

rule MalwareBazaar_unknown_016_fbe8c9ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbe8c9ca858c35c0e0fea0129930134a6392f32239a592e8fa2b165249fd54da"
    family = "unknown"
    file_name = "reborn.x86_64"
    file_type = "elf"
    first_seen = "2026-12-21 03:15:41"
  condition:
    hash.sha256(0, filesize) == "fbe8c9ca858c35c0e0fea0129930134a6392f32239a592e8fa2b165249fd54da"
}

rule MalwareBazaar_unknown_017_c08d2484
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c08d24847802ebbb0f7621ed249fc7f08143d9406cb6f10fd75f779152a282fe"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 03:15:04"
  condition:
    hash.sha256(0, filesize) == "c08d24847802ebbb0f7621ed249fc7f08143d9406cb6f10fd75f779152a282fe"
}

rule MalwareBazaar_unknown_018_2e258b55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4"
    family = "unknown"
    file_name = "2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4.exe"
    file_type = "exe"
    first_seen = "2026-12-21 03:08:45"
  condition:
    hash.sha256(0, filesize) == "2e258b55d5bca676e07df3bb7cb717fd55dc11905f783101864d419637c4bbd4"
}

rule MalwareBazaar_unknown_019_53e6f3c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd"
    family = "unknown"
    file_name = "53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd.elf"
    file_type = "elf"
    first_seen = "2026-12-21 03:03:36"
  condition:
    hash.sha256(0, filesize) == "53e6f3c3cc9a8018a7bfaf307aeab053eb0ee264867ee202b2c90b415241fffd"
}

rule MalwareBazaar_Mirai_020_2abe7534
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122"
    family = "Mirai"
    file_name = "wj0s.arm64"
    file_type = "elf"
    first_seen = "2026-12-21 03:00:05"
  condition:
    hash.sha256(0, filesize) == "2abe75342be195fc6133d7dade60e19b685fba88a1e8b6d85af75718ac08d122"
}

rule MalwareBazaar_unknown_021_859ba25a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b"
    family = "unknown"
    file_name = "859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:58:44"
  condition:
    hash.sha256(0, filesize) == "859ba25a7fa4ed31ac7b261a2207a9f78514abb23acd14adae7e23cefd0d045b"
}

rule MalwareBazaar_unknown_022_49ed3fe9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c"
    family = "unknown"
    file_name = "49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:58:39"
  condition:
    hash.sha256(0, filesize) == "49ed3fe96639210a5568205e58bceb838f2cd57cf9bcb9fa758007252bd8db4c"
}

rule MalwareBazaar_unknown_023_83ace6f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389"
    family = "unknown"
    file_name = "83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:58:35"
  condition:
    hash.sha256(0, filesize) == "83ace6f5dc94fa4795116d8ca9abddc3b8977048f0f70c828f99c9b7235ef389"
}

rule MalwareBazaar_unknown_024_a963d55c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a963d55c8b1a99f01f4c5e5cdbe5ef4efa6011ee5d00f3d4104f6a2bdc562634"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 02:57:03"
  condition:
    hash.sha256(0, filesize) == "a963d55c8b1a99f01f4c5e5cdbe5ef4efa6011ee5d00f3d4104f6a2bdc562634"
}

rule MalwareBazaar_unknown_025_92aa755e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da"
    family = "unknown"
    file_name = "92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:56:04"
  condition:
    hash.sha256(0, filesize) == "92aa755e49e10ece192816ae5209be7dac385a22ca484bcb1fbee0eec97ca8da"
}

rule MalwareBazaar_unknown_026_f53e10b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63"
    family = "unknown"
    file_name = "f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:55:58"
  condition:
    hash.sha256(0, filesize) == "f53e10b026592c6df62f9526a6678f7a4faa24f575feb0b7c96867bd3d582d63"
}

rule MalwareBazaar_unknown_027_459d4cd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e"
    family = "unknown"
    file_name = "459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:53:29"
  condition:
    hash.sha256(0, filesize) == "459d4cd83b9997cb2d745cdeda81cff0b13b021f375519abed8c34cdc5d1212e"
}

rule MalwareBazaar_unknown_028_004e276b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1"
    family = "unknown"
    file_name = "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:42"
  condition:
    hash.sha256(0, filesize) == "004e276b8df76bf331db73a66a9cdadfb195ccaf5b76bf156982a388676d25b1"
}

rule MalwareBazaar_unknown_029_1c6e09db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a"
    family = "unknown"
    file_name = "1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:37"
  condition:
    hash.sha256(0, filesize) == "1c6e09dbd804e96a4352986446c1a373a030c9e5590e3473f412689e88ddbf7a"
}

rule MalwareBazaar_unknown_030_f29f7035
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941"
    family = "unknown"
    file_name = "f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:33"
  condition:
    hash.sha256(0, filesize) == "f29f7035f1641e7d616a703a8926e4303fab80576714788635bb78ed9534f941"
}

rule MalwareBazaar_unknown_031_395a978d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d"
    family = "unknown"
    file_name = "395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:52:27"
  condition:
    hash.sha256(0, filesize) == "395a978d8af95074cf8ada91f2fd863f80bc771053d372079f3512ee2de5ee4d"
}

rule MalwareBazaar_unknown_032_a88c38eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329"
    family = "unknown"
    file_name = "a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:51:10"
  condition:
    hash.sha256(0, filesize) == "a88c38eb3326b21c8e8e5cc66b8bbe9dc7c6c58e1ff50c8e8870c52e9454c329"
}

rule MalwareBazaar_unknown_033_c04daf19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9"
    family = "unknown"
    file_name = "c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:51:02"
  condition:
    hash.sha256(0, filesize) == "c04daf19d859f0e2fba2ad92f3c1a92e07d969b606143ca29f430d48d3ecf6c9"
}

rule MalwareBazaar_RustyStealer_034_e5d55a9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e"
    family = "RustyStealer"
    file_name = "e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:50:56"
  condition:
    hash.sha256(0, filesize) == "e5d55a9f8a8c58bb5fe97fb1d9ca41e1431635c63725c8f13cbed21b4925cc3e"
}

rule MalwareBazaar_RustyStealer_035_303b9ddf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8"
    family = "RustyStealer"
    file_name = "303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:48:36"
  condition:
    hash.sha256(0, filesize) == "303b9ddfcbf541b92bb05ea53b250f3c58add68f51c6c96a28904df2507e9bb8"
}

rule MalwareBazaar_unknown_036_d03d1eb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e"
    family = "unknown"
    file_name = "d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:48:32"
  condition:
    hash.sha256(0, filesize) == "d03d1eb4ebb30f81d7373ba35d3edfa2998fad22708d6603c6babcdac303d91e"
}

rule MalwareBazaar_RustyStealer_037_0cbcba6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5"
    family = "RustyStealer"
    file_name = "0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:48:26"
  condition:
    hash.sha256(0, filesize) == "0cbcba6e68aadc182eca9d64609f17be7ac74635fc3615add24e3135252738d5"
}

rule MalwareBazaar_unknown_038_19a1c862
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1"
    family = "unknown"
    file_name = "19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1"
    file_type = "exe"
    first_seen = "2026-12-21 02:45:35"
  condition:
    hash.sha256(0, filesize) == "19a1c8626bef4d1f182e275f287dd2b17bddae09b680cc100c8cd2d8adf442b1"
}

rule MalwareBazaar_unknown_039_8c02e540
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56"
    family = "unknown"
    file_name = "8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56"
    file_type = "exe"
    first_seen = "2026-12-21 02:44:07"
  condition:
    hash.sha256(0, filesize) == "8c02e5407cb9a12e299010d207ace5dab56d5ac8c6d30103c8ab28ab7589bd56"
}

rule MalwareBazaar_Meterpreter_040_d851b045
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e"
    family = "Meterpreter"
    file_name = "d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:43:40"
  condition:
    hash.sha256(0, filesize) == "d851b045cdb89d69c8e58bfa0a08b70f4e5e6a2a186bff6defd9e7b639c5329e"
}

rule MalwareBazaar_unknown_041_ffba0466
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41"
    family = "unknown"
    file_name = "ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:43:34"
  condition:
    hash.sha256(0, filesize) == "ffba046635fbaef173582c47e8e11cd82dd39420f33dd2e569ff10e373c17c41"
}

rule MalwareBazaar_unknown_042_f71c465e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210"
    family = "unknown"
    file_name = "f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:43:28"
  condition:
    hash.sha256(0, filesize) == "f71c465ec5d6585ffb849486cf536272159f3d45e24e8dccc62cb47066865210"
}

rule MalwareBazaar_unknown_043_e8456e55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810"
    family = "unknown"
    file_name = "e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810"
    file_type = "exe"
    first_seen = "2026-12-21 02:40:06"
  condition:
    hash.sha256(0, filesize) == "e8456e551df65156013e915c7ec7d07d58b480d64ef560f2c06b9c756fb68810"
}

rule MalwareBazaar_unknown_044_02e5b85b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461"
    family = "unknown"
    file_name = "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461.apk"
    file_type = "apk"
    first_seen = "2026-12-21 02:39:52"
  condition:
    hash.sha256(0, filesize) == "02e5b85bccd3c0c15c4d5e4e11258e7f23e19a2263c4e25d2a76154d777a3461"
}

rule MalwareBazaar_ConnectWise_045_9e9e8013
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53"
    family = "ConnectWise"
    file_name = "9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:35:56"
  condition:
    hash.sha256(0, filesize) == "9e9e8013245d8f420f9052764026cfb18e6777f9c1e4f4d22d55e9118bcf5d53"
}

rule MalwareBazaar_unknown_046_15ae3390
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb"
    family = "unknown"
    file_name = "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb.bin"
    file_type = "macho"
    first_seen = "2026-12-21 02:33:35"
  condition:
    hash.sha256(0, filesize) == "15ae3390c516044c8777f1b708889bfa36460bb006542845e46a3a17474adebb"
}

rule MalwareBazaar_unknown_047_205f08c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1"
    family = "unknown"
    file_name = "205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1.msi"
    file_type = "msi"
    first_seen = "2026-12-21 02:33:29"
  condition:
    hash.sha256(0, filesize) == "205f08c1a3ed29ab860ac4741ba888d5f7061772a72aced6bae37d6a013aeed1"
}

rule MalwareBazaar_Mirai_048_19d4cccf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599"
    family = "Mirai"
    file_name = "19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:31:02"
  condition:
    hash.sha256(0, filesize) == "19d4cccf2b8b3b02d61cedd89fa966243154f9a01470c198525e922683cfe599"
}

rule MalwareBazaar_Mirai_049_b1bdf582
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff"
    family = "Mirai"
    file_name = "b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:30:57"
  condition:
    hash.sha256(0, filesize) == "b1bdf582cfb8e1bb24437f3ee088bb1a80542313c5d091d48122ed904b9c98ff"
}

rule MalwareBazaar_unknown_050_897a0f17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "897a0f1706d45c4aaa78d8005b720d1bf5363b076106b950acc60989ced3b7e2"
    family = "unknown"
    file_name = "65f3cee0dd426e9cc42f0ad13e4e1e5421ac326680ccf40c85694be4777458b1.zip"
    file_type = "zip"
    first_seen = "2026-12-21 02:29:04"
  condition:
    hash.sha256(0, filesize) == "897a0f1706d45c4aaa78d8005b720d1bf5363b076106b950acc60989ced3b7e2"
}

rule MalwareBazaar_VisionBot_051_e80018cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606"
    family = "VisionBot"
    file_name = "e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606"
    file_type = "elf"
    first_seen = "2026-12-21 02:28:35"
  condition:
    hash.sha256(0, filesize) == "e80018cd441152a849c8636b7551f34e7faf85970bbb761702f38f282a1c8606"
}

rule MalwareBazaar_VisionBot_052_08fe94d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08fe94d52db5f1cbe35096869e85b955d058d108ecd3b53e9e2f206285ebcf10"
    family = "VisionBot"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-21 02:22:05"
  condition:
    hash.sha256(0, filesize) == "08fe94d52db5f1cbe35096869e85b955d058d108ecd3b53e9e2f206285ebcf10"
}

rule MalwareBazaar_ConnectWise_053_b05e9108
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1"
    family = "ConnectWise"
    file_name = "b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:21:05"
  condition:
    hash.sha256(0, filesize) == "b05e910884ae4ec2f2314bdfcefb8ccdf2308116aefc840942802eca395b3dd1"
}

rule MalwareBazaar_ConnectWise_054_cf1adecc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c"
    family = "ConnectWise"
    file_name = "cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:20:57"
  condition:
    hash.sha256(0, filesize) == "cf1adecc2ed78ee808c145a1f2d285fa1166640e20e7bc79b416983ac6959f4c"
}

rule MalwareBazaar_unknown_055_ad6b9905
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad6b9905dee86004babf419c60ad1b3c2826fb23a88b527053af0026c0ea50a2"
    family = "unknown"
    file_name = "mv"
    file_type = "sh"
    first_seen = "2026-12-21 02:19:05"
  condition:
    hash.sha256(0, filesize) == "ad6b9905dee86004babf419c60ad1b3c2826fb23a88b527053af0026c0ea50a2"
}

rule MalwareBazaar_VisionBot_056_5f339118
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f3391183b57a8a2086035e8ac751671bbcc75956f70eb35e10d685379cae280"
    family = "VisionBot"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-21 02:18:10"
  condition:
    hash.sha256(0, filesize) == "5f3391183b57a8a2086035e8ac751671bbcc75956f70eb35e10d685379cae280"
}

rule MalwareBazaar_VisionBot_057_31e51388
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31e513888ccd76ccf8b9e6e4bfa3baadf3e880e55b9a713ee56f977f0c21838f"
    family = "VisionBot"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-21 02:18:07"
  condition:
    hash.sha256(0, filesize) == "31e513888ccd76ccf8b9e6e4bfa3baadf3e880e55b9a713ee56f977f0c21838f"
}

rule MalwareBazaar_Mirai_058_06866aa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7"
    family = "Mirai"
    file_name = ".Sarmhf"
    file_type = "elf"
    first_seen = "2026-12-21 02:18:05"
  condition:
    hash.sha256(0, filesize) == "06866aa6a423b81f8a8d2dad9042d622b91105c1d47c94b00f15291cf40124d7"
}

rule MalwareBazaar_unknown_059_24c9f082
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df"
    family = "unknown"
    file_name = "24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:17:33"
  condition:
    hash.sha256(0, filesize) == "24c9f082963596f4ea8969e9bc57f93bcaec3ce8a5969f1d4f27d8e3c0a879df"
}

rule MalwareBazaar_Mirai_060_2236c893
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8"
    family = "Mirai"
    file_name = ".Sarm"
    file_type = "elf"
    first_seen = "2026-12-21 02:17:04"
  condition:
    hash.sha256(0, filesize) == "2236c893c72949649d159775e20c86a541c15a913b348f993aae7d788aa5b2b8"
}

rule MalwareBazaar_VisionBot_061_4543766b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4543766b85eeada7a31a3b3c580e56fda278b3617f1fa7c7902a18ed417d7181"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-21 02:16:07"
  condition:
    hash.sha256(0, filesize) == "4543766b85eeada7a31a3b3c580e56fda278b3617f1fa7c7902a18ed417d7181"
}

rule MalwareBazaar_VisionBot_062_5aa61fca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5aa61fcad31adb0be17e288f8c14deecf266c288f1e48020038445c256be24d6"
    family = "VisionBot"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-21 02:16:04"
  condition:
    hash.sha256(0, filesize) == "5aa61fcad31adb0be17e288f8c14deecf266c288f1e48020038445c256be24d6"
}

rule MalwareBazaar_ConnectWise_063_60595cf0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886"
    family = "ConnectWise"
    file_name = "60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886.exe"
    file_type = "exe"
    first_seen = "2026-12-21 02:15:58"
  condition:
    hash.sha256(0, filesize) == "60595cf0756f61e27e06c0e5d7bdb36cdd45160ece6e1b4bb20ef05f207e0886"
}

rule MalwareBazaar_VisionBot_064_d21267f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d21267f93ad4386a319c867ce9c4c9944247177a7888ca881d1523bec2963b74"
    family = "VisionBot"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-21 02:14:05"
  condition:
    hash.sha256(0, filesize) == "d21267f93ad4386a319c867ce9c4c9944247177a7888ca881d1523bec2963b74"
}

rule MalwareBazaar_unknown_065_ea247539
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316"
    family = "unknown"
    file_name = "ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:13:28"
  condition:
    hash.sha256(0, filesize) == "ea247539623d3119c93328254dc2eed543de5c03a6adcbe26295646780915316"
}

rule MalwareBazaar_VisionBot_066_d5f66605
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5f666057a428744586bfa41c0654b04f13290b653ed780a3169f4939e52a3b2"
    family = "VisionBot"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-21 02:13:05"
  condition:
    hash.sha256(0, filesize) == "d5f666057a428744586bfa41c0654b04f13290b653ed780a3169f4939e52a3b2"
}

rule MalwareBazaar_Snowlight_067_7b933345
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f"
    family = "Snowlight"
    file_name = "7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:12:30"
  condition:
    hash.sha256(0, filesize) == "7b933345818d6424c6e8e3b3c1012802f3e586d15bc9293e49ce60d0a748340f"
}

rule MalwareBazaar_VisionBot_068_9d609312
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d6093124592592b7fdb952326d747719af8cfa6cd62be2e60554867e90109d1"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-21 02:12:06"
  condition:
    hash.sha256(0, filesize) == "9d6093124592592b7fdb952326d747719af8cfa6cd62be2e60554867e90109d1"
}

rule MalwareBazaar_Mirai_069_f8dcbea0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b"
    family = "Mirai"
    file_name = "wj0s.arm"
    file_type = "elf"
    first_seen = "2026-12-21 02:12:03"
  condition:
    hash.sha256(0, filesize) == "f8dcbea035c790e86262e506264d75705e0620cf7ec9cc5a4d20e0f3ccdd745b"
}

rule MalwareBazaar_Mirai_070_89e9f2b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d"
    family = "Mirai"
    file_name = "89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d.elf"
    file_type = "elf"
    first_seen = "2026-12-21 02:11:02"
  condition:
    hash.sha256(0, filesize) == "89e9f2b6618d3ba5f8a5333c18fe0d3b4af2ee8ffe6767fdde041613ac407e4d"
}

rule MalwareBazaar_VisionBot_071_8a87061a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a87061a7363f3ec3dfe862038d6fc128e48d5c4d6de55b39986e79af98c8884"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-21 02:08:18"
  condition:
    hash.sha256(0, filesize) == "8a87061a7363f3ec3dfe862038d6fc128e48d5c4d6de55b39986e79af98c8884"
}

rule MalwareBazaar_VisionBot_072_8e00361b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e00361b9762c970faa76cc63dbcb8856ad97a8c50606ef7d3f50cfb42e3d7ae"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-21 02:08:03"
  condition:
    hash.sha256(0, filesize) == "8e00361b9762c970faa76cc63dbcb8856ad97a8c50606ef7d3f50cfb42e3d7ae"
}

rule MalwareBazaar_Hajime_073_08e2ed76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08e2ed76e2949ce0b9650e6522071e1b4cc31ccc363b1fcddf263337a814990a"
    family = "Hajime"
    file_name = "i"
    file_type = "elf"
    first_seen = "2026-12-21 02:06:04"
  condition:
    hash.sha256(0, filesize) == "08e2ed76e2949ce0b9650e6522071e1b4cc31ccc363b1fcddf263337a814990a"
}

rule MalwareBazaar_Mirai_074_f8c982bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f"
    family = "Mirai"
    file_name = ".Smips"
    file_type = "elf"
    first_seen = "2026-12-21 02:04:03"
  condition:
    hash.sha256(0, filesize) == "f8c982bc9db31be0a597bc9fced68be0a6680498700f8602ff3813ed6b3d736f"
}

rule MalwareBazaar_Prometei_075_273dee5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "273dee5ec530a8574995543ac98fb68520ba12221a1059329a3741c813a9d0a5"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 02:00:14"
  condition:
    hash.sha256(0, filesize) == "273dee5ec530a8574995543ac98fb68520ba12221a1059329a3741c813a9d0a5"
}

rule MalwareBazaar_VisionBot_076_33f28e49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33f28e499b571b679ac2fe47948b85a9908adaa0c3606f60769fc4165cfcd1cb"
    family = "VisionBot"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-21 02:00:08"
  condition:
    hash.sha256(0, filesize) == "33f28e499b571b679ac2fe47948b85a9908adaa0c3606f60769fc4165cfcd1cb"
}

rule MalwareBazaar_VisionBot_077_cb1b4ec1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb1b4ec19802188ed241f196cabf79993288913223f234a91bc42a7010ade48b"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:26"
  condition:
    hash.sha256(0, filesize) == "cb1b4ec19802188ed241f196cabf79993288913223f234a91bc42a7010ade48b"
}

rule MalwareBazaar_VisionBot_078_ceadd538
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ceadd538d97c68e9ccc6ba866f6d14b39576e12bf4e13341480bc782c1ddbac9"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:22"
  condition:
    hash.sha256(0, filesize) == "ceadd538d97c68e9ccc6ba866f6d14b39576e12bf4e13341480bc782c1ddbac9"
}

rule MalwareBazaar_unknown_079_9b5b88be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b5b88beea21746dbe9bd9cbd8dff3b9506b303f56669a73c02eddde6b14a3d1"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-21 01:59:12"
  condition:
    hash.sha256(0, filesize) == "9b5b88beea21746dbe9bd9cbd8dff3b9506b303f56669a73c02eddde6b14a3d1"
}

rule MalwareBazaar_VisionBot_080_86fc0fd8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86fc0fd8f99dc71895a6218a29dc2bd4be87a724a3157ea5d2fbb0f3e42e4d8e"
    family = "VisionBot"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:10"
  condition:
    hash.sha256(0, filesize) == "86fc0fd8f99dc71895a6218a29dc2bd4be87a724a3157ea5d2fbb0f3e42e4d8e"
}

rule MalwareBazaar_Prometei_081_7046af7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7046af7ec583373e56baede33b3208eb94b5fcbf44ce8dc4ae0d32d62219244b"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:07"
  condition:
    hash.sha256(0, filesize) == "7046af7ec583373e56baede33b3208eb94b5fcbf44ce8dc4ae0d32d62219244b"
}

rule MalwareBazaar_VisionBot_082_680d8dd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "680d8dd9c831a3cbce06606171adc90b338bd18cfa514dd43a3d70259f970445"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-21 01:59:05"
  condition:
    hash.sha256(0, filesize) == "680d8dd9c831a3cbce06606171adc90b338bd18cfa514dd43a3d70259f970445"
}

rule MalwareBazaar_unknown_083_0574a3a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382"
    family = "unknown"
    file_name = "0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382"
    file_type = "exe"
    first_seen = "2026-12-21 01:55:41"
  condition:
    hash.sha256(0, filesize) == "0574a3a67c7d5d268426f56760ea12e994e253a0ea22150eb9e60daff9ed5382"
}

rule MalwareBazaar_VisionBot_084_164cf4d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "164cf4d5254d4d80b86052d90843d08aaa4d69b6ed242bc5726329d73b9e621e"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-21 01:55:26"
  condition:
    hash.sha256(0, filesize) == "164cf4d5254d4d80b86052d90843d08aaa4d69b6ed242bc5726329d73b9e621e"
}

rule MalwareBazaar_VisionBot_085_4c8296e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c8296e6b17acf57aaa65d9be6977b1cf7e1348f58c07aa546e9b4ba993f87d0"
    family = "VisionBot"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-21 01:55:05"
  condition:
    hash.sha256(0, filesize) == "4c8296e6b17acf57aaa65d9be6977b1cf7e1348f58c07aa546e9b4ba993f87d0"
}

rule MalwareBazaar_Hajime_086_bf9ecdc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694"
    family = "Hajime"
    file_name = "bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694"
    file_type = "elf"
    first_seen = "2026-12-21 01:54:30"
  condition:
    hash.sha256(0, filesize) == "bf9ecdc5380c7dc386ed670c4550f7bf15aacfe519e14a3ae4fca3a893342694"
}

rule MalwareBazaar_unknown_087_db3dd421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db3dd42135bc04a38c5ada6c84fee3fddf62eb3baee23faf4f108b2f2522422d"
    family = "unknown"
    file_name = "s.sh"
    file_type = "sh"
    first_seen = "2026-12-21 01:53:09"
  condition:
    hash.sha256(0, filesize) == "db3dd42135bc04a38c5ada6c84fee3fddf62eb3baee23faf4f108b2f2522422d"
}

rule MalwareBazaar_Hajime_088_a4ce988b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4ce988b85b8da72ccf99b2f9fe5a2744d58415ad36c60c8a822c8500de113ad"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-21 01:53:06"
  condition:
    hash.sha256(0, filesize) == "a4ce988b85b8da72ccf99b2f9fe5a2744d58415ad36c60c8a822c8500de113ad"
}

rule MalwareBazaar_Prometei_089_fe2d5661
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe2d566130b221410a8eb7b62d2cc8a1225969aac45f6bf248bde9c5a6e1dbc4"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-21 01:53:04"
  condition:
    hash.sha256(0, filesize) == "fe2d566130b221410a8eb7b62d2cc8a1225969aac45f6bf248bde9c5a6e1dbc4"
}

rule MalwareBazaar_VisionBot_090_495904bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "495904bdc83f67a557b9e43d36bb30130c1d68f8bccfa41408737f06338ca336"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-21 01:50:08"
  condition:
    hash.sha256(0, filesize) == "495904bdc83f67a557b9e43d36bb30130c1d68f8bccfa41408737f06338ca336"
}

rule MalwareBazaar_Mirai_091_3ea1af79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7"
    family = "Mirai"
    file_name = ".Sarm64"
    file_type = "elf"
    first_seen = "2026-12-21 01:50:04"
  condition:
    hash.sha256(0, filesize) == "3ea1af79d6b7e7bc6efc70b09b7770cbd974740627b60e14b21461871a222bd7"
}

rule MalwareBazaar_VisionBot_092_4f8a2102
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f8a21022c50fb62893d9d7b2c22324c022eabd0b8f5135a75ddfcedf71be053"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-21 01:48:21"
  condition:
    hash.sha256(0, filesize) == "4f8a21022c50fb62893d9d7b2c22324c022eabd0b8f5135a75ddfcedf71be053"
}

rule MalwareBazaar_VisionBot_093_05a39d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05a39d3bd05becee622a93f1bbdbabb24997eb31724e0592fda15713b99bf24e"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-21 01:48:17"
  condition:
    hash.sha256(0, filesize) == "05a39d3bd05becee622a93f1bbdbabb24997eb31724e0592fda15713b99bf24e"
}

rule MalwareBazaar_VisionBot_094_b1a7c878
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1a7c878205a37fe6cd49076353935ed916c7fd32807f36c86fa9a1f64c8057f"
    family = "VisionBot"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-21 01:47:10"
  condition:
    hash.sha256(0, filesize) == "b1a7c878205a37fe6cd49076353935ed916c7fd32807f36c86fa9a1f64c8057f"
}

rule MalwareBazaar_VisionBot_095_e1ece6e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1ece6e2f932b33a90c752424929501b4d5bfbeb9b749a8093f0a60135d25614"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-21 01:47:07"
  condition:
    hash.sha256(0, filesize) == "e1ece6e2f932b33a90c752424929501b4d5bfbeb9b749a8093f0a60135d25614"
}

rule MalwareBazaar_VisionBot_096_c01fca42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c01fca42f02b64e3b34c019d6415534eb0f2a66096093cfe9832fe7857005ff3"
    family = "VisionBot"
    file_name = "3"
    file_type = "elf"
    first_seen = "2026-12-21 01:47:04"
  condition:
    hash.sha256(0, filesize) == "c01fca42f02b64e3b34c019d6415534eb0f2a66096093cfe9832fe7857005ff3"
}

rule MalwareBazaar_VisionBot_097_39b25d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39b25d3b370aed0a85c6e85b44e8e976ee8fca107709894c1ac7fcddacc19a2f"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-21 01:45:29"
  condition:
    hash.sha256(0, filesize) == "39b25d3b370aed0a85c6e85b44e8e976ee8fca107709894c1ac7fcddacc19a2f"
}

rule MalwareBazaar_Mirai_098_9d5a1f95
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-21 01:45:08"
  condition:
    hash.sha256(0, filesize) == "9d5a1f953603ca18135aa6a2407dadd3c38aadd30e0c0b0e890dfe9302e413b2"
}

rule MalwareBazaar_VisionBot_099_b57d9370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca"
    family = "VisionBot"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-21 01:45:05"
  condition:
    hash.sha256(0, filesize) == "b57d93708b798f62fd45111a71ff761a1c7e87a3f2893bf47005ce44883c33ca"
}

rule MalwareBazaar_VisionBot_100_c9544018
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c954401843f2bfcaf54a2780b74b6f8b8a878380132d5717cc9f78f7755a454f"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-21 01:44:18"
  condition:
    hash.sha256(0, filesize) == "c954401843f2bfcaf54a2780b74b6f8b8a878380132d5717cc9f78f7755a454f"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
