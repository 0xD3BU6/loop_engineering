# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-08

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 657 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 657 |
| Unique family labels | 8 |
| Unique file types | 9 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 38 |
| Mirai | 38 |
| DDoSAgent | 15 |
| RustyStealer | 3 |
| CoinMiner | 3 |
| MopsStealer | 1 |
| Arechclient2 | 1 |
| Prometei | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 80 |
| exe | 9 |
| msi | 3 |
| sh | 3 |
| vhdx | 1 |
| zip | 1 |
| dll | 1 |
| jar | 1 |
| apk | 1 |

## Per-Sample Analysis

### Sample 1: `5db23b704265282d`

| Field | Value |
|---|---|
| SHA-256 | `5db23b704265282d2e48e79301548c18e753173ddbe368b8cad360491bc174e8` |
| Family label | `unknown` |
| File name | `Punjab-Police-Webiste-Migration-Issues-Meeting.pdf.vhdx` |
| File type | `vhdx` |
| First seen | `2026-12-08 10:50:46` |
| Reporter | `smica83` |
| Tags | `vhdx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1485d76986dd973a0bca4175aa57283` |
| SHA-1 | `396a77797b9fd4e9626bd933566ef4f6d6624d3a` |
| SHA-256 | `5db23b704265282d2e48e79301548c18e753173ddbe368b8cad360491bc174e8` |
| SHA3-384 | `319e0e9c15351b8860cf229d6e406fe59e461f1ccc0d6d292872d4678f8103890796a4edd3127f93805098cde92e3227` |
| TLSH | `T136873C142286E22EFD4A523AE8B56E5D911D3B6C276729CFB14C324C272EFC15270DE7` |
| SSDEEP | `196608:AdIxtikJCeUyBaTLP5QQg46WSTYYyz+T8LG31n4V2MDX2QetTYzC:ULaCeRaramgMbStTY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `vhdx`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_5db23b70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5db23b704265282d2e48e79301548c18e753173ddbe368b8cad360491bc174e8"
    family = "unknown"
    file_name = "Punjab-Police-Webiste-Migration-Issues-Meeting.pdf.vhdx"
    file_type = "vhdx"
    first_seen = "2026-12-08 10:50:46"
  condition:
    hash.sha256(0, filesize) == "5db23b704265282d2e48e79301548c18e753173ddbe368b8cad360491bc174e8"
}
```

### Sample 2: `ed1df55bbfb9101b`

| Field | Value |
|---|---|
| SHA-256 | `ed1df55bbfb9101b28f8b0e3e3a4bab9ad584fe2e63c75c815d3d2f3307291ca` |
| Family label | `RustyStealer` |
| File name | `Copilot.zip` |
| File type | `zip` |
| First seen | `2026-12-08 10:46:13` |
| Reporter | `smica83` |
| Tags | `RustyStealer, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `afaee73da38f9e18749cc11d16f0cc48` |
| SHA-1 | `a3cb3fa7f41fa95338eb356c7469052bb77c756f` |
| SHA-256 | `ed1df55bbfb9101b28f8b0e3e3a4bab9ad584fe2e63c75c815d3d2f3307291ca` |
| SHA3-384 | `f7e6ea7c4d05c955c6de35464c6fa54ef0e322d321bd41dd17b0dd1035be668ed8bb19f10400bc33a9a8c02258d92858` |
| TLSH | `T16085338D43D893FA7FC9CA3A84612D61C400194B49B07F726963A926DD07570EFB4BEB` |
| SSDEEP | `49152:GjXhVyWbxCBldXRhpoikXRj2hiyPVQxtM0e1p/D9g:QVnCXRjkBj0PJ0qpb9g` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_002_ed1df55b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed1df55bbfb9101b28f8b0e3e3a4bab9ad584fe2e63c75c815d3d2f3307291ca"
    family = "RustyStealer"
    file_name = "Copilot.zip"
    file_type = "zip"
    first_seen = "2026-12-08 10:46:13"
  condition:
    hash.sha256(0, filesize) == "ed1df55bbfb9101b28f8b0e3e3a4bab9ad584fe2e63c75c815d3d2f3307291ca"
}
```

### Sample 3: `c1e3049d6cfb855f`

| Field | Value |
|---|---|
| SHA-256 | `c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083` |
| Family label | `unknown` |
| File name | `c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083` |
| File type | `dll` |
| First seen | `2026-12-08 10:43:16` |
| Reporter | `anonymous` |
| Tags | `dll` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4200f0d645cefb9526ad7db008dc8d31` |
| SHA-1 | `9e4d846a770cf1b99ba3754667a3c4ecb60ebc9c` |
| SHA-256 | `c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083` |
| SHA3-384 | `8b19b4b19176848b3404b9c796cc5b1109d91bc5b12fc2a1e88bd89dc80d6d40a6b634e5cfd5ff8f9145abf23237d8dd` |
| IMPHASH | `849f44f8666a7d1d91cd2281d12736ec` |
| TLSH | `T106C69614DB25D9ECE13CD1F678D9E0A581247CB884279D07BACE3B5D369EB21980B31B` |
| SSDEEP | `98304:cw1TXsKVKuQiiieD1LW+FXZpXT9FZElDr2x/H:cw1TXsKcuQiVO3FX/T9FZElux` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_c1e3049d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083"
    family = "unknown"
    file_name = "c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083"
    file_type = "dll"
    first_seen = "2026-12-08 10:43:16"
  condition:
    hash.sha256(0, filesize) == "c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083"
}
```

### Sample 4: `f0c6d00a2b04e136`

| Field | Value |
|---|---|
| SHA-256 | `f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373` |
| Family label | `RustyStealer` |
| File name | `f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373.exe` |
| File type | `exe` |
| First seen | `2026-12-08 10:41:56` |
| Reporter | `Tuxxin` |
| Tags | `exe, RustyStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `428f644846276a37f91faf2c0c52c3ad` |
| SHA-1 | `eff50e877060745c89ccb307e86ba573ad2ee750` |
| SHA-256 | `f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373` |
| SHA3-384 | `08e559d3f71ad8271ba6e17eedb2ab147d10691639d932081434cde2569a4f520a9c8471f10ee5d86f979f8c3867c585` |
| IMPHASH | `57dd4173d77a243cf68f73e0c7da90e8` |
| TLSH | `T156365B03F69181E9C1AAC174CB5A9232AB32B84D46F1B66B3794CBD13E21F507F4E748` |
| SSDEEP | `49152:9Tf32kfr8Pi9oCLh9hezsiurrZxGxxjIDhI0fbm6ZLW49sOV5g026zQmxlAQlxKB:nrl/hhpsW24blx43XZ1+yF` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_004_f0c6d00a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373"
    family = "RustyStealer"
    file_name = "f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373.exe"
    file_type = "exe"
    first_seen = "2026-12-08 10:41:56"
  condition:
    hash.sha256(0, filesize) == "f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373"
}
```

### Sample 5: `dd1a51d295fe5e64`

| Field | Value |
|---|---|
| SHA-256 | `dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7` |
| Family label | `unknown` |
| File name | `dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7` |
| File type | `exe` |
| First seen | `2026-12-08 10:41:55` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8cd4842ec3106364ed31a720d9dd1d9` |
| SHA-1 | `237f818365bc666745a5288b2309acf476f2e8a7` |
| SHA-256 | `dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7` |
| SHA3-384 | `0f188da9de509f73b87113be5e06723c742d37b8bf4830e1636939ea392aea578799ffd77f1ea31f5c5208966713ba6b` |
| IMPHASH | `f4b8b5cd31aa8554449f66ecae8e7b81` |
| TLSH | `T10A346D10BA92C032E666447A4879DFB68C3E7C715F6469CBB3800EFEC9345C16B39B56` |
| SSDEEP | `3072:9rhyfoXcEvJNX16BFQyBQWUeHXqwWJGUzDdsSr83PUnbgLLGtEF2tu99uPIhUVrn:Xp6BJZPpx3P0b5EFGc0eUbf13CwqW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_dd1a51d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7"
    family = "unknown"
    file_name = "dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7"
    file_type = "exe"
    first_seen = "2026-12-08 10:41:55"
  condition:
    hash.sha256(0, filesize) == "dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7"
}
```

### Sample 6: `ce901328883a137d`

| Field | Value |
|---|---|
| SHA-256 | `ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e` |
| Family label | `unknown` |
| File name | `ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e` |
| File type | `exe` |
| First seen | `2026-12-08 10:40:30` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6ee8d97db1d6caf08ab8e90b30e83ee8` |
| SHA-1 | `8fa03f6ceb7e42e4e964eacd9f4f9c2c23607ef9` |
| SHA-256 | `ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e` |
| SHA3-384 | `56e82cc0b0f4c361ad0883abba227b3ff036228f486e7cf2be44304219a0e64d82ed5ce90758919df65ee5864e5f6eb6` |
| IMPHASH | `d9556b17af287adfa20526c305776cc9` |
| TLSH | `T19A546C12A2A508FDEAB7C17DCE524902DA737C564761EACF035049A71E337E49E3EB12` |
| SSDEEP | `3072:eX4Xy7FEaQUjF8HeVjTxFyAYL5F+9GED7Xyyg157yfU/s6fHRYETl29h3ooUZcmK:eoixjF8HeVjTyVL5F+7w7ycTfxwTlJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_ce901328
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e"
    family = "unknown"
    file_name = "ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e"
    file_type = "exe"
    first_seen = "2026-12-08 10:40:30"
  condition:
    hash.sha256(0, filesize) == "ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e"
}
```

### Sample 7: `700ea5fe60889281`

| Field | Value |
|---|---|
| SHA-256 | `700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912` |
| Family label | `unknown` |
| File name | `DefenderUpdate.msi` |
| File type | `msi` |
| First seen | `2026-12-08 10:39:06` |
| Reporter | `SquiblydooBlog` |
| Tags | `msi, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0a6d0c089ec57813898bdf07fdceec97` |
| SHA-1 | `843697305a4395737b237ee77e4aec59324905db` |
| SHA-256 | `700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912` |
| SHA3-384 | `1f9e9788e67dfea3a661fd105a70758fea4a1e3bdf8c32796624ce5c5892b68d9372d3772eb1d0ad6530cf6e25b02973` |
| TLSH | `T1ADE633E0EC954B12DA3FB87485DA71114214BEB22F9448FF73107E016BB6AF57AF9068` |
| SSDEEP | `393216:dEVRJABllaO9/TbNKep+0n3Kw+9VC/rNfUtMWVok:V5aO97bNKepZb+9k/rNctck` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_700ea5fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912"
    family = "unknown"
    file_name = "DefenderUpdate.msi"
    file_type = "msi"
    first_seen = "2026-12-08 10:39:06"
  condition:
    hash.sha256(0, filesize) == "700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912"
}
```

### Sample 8: `e43ec557b678021c`

| Field | Value |
|---|---|
| SHA-256 | `e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf` |
| Family label | `Mirai` |
| File name | `spider.x86` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:54` |
| Reporter | `352E31` |
| Tags | `elf, Mirai, spider, spiderminer, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11847394235a0cf644939378e285cbf1` |
| SHA-1 | `3099c78b0863f73846d5122f5350bb9df99284fb` |
| SHA-256 | `e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf` |
| SHA3-384 | `f0bd74b9ce0b4ef0506c2ba5975798c4960697b0ae98380cf89609d4f7ae88548523bdf4bbfb56b455d87665c6fb88c9` |
| TLSH | `T12FF48F12EA83E972D02300F1525AEF625572F935243BD88BF7E63EB4DA646D1874433E` |
| TELFHASH | `t1425276b33abd89ed27f0a906d34e6b11ed0ad67348e074b254f3149132b2f429eb5835` |
| SSDEEP | `12288:blQcgFnTSOkR3JBlpswqFCUvVfbR+D76q0:blQcfHRZBlpNqFtvVfbS7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_e43ec557
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf"
    family = "Mirai"
    file_name = "spider.x86"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:54"
  condition:
    hash.sha256(0, filesize) == "e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf"
}
```

### Sample 9: `2c5caaa2429215eb`

| Field | Value |
|---|---|
| SHA-256 | `2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865` |
| Family label | `Mirai` |
| File name | `spider.powerpc` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:47` |
| Reporter | `352E31` |
| Tags | `elf, Mirai, spider, spiderminer, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9248cb3368315042f6683a4cd9955043` |
| SHA-1 | `7a988a226c39e0f604b215c34e470d6a7127b9a2` |
| SHA-256 | `2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865` |
| SHA3-384 | `d6989e19e710d77483387f33b98617bd1336ebdb7a85de065a22d7100a950b9a5087e396825295a6007c4bf6e760378b` |
| TLSH | `T1D4056D02B72D0F43E2A32DF0373B27E183EFED5124E4AA44691FBE9552B1971158A9CD` |
| SSDEEP | `6144:DsvFSCc+v1nJv8IrmnqaNp3gMzqsl77scwlV0GqzRKmi9TkNL7+veVVRDQPX+C/S:YvIcUIrm1pwZi/7+vIDIf1DzZOcbbYSU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_2c5caaa2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865"
    family = "Mirai"
    file_name = "spider.powerpc"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:47"
  condition:
    hash.sha256(0, filesize) == "2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865"
}
```

### Sample 10: `f5bb5c17ce9d228c`

| Field | Value |
|---|---|
| SHA-256 | `f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f` |
| Family label | `Mirai` |
| File name | `spider.mipsel` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:40` |
| Reporter | `352E31` |
| Tags | `elf, Mirai, spider, spiderminer, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c3c7d0c860b55f1916ad5c9e89ade07` |
| SHA-1 | `6dee807bbb38e17b7e377dd36432f5f3abcccb35` |
| SHA-256 | `f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f` |
| SHA3-384 | `e0dda06d746a582ebc1a1da168ba1175a5d377a2f84be388c192ad8253d64448e4ab35971d460e8e77e6804904b24e10` |
| TLSH | `T16735E70A6F009EFBD81FCD370AB99B1225CDB49361553B3A3578DA4DBD1A90B09D3CA4` |
| SSDEEP | `12288:7QUAuOh76HNEqpgEG17Cc0RlfNgNHV92OrWf:8UA/h7k/gEAGc0/NgNH9Cf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_f5bb5c17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f"
    family = "Mirai"
    file_name = "spider.mipsel"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:40"
  condition:
    hash.sha256(0, filesize) == "f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f"
}
```

### Sample 11: `aa19f69b169c46ec`

| Field | Value |
|---|---|
| SHA-256 | `aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0` |
| Family label | `Mirai` |
| File name | `spider.mips` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:33` |
| Reporter | `352E31` |
| Tags | `elf, Mirai, spider, spiderminer, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1b04495b346e51d0903a21fb62f5a40` |
| SHA-1 | `e36c1e8177f412a5b4ffaa781d58045383d6c3e9` |
| SHA-256 | `aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0` |
| SHA3-384 | `f0982086569dc5cd992b874c22da6bb8ff2d6d210506ec66ea06c2e55db9ba40042ce7fc7a849b4c84dd608d994f296a` |
| TLSH | `T1EE35D71B2E21DF3EF57883304BF74A24969976D627E18585F19CD61C1E3028EA81F7AC` |
| TELFHASH | `t1e0e19ccb397913e4a6984d4d46dcee218da728de3ea20d338e11d49ed71bb821e24c16` |
| SSDEEP | `12288:mBrYlBmzBXbmARvVz8+s2AS3c6kWzZzBW:orVl6uN8teW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_aa19f69b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0"
    family = "Mirai"
    file_name = "spider.mips"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:33"
  condition:
    hash.sha256(0, filesize) == "aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0"
}
```

### Sample 12: `b682f73d6e52ba7a`

| Field | Value |
|---|---|
| SHA-256 | `b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568` |
| Family label | `Mirai` |
| File name | `spider.armv7l` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:26` |
| Reporter | `352E31` |
| Tags | `elf, Mirai, spider, spiderminer, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4e0b58fbb8c5608e9ff248eda5aee43` |
| SHA-1 | `24cd526f3007d17d3d3214380a5211c7ede9687a` |
| SHA-256 | `b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568` |
| SHA3-384 | `3f7a25ae85bd80566eb884d6bca77d4dd56a852b510da777ab9f77a9026a91f4e27ab526b8c10e1d6415fce85fd64ecc` |
| TLSH | `T19C053A26BD419B51D5D16ABFFFAEC34973032B7CD2EE7102D9145B6437CB88A0E2A102` |
| SSDEEP | `12288:45zFEbOGD+nXCBfYy3JhbfQrGOWBSvf9DGTvdef91ZKsUXjvUwyW2lIYrfKp5hyb:LSsYUuIEf4LrtRXu6iI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_b682f73d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568"
    family = "Mirai"
    file_name = "spider.armv7l"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:26"
  condition:
    hash.sha256(0, filesize) == "b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568"
}
```

### Sample 13: `d0b993e243a17a4d`

| Field | Value |
|---|---|
| SHA-256 | `d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118` |
| Family label | `Mirai` |
| File name | `spider.armv6l` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:20` |
| Reporter | `352E31` |
| Tags | `elf, Mirai, spider, spiderminer, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c5cc8ef8ff491ca0310591a425dd7775` |
| SHA-1 | `b3e4a87f3dc3d7fa745c57f8aab72548e561c5a5` |
| SHA-256 | `d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118` |
| SHA3-384 | `8556e9038acb5041a7dc4bfd13c2d984a272bdb8305c6e24a9ad23c92c72161779135ec998ef67f9ad27dc62a7ca6f35` |
| TLSH | `T1A5053A26BD419B92D1D15ABFFFAEC34973032B7CD2DE7102DD145B643BCA89A0E2A501` |
| SSDEEP | `12288:CrDnhW0cvPw1naunsCchT/xmHzXud11fLYCgdaUygG3uBXgmo67QqIQOQXYRqOaH:ZQlnCsklUUkbPknrTTb6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_d0b993e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118"
    family = "Mirai"
    file_name = "spider.armv6l"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:20"
  condition:
    hash.sha256(0, filesize) == "d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118"
}
```

### Sample 14: `eff2027356c914bb`

| Field | Value |
|---|---|
| SHA-256 | `eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691` |
| Family label | `unknown` |
| File name | `spider.aarch64` |
| File type | `elf` |
| First seen | `2026-12-08 10:37:13` |
| Reporter | `352E31` |
| Tags | `elf, spider, spiderminer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f5b069940df66d1b78dae4ba45c3d8a` |
| SHA-1 | `2e9f99a6eea5b4227a449665fb3dacbec7ba42f1` |
| SHA-256 | `eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691` |
| SHA3-384 | `f8f9fde3cb807fa0e87a19b9b009c1229544f29a2f363374fb3612d72a0f2f902605e161b65be954adedaee948edd0fc` |
| TLSH | `T169058D88FA0E7C12D78AF2BCDD4DD7B2B22B79ECC152D0727E425229D5634E4D6E1824` |
| SSDEEP | `12288:evxAuqt5mMHlKQ/qhZB7JxkkP+AlwymOQCdEMM:vXfKrii+0UO8M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_eff20273
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691"
    family = "unknown"
    file_name = "spider.aarch64"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:13"
  condition:
    hash.sha256(0, filesize) == "eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691"
}
```

### Sample 15: `c8802462ca239181`

| Field | Value |
|---|---|
| SHA-256 | `c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e` |
| Family label | `Mirai` |
| File name | `c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e` |
| File type | `elf` |
| First seen | `2026-12-08 10:31:51` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c30134edd590da542266df832f194394` |
| SHA-1 | `47d9b2dfccc17179380c35c6a1907e76889ae45f` |
| SHA-256 | `c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e` |
| SHA3-384 | `a08c43a0dade752e847651e30e54cf62abfc884497a398c3101fd574af1a0e759c3c6f15d8f49310ec80e114129297b8` |
| TLSH | `T1A721808697D37D2BCC580237CCAF4724A362AE90879EF543F76215190C6F30A1F2118A` |
| SSDEEP | `24:JColMlgP9qD0at6EoKGMrULIddx2HuGID1Nfc7T7z:JColMOFqDPtRr5GIRNy3z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_c8802462
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e"
    family = "Mirai"
    file_name = "c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e"
    file_type = "elf"
    first_seen = "2026-12-08 10:31:51"
  condition:
    hash.sha256(0, filesize) == "c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e"
}
```

### Sample 16: `05a9dffc4564d47d`

| Field | Value |
|---|---|
| SHA-256 | `05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7` |
| Family label | `MopsStealer` |
| File name | `App.exe` |
| File type | `exe` |
| First seen | `2026-12-08 10:18:52` |
| Reporter | `josie` |
| Tags | `exe, MopsStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35fa5f112fbab29d1ca13bceca0218fc` |
| SHA-1 | `585923dbb0570778bfb2151b2c3d3ac9229b43d4` |
| SHA-256 | `05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7` |
| SHA3-384 | `9cc7465272bab90fc3566602059f69ef4f81ba105b67c856fe789cf926e8f73fce1009d7a768515721b84d7d2f1e58de` |
| IMPHASH | `504042df2f9c9491aa349084013cb13d` |
| TLSH | `T1C207BD501EC1D655D038B92EB38E2BA76843172761FDAAC0744BF6AB33204B9DD17F86` |
| SSDEEP | `196608:yqkjPvGZvTn5FmFqup2ZvTn5FmFqup2ZvTn5FmFqup22b4:ijG1njmFqu01njmFqu01njmFqu02s` |

#### Technical Assessment

- The sample is tracked as `MopsStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_MopsStealer_016_05a9dffc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7"
    family = "MopsStealer"
    file_name = "App.exe"
    file_type = "exe"
    first_seen = "2026-12-08 10:18:52"
  condition:
    hash.sha256(0, filesize) == "05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7"
}
```

### Sample 17: `5ca26873e8f43746`

| Field | Value |
|---|---|
| SHA-256 | `5ca26873e8f4374612b8947ec3dd8ad8bb75255715497bfd3afa1291eac3caab` |
| Family label | `unknown` |
| File name | `AtlcanCraft-da077d59e3be8560.jar` |
| File type | `jar` |
| First seen | `2026-12-08 10:15:06` |
| Reporter | `rifteyy` |
| Tags | `jar, KurdMutant, rat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6fe207034f74c3d8d404050ac12b027f` |
| SHA-1 | `80b1907ef69f1c8d0b2f301587d0d64481aad313` |
| SHA-256 | `5ca26873e8f4374612b8947ec3dd8ad8bb75255715497bfd3afa1291eac3caab` |
| SHA3-384 | `d1d680b9b1b38fa32295b329223960e09b9c596d119bdad0d6254e0e570c51a7105a8ba917bcac38dc4cc729ae2d9032` |
| TLSH | `T182272317BED9E93DDE37597715C28182A43D20B8D80BD06F06E848868E21D5B2752FFE` |
| SSDEEP | `393216:UCxrruy4Eccywl2Hv1fXDT5fDbFuD+1nDBbZDxDrobFG7Ux:UCNt4Sy4SDTVX1n/xYb8Q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_5ca26873
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ca26873e8f4374612b8947ec3dd8ad8bb75255715497bfd3afa1291eac3caab"
    family = "unknown"
    file_name = "AtlcanCraft-da077d59e3be8560.jar"
    file_type = "jar"
    first_seen = "2026-12-08 10:15:06"
  condition:
    hash.sha256(0, filesize) == "5ca26873e8f4374612b8947ec3dd8ad8bb75255715497bfd3afa1291eac3caab"
}
```

### Sample 18: `6e1de653c259d693`

| Field | Value |
|---|---|
| SHA-256 | `6e1de653c259d693724a4d8c9289c5508bb642abe17991083420fae8f80e3742` |
| Family label | `Arechclient2` |
| File name | `9245e3a.msi` |
| File type | `msi` |
| First seen | `2026-12-08 10:13:39` |
| Reporter | `rifteyy` |
| Tags | `Arechclient2, msi, rat, sectoprat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `73a1198c85a4368f70c968e90dd05b01` |
| SHA-1 | `45a4e7a917780d8152e9a3d3c9fd1b87e910e9eb` |
| SHA-256 | `6e1de653c259d693724a4d8c9289c5508bb642abe17991083420fae8f80e3742` |
| SHA3-384 | `a5ee485bbf4529ec7bce619d5de65ab509a100e7118c777918ef80419492434f280e91ef626226a88019f21c5bb154e9` |
| TLSH | `T1C6C533957845AF65C31623FC182CF3468A3AEC6AFE508328284EF55B0D737E89763563` |
| SSDEEP | `49152:uN6CVHIyQ1hod8SNiyfIgIafzrIIniiBOyeBOy5VMTjTGT7u2C/RkU+d8kCoP6Y:UbHIy+ijfdxfnIIiIDKO56TC2+5+dFFy` |

#### Technical Assessment

- The sample is tracked as `Arechclient2` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Arechclient2_018_6e1de653
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e1de653c259d693724a4d8c9289c5508bb642abe17991083420fae8f80e3742"
    family = "Arechclient2"
    file_name = "9245e3a.msi"
    file_type = "msi"
    first_seen = "2026-12-08 10:13:39"
  condition:
    hash.sha256(0, filesize) == "6e1de653c259d693724a4d8c9289c5508bb642abe17991083420fae8f80e3742"
}
```

### Sample 19: `6773e17988334d0d`

| Field | Value |
|---|---|
| SHA-256 | `6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9` |
| Family label | `unknown` |
| File name | `6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9` |
| File type | `elf` |
| First seen | `2026-12-08 10:12:51` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1507aafd53a3390e873f160c087d0a60` |
| SHA-1 | `a61d21277bff6fa3bc89ed31bebc9dfdc36dcea5` |
| SHA-256 | `6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9` |
| SHA3-384 | `cb1df2ee233d67b48b1e0f146d20dcbe595c2821a1d00a33770af2e94f622b03a5e55c57efc8ec652c92e9f0fcd96f37` |
| TLSH | `T1B9C423747E4BD44BC23565A17C1A4860FCF1BEB88EE8A0D7F91547CBC352DF64984229` |
| SSDEEP | `12288:ShSQg3Cg68CjWY+NEtw0d2cui3johy1uNSDut9:USUCcWYsgw0dvuiTohy2SDe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_6773e179
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9"
    family = "unknown"
    file_name = "6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9"
    file_type = "elf"
    first_seen = "2026-12-08 10:12:51"
  condition:
    hash.sha256(0, filesize) == "6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9"
}
```

### Sample 20: `62431967931bee0b`

| Field | Value |
|---|---|
| SHA-256 | `62431967931bee0baf94c5f0a42a25c41f719f99c803be39f53cf8d139e512cb` |
| Family label | `unknown` |
| File name | `EdgeUpdate.exe` |
| File type | `exe` |
| First seen | `2026-12-08 10:11:51` |
| Reporter | `Shark0x01` |
| Tags | `exe, WARDENstealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db886dd7ddfc045fd6812dfbcefec541` |
| SHA-1 | `fb8599b6a81701ac525f19f66754aff1f92ffcc4` |
| SHA-256 | `62431967931bee0baf94c5f0a42a25c41f719f99c803be39f53cf8d139e512cb` |
| SHA3-384 | `d438cb6221e6c4f5052ec64930bffdfb1f1377725b5f8d76497fbe5af6f8359606c58718c67662fc638aadaec54b35c6` |
| IMPHASH | `f4ab75139071dfdad13fcc30162f4380` |
| TLSH | `T16415011BF7A544ECD126C53886622A76F6A27C170770AFFF57400A1A1E3A6E09F3DB11` |
| SSDEEP | `12288:3VJL/0y2BlfMOQwa8F1Ho+F549H7oi8RWHAMlopHlWekndvlKV3U8IcgFo:33Ay2yl8J88RiAMl6YekSa8Ic0o` |
| ICON-DHASH | `4496716969719644` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_62431967
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62431967931bee0baf94c5f0a42a25c41f719f99c803be39f53cf8d139e512cb"
    family = "unknown"
    file_name = "EdgeUpdate.exe"
    file_type = "exe"
    first_seen = "2026-12-08 10:11:51"
  condition:
    hash.sha256(0, filesize) == "62431967931bee0baf94c5f0a42a25c41f719f99c803be39f53cf8d139e512cb"
}
```

### Sample 21: `f1873afbef76d57a`

| Field | Value |
|---|---|
| SHA-256 | `f1873afbef76d57a57155f8ff46cd04849c51295a15963e05cd1da957ef965ee` |
| Family label | `unknown` |
| File name | `harbor8764.msi` |
| File type | `msi` |
| First seen | `2026-12-08 10:05:46` |
| Reporter | `Shark0x01` |
| Tags | `msi, WARDERstealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71fa931dc6b14e54318fca46de88df92` |
| SHA-1 | `26553dd445d1441e3d8eabb554ded189115c2f18` |
| SHA-256 | `f1873afbef76d57a57155f8ff46cd04849c51295a15963e05cd1da957ef965ee` |
| SHA3-384 | `ea30c432124348af2f4a0eeba028196ea50365dfeda0b172e86416e54611b11f1dbd525d863a39fe4d9938239d6361ab` |
| TLSH | `T14E22E8467502C632C1416B3186A30B854B792C40DF9B260B7FBDB35D6FBA0E036A97E9` |
| SSDEEP | `192:xSAz4wvQCvL5SjSgzDtoiBJPnsSwW0E8SA:xSAMQjIjtDtoEsSwS8SA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_f1873afb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1873afbef76d57a57155f8ff46cd04849c51295a15963e05cd1da957ef965ee"
    family = "unknown"
    file_name = "harbor8764.msi"
    file_type = "msi"
    first_seen = "2026-12-08 10:05:46"
  condition:
    hash.sha256(0, filesize) == "f1873afbef76d57a57155f8ff46cd04849c51295a15963e05cd1da957ef965ee"
}
```

### Sample 22: `8e2b238331747601`

| Field | Value |
|---|---|
| SHA-256 | `8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82` |
| Family label | `unknown` |
| File name | `client.exe` |
| File type | `exe` |
| First seen | `2026-12-08 09:55:02` |
| Reporter | `LoneNco` |
| Tags | `donutsmp, exe, golang, minecraft, rat, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a305661b52c0622a63f537d25beb7423` |
| SHA-1 | `2449be52c0a8f1605a15644bfe74797c8ee68626` |
| SHA-256 | `8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82` |
| SHA3-384 | `4b0767c97ca0118088a61504b36228f3dd1d3ccdf4da8f8cc0c5065f61f633c4ea73b8fc10f06e74a1ad314d79fa42c7` |
| IMPHASH | `4e2bd2c481372f7ab13b83b63b424e97` |
| TLSH | `T107864903ECA51AE5C0AEC13189B69113BB31BC495B3123D71B50F7246F76BD0AEBA758` |
| SSDEEP | `49152:6gM85pCjDMsIEmW1E85JbnpeViIyii0QdHZJADHe2+8t+B4tmq4E97/7FSPRAujB:6gmH+aJQVSE7FHmty8RaM+k3E0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_8e2b2383
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82"
    family = "unknown"
    file_name = "client.exe"
    file_type = "exe"
    first_seen = "2026-12-08 09:55:02"
  condition:
    hash.sha256(0, filesize) == "8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82"
}
```

### Sample 23: `027af0477f34e183`

| Field | Value |
|---|---|
| SHA-256 | `027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50` |
| Family label | `unknown` |
| File name | `027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50` |
| File type | `exe` |
| First seen | `2026-12-08 09:50:51` |
| Reporter | `adrian__luca` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1c4800edb788784672255988c4cc12e` |
| SHA-1 | `b94967051999a4af8c8b4a71e85a618180386e54` |
| SHA-256 | `027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50` |
| SHA3-384 | `d1dce1ac176b99423f5a9ed9a9aaf238bf7ccdae2366f004e75006bf4b66887307f845bc908909b70569e5dab6407d3f` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1FE663903BA4451E5D096AA34C47BD232AA657C8DA73273E32EC06E363F757C079B9B14` |
| SSDEEP | `49152:g3QpR9Gu5L8lkL/pdYz1vU0cLL6RJlYVUHeLTk7A2Dc4YFX/Bc6AniMhy:guLc1vawYF22` |
| ICON-DHASH | `00cccc3131c8cc00` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_027af047
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50"
    family = "unknown"
    file_name = "027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50"
    file_type = "exe"
    first_seen = "2026-12-08 09:50:51"
  condition:
    hash.sha256(0, filesize) == "027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50"
}
```

### Sample 24: `9a10384621566654`

| Field | Value |
|---|---|
| SHA-256 | `9a10384621566654b66485c97a68775ba9e08bc4c86460e3f7821630f4ca4925` |
| Family label | `Mirai` |
| File name | `newarm` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5aa87e299662f72b7c0699c2d66daf13` |
| SHA-1 | `0d48b5f7f7352fcccabb828c8fae675a5acdbd91` |
| SHA-256 | `9a10384621566654b66485c97a68775ba9e08bc4c86460e3f7821630f4ca4925` |
| SHA3-384 | `9ffe06455c5963d078b88df9d5c4696741027aa2b262280766ba85c5f61751f97a17821b27b57a7498226f3c28702b38` |
| TLSH | `T1C8431881BD929612C6E42377FA6E41CD332527A8D2EB3313DD221F157B8A92F0E7B541` |
| TELFHASH | `t130412ff78aa00eec37e5a78023ca101dcad938df6b1119b7d86da75f82025c6702f036` |
| SSDEEP | `768:B/ECNhGjYblp+g1YKtYbo6i+ITQ8MuGwfdtqfy83ZtJtWd/ghGdHHF6e8xNXGp+T:lECbHtShTwf4y8ptJudHHKzT1HHaf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_024_9a103846
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a10384621566654b66485c97a68775ba9e08bc4c86460e3f7821630f4ca4925"
    family = "Mirai"
    file_name = "newarm"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:33"
  condition:
    hash.sha256(0, filesize) == "9a10384621566654b66485c97a68775ba9e08bc4c86460e3f7821630f4ca4925"
}
```

### Sample 25: `24cc30f661180b7f`

| Field | Value |
|---|---|
| SHA-256 | `24cc30f661180b7f2384e7ba30981659b5bf62ba78df62f4a4e52ada2649f8e0` |
| Family label | `Mirai` |
| File name | `newmips` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d40288a50f0410c5c4f01f19e1524bca` |
| SHA-1 | `1fabd163e6a3dd15a1b9faf03c238c38860392a9` |
| SHA-256 | `24cc30f661180b7f2384e7ba30981659b5bf62ba78df62f4a4e52ada2649f8e0` |
| SHA3-384 | `bb3e8107c7b3c0f44cf7d475d8e6c046ab13ddbdc3f8c5d66248cb18c59583ac504db16d5c550628ef1c63202e7dfc30` |
| TLSH | `T1F773C60A7E618FBCF76C873447F79F219649339227E1C641E15DEA005E6034E686FBA8` |
| TELFHASH | `t1fb014f58453817f1d3855ddd6bdcff76f4a140df9a236e338d00e89aab256459d00c2c` |
| SSDEEP | `1536:ruG1d3AGcUfugsxA8oTo4oooVoqt9oc3o7/CWyJYez+x3:b1pABysxLoTo4oooVoqAt2WyJYg83` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_24cc30f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24cc30f661180b7f2384e7ba30981659b5bf62ba78df62f4a4e52ada2649f8e0"
    family = "Mirai"
    file_name = "newmips"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:30"
  condition:
    hash.sha256(0, filesize) == "24cc30f661180b7f2384e7ba30981659b5bf62ba78df62f4a4e52ada2649f8e0"
}
```

### Sample 26: `eccea3f2231034fd`

| Field | Value |
|---|---|
| SHA-256 | `eccea3f2231034fd0940b339b86814dff877396ce39a7ee85d9ce92c978f6975` |
| Family label | `Mirai` |
| File name | `newppc` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `772b526706395e492126ccc1f4978073` |
| SHA-1 | `764cadb0b31a656f01f4c07bbb9dae2e6fa3681a` |
| SHA-256 | `eccea3f2231034fd0940b339b86814dff877396ce39a7ee85d9ce92c978f6975` |
| SHA3-384 | `8efde2eb50ba029f376478af471d001f8850c364f2137ace69b0ea5addda58ccaec437b62363a5c8832575f9a45e483b` |
| TLSH | `T1A8434C827618095BD1A71AF0293F27E5C3FFA9A010F4B588690F9B598176F371486FCD` |
| SSDEEP | `768:ulYlzlwKmDAXxh1YRLWPtnmgRPgoJKKkVNne0v0yiZZCb44arBhhywZz8Db9El:ulRF6xh1YRLwtRVwlRqZCSywV8n9G` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_eccea3f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eccea3f2231034fd0940b339b86814dff877396ce39a7ee85d9ce92c978f6975"
    family = "Mirai"
    file_name = "newppc"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:28"
  condition:
    hash.sha256(0, filesize) == "eccea3f2231034fd0940b339b86814dff877396ce39a7ee85d9ce92c978f6975"
}
```

### Sample 27: `8266f2f2384933e9`

| Field | Value |
|---|---|
| SHA-256 | `8266f2f2384933e985dc9f2c73f531a46ae63450ca985f8028eed3a94bc4ef71` |
| Family label | `Mirai` |
| File name | `newm68k` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c7f73d47eb608b704312f3f87383cee` |
| SHA-1 | `02da5ba72844b0c8bba5b0cbd62a057bd56d9bd9` |
| SHA-256 | `8266f2f2384933e985dc9f2c73f531a46ae63450ca985f8028eed3a94bc4ef71` |
| SHA3-384 | `32c58b3df3a3a4fbcb8153441fa35d9edd81a98d2bf7bf3b0f5f796b6c5fdf276609a1b0d36d71c2418126d73852ba13` |
| TLSH | `T1B3434CD6B4419D3CF90FEBBAC0570909F571B36550430B2767ABFDA3AD322A45E22D82` |
| SSDEEP | `1536:GhxEASEOfmseLHhk1bIBYVErc4i6hCkyPk8It:GhxE7Lfm9e1MBsWcuCdPM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_8266f2f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8266f2f2384933e985dc9f2c73f531a46ae63450ca985f8028eed3a94bc4ef71"
    family = "Mirai"
    file_name = "newm68k"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:25"
  condition:
    hash.sha256(0, filesize) == "8266f2f2384933e985dc9f2c73f531a46ae63450ca985f8028eed3a94bc4ef71"
}
```

### Sample 28: `c94e527abdad21d2`

| Field | Value |
|---|---|
| SHA-256 | `c94e527abdad21d2f0dfd44e49c068b4673f293de1b93c15201229e443df1e5e` |
| Family label | `Mirai` |
| File name | `newarm7` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58e1c0bdbc1bec2a90fa0a8b0cc335e1` |
| SHA-1 | `98cd2e369fe0527661d66d36aa63df7b3b492b46` |
| SHA-256 | `c94e527abdad21d2f0dfd44e49c068b4673f293de1b93c15201229e443df1e5e` |
| SHA3-384 | `158f3828b488ddb42214c1a14fb7cf0b73f2d4183615e2b0194a2144521f1433a4beeff109239c2e9da5237743a1e930` |
| TLSH | `T194D33B56EB418A13C4D5177ABAAF42453323E764D3EB330699245FB43F877AE0E63902` |
| TELFHASH | `t1c9218af1472a55245659cfdc9ad9b3aa022dc2155387df33ee11c0bca01909da535d4f` |
| SSDEEP | `3072:i8fAj61pL8cPOe1tOALaooYuUw/STT8IM/9v/:iUAj61p3P/1tOAL3o9/STgIM/9H` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_c94e527a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c94e527abdad21d2f0dfd44e49c068b4673f293de1b93c15201229e443df1e5e"
    family = "Mirai"
    file_name = "newarm7"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:22"
  condition:
    hash.sha256(0, filesize) == "c94e527abdad21d2f0dfd44e49c068b4673f293de1b93c15201229e443df1e5e"
}
```

### Sample 29: `c7ea9b8e9abb5e0e`

| Field | Value |
|---|---|
| SHA-256 | `c7ea9b8e9abb5e0e2b4b344a45bb2b6e639bae0c1e4e28f58341287f73d354ec` |
| Family label | `Mirai` |
| File name | `newarm5` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf3b5ddf55208f474d32ac49dd98f9b9` |
| SHA-1 | `a3c6bf9b52ad14ec35c49a569885b5d78b75867a` |
| SHA-256 | `c7ea9b8e9abb5e0e2b4b344a45bb2b6e639bae0c1e4e28f58341287f73d354ec` |
| SHA3-384 | `92752e3ca9408ebc79b59deb1d9b26733c638e918ff5d05ab0091ee2707a51267aa9b10b8827a9ad856a6c05749d8009` |
| TLSH | `T1B333F9817C929A16C6D0637AFA6F42CD332167A8D2DF3623CD254B14778A61F0EB7A41` |
| TELFHASH | `t1abe02644ad728a2c88d39ab4ed8803e49513631a550b4b20df60d6e0d43f408e218e0a` |
| SSDEEP | `768:FCVIYjUe5CH8dRAD6yOn0iA8AYnShV+j0Qq/E6wXnqtXdXAUXok5LpfWI0DZhN0B:APQe5Geyq04q/NiqVokqrqw6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_c7ea9b8e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7ea9b8e9abb5e0e2b4b344a45bb2b6e639bae0c1e4e28f58341287f73d354ec"
    family = "Mirai"
    file_name = "newarm5"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:20"
  condition:
    hash.sha256(0, filesize) == "c7ea9b8e9abb5e0e2b4b344a45bb2b6e639bae0c1e4e28f58341287f73d354ec"
}
```

### Sample 30: `eb12d9b1f8e7050f`

| Field | Value |
|---|---|
| SHA-256 | `eb12d9b1f8e7050f4559870ff0ba25c37856bbb67c63d3ca2e74f1ba768e8361` |
| Family label | `Mirai` |
| File name | `newx86` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ca62f51a8cbc2d2df71d03e9ee0c7683` |
| SHA-1 | `08d370a0b04368915e3d40b41733e9fa967f572c` |
| SHA-256 | `eb12d9b1f8e7050f4559870ff0ba25c37856bbb67c63d3ca2e74f1ba768e8361` |
| SHA3-384 | `7afeecf94f60809db330e2b1adafdc73f886f48f443ca775410d4b868d26b4d8784fcb0ec17b374072fa756fd7794bfe` |
| TLSH | `T1AB336BC0A547E9F4EC2601B92177F7369A7BE53A117CFD87EF98A9339C57A00910229C` |
| TELFHASH | `t19e1136bf0d7a19f5a3f47440c72d5795296ee93b686133b18633d51822a7ac241bcc38` |
| SSDEEP | `1536:LzZJK/tfFUGhRUFi232DPNDHuUUGczRWZDoHMVZbs:L2tfmKRUFZ32DPY/GkRW+H44` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_eb12d9b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb12d9b1f8e7050f4559870ff0ba25c37856bbb67c63d3ca2e74f1ba768e8361"
    family = "Mirai"
    file_name = "newx86"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:17"
  condition:
    hash.sha256(0, filesize) == "eb12d9b1f8e7050f4559870ff0ba25c37856bbb67c63d3ca2e74f1ba768e8361"
}
```

### Sample 31: `90ccf545cdf66264`

| Field | Value |
|---|---|
| SHA-256 | `90ccf545cdf662647e09ee6245488c5fea9e576a0eed6fed7cd60322cf79d126` |
| Family label | `Mirai` |
| File name | `newspc` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b803c198add615ef6442d32a4a09f032` |
| SHA-1 | `535878a0ba8a3ab07137b4ccb8ac72f49536b27c` |
| SHA-256 | `90ccf545cdf662647e09ee6245488c5fea9e576a0eed6fed7cd60322cf79d126` |
| SHA3-384 | `e16dfc54178cb24f6f68956816aba3d09bf9835c81efd8e3c238764bdc5269f1a4e444d7050faaee0cae3f5431a34bf8` |
| TLSH | `T188535B22EA791E27C4C0747E12F74769F2F54B4A25ACCA1E7D730E8EEF2564061436B8` |
| SSDEEP | `768:sWRERkSq90uDLfVADPiK6SbNKDQElbRwHrlK3Sh6gO+MMf:sWRMkSS0uDLfVAGK6SbYDFbRsA3uLf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_90ccf545
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90ccf545cdf662647e09ee6245488c5fea9e576a0eed6fed7cd60322cf79d126"
    family = "Mirai"
    file_name = "newspc"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:15"
  condition:
    hash.sha256(0, filesize) == "90ccf545cdf662647e09ee6245488c5fea9e576a0eed6fed7cd60322cf79d126"
}
```

### Sample 32: `408ab5fb6a02e631`

| Field | Value |
|---|---|
| SHA-256 | `408ab5fb6a02e6313c191003fd7ea01c25ec885598983bfc68f735b87185f714` |
| Family label | `Mirai` |
| File name | `newarm6` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b75a36493cc03eb61568b5cc4af0a620` |
| SHA-1 | `b44acfc0b0137804cd74633bfb5ea4ef1bef719d` |
| SHA-256 | `408ab5fb6a02e6313c191003fd7ea01c25ec885598983bfc68f735b87185f714` |
| SHA3-384 | `17dc5f7715b658de242a3f676a7043d16e8cc919bdafac6df99cc5afeb47f47135f6f70acd317749e13c8f5cdf028646` |
| TLSH | `T18B63E996B9818A11C5D413BAFE2E118D33136778E3DF72129E106F24778A96F0F7B906` |
| TELFHASH | `t10821beb19eca25cc1be4c39ca5ab123b1bae31780751113d999d5f0f92d78d2f31943a` |
| SSDEEP | `1536:pdnnq0S2/5ugIV5LuoZ+eOePkD6F3ffdSis070yE59Y:ujmuxVJue+oPkp07BEvY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_032_408ab5fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "408ab5fb6a02e6313c191003fd7ea01c25ec885598983bfc68f735b87185f714"
    family = "Mirai"
    file_name = "newarm6"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:12"
  condition:
    hash.sha256(0, filesize) == "408ab5fb6a02e6313c191003fd7ea01c25ec885598983bfc68f735b87185f714"
}
```

### Sample 33: `557bdabd634642f8`

| Field | Value |
|---|---|
| SHA-256 | `557bdabd634642f8466a9e0c3cac30bdc708176a3e546f5cd809c76453ddbbe2` |
| Family label | `Mirai` |
| File name | `newx64` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a767eab749cf28d5d046b51a48848529` |
| SHA-1 | `356d7b2e79ef3335f64e5ae084e669b6f8d550ba` |
| SHA-256 | `557bdabd634642f8466a9e0c3cac30bdc708176a3e546f5cd809c76453ddbbe2` |
| SHA3-384 | `3e44f03e02c26859c028575cbc835533bd324e352060a5de1b19302e383c7801aff0f687de8950ca04744e84b1729b33` |
| TLSH | `T133433A53B98180FDC099C234973B723EE636B57E0239B2A57FD8FF22694AE614E1D105` |
| TELFHASH | `t1f0114e3a38a61c68f1fffea77242f1885d1029a010e271f1f67258f6df4678018a9852` |
| SSDEEP | `768:BsoDH91vNfCriyLFEkefDc1Ne+sUfTSv/B6fClanPt5ylwVriXcsNoqA:SKd0DLFEkefDc1E+sg07aPtAel4cMA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_557bdabd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "557bdabd634642f8466a9e0c3cac30bdc708176a3e546f5cd809c76453ddbbe2"
    family = "Mirai"
    file_name = "newx64"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:10"
  condition:
    hash.sha256(0, filesize) == "557bdabd634642f8466a9e0c3cac30bdc708176a3e546f5cd809c76453ddbbe2"
}
```

### Sample 34: `506aebf629bcfab5`

| Field | Value |
|---|---|
| SHA-256 | `506aebf629bcfab5417b20848cb83b5361a6872cc1e7d56abfdcc11206feb32d` |
| Family label | `Mirai` |
| File name | `newmpsl` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `792be58e0844f2ab9dac453c0caf5062` |
| SHA-1 | `4a8f1a262191d6ce28f8cfb4b31d8005cee8c052` |
| SHA-256 | `506aebf629bcfab5417b20848cb83b5361a6872cc1e7d56abfdcc11206feb32d` |
| SHA3-384 | `cb0b010347a103b3bb8229f34195013d95b34f0272496ff8e0c747e6983b244b37fcdd41a382e8ccc921107d7040c19e` |
| TLSH | `T14173B60ABF611FF7D86FDD334AA9170529CC650B21A83B3A7D34D818F64B25B19E3864` |
| SSDEEP | `1536:STTd0xlsfxRIDtGQ2ANkwQfHBRa77p7PvE:wTdQkWCAD7K` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_506aebf6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "506aebf629bcfab5417b20848cb83b5361a6872cc1e7d56abfdcc11206feb32d"
    family = "Mirai"
    file_name = "newmpsl"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:07"
  condition:
    hash.sha256(0, filesize) == "506aebf629bcfab5417b20848cb83b5361a6872cc1e7d56abfdcc11206feb32d"
}
```

### Sample 35: `6348370f4320196b`

| Field | Value |
|---|---|
| SHA-256 | `6348370f4320196bb3462331f2906eeab0cec313026b3545477c234c512843d0` |
| Family label | `Mirai` |
| File name | `newsh4` |
| File type | `elf` |
| First seen | `2026-12-08 09:22:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e66278c68c35d4ffd05d4af8799a60e9` |
| SHA-1 | `f7e274c679c2d6e153dd2de1c206df640dbbafac` |
| SHA-256 | `6348370f4320196bb3462331f2906eeab0cec313026b3545477c234c512843d0` |
| SHA3-384 | `c486f34a8b1f701ee3f6f12f6a97d56987a3ec739a227cd3ae16b1fa880fc46630944d1a70a826faca846fcdf2ab69b2` |
| TLSH | `T187339FBAC4AE6FC4C6584578B4B5CB781B93E14095D32EB94B85C8B94083DECFA093F1` |
| SSDEEP | `768:wQzlu1lrHqwt5dYkZOi5Qse/zxlzhy+e7Fjv8RqQ4JwaJACVowJWsCs:wBVqwt52OCzvzhFfRqQtaJAFktCs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_6348370f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6348370f4320196bb3462331f2906eeab0cec313026b3545477c234c512843d0"
    family = "Mirai"
    file_name = "newsh4"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:05"
  condition:
    hash.sha256(0, filesize) == "6348370f4320196bb3462331f2906eeab0cec313026b3545477c234c512843d0"
}
```

### Sample 36: `857247689bd408a0`

| Field | Value |
|---|---|
| SHA-256 | `857247689bd408a0297ae96736eea0b0bad67df2b3f29714d730498911ea229c` |
| Family label | `unknown` |
| File name | `bot.armv5te` |
| File type | `elf` |
| First seen | `2026-12-08 09:04:07` |
| Reporter | `BlinkzSec` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0deaaf02ffb22034f7866677a9be8481` |
| SHA-1 | `8251a738785940fa28151667b75dd407d3bf7d69` |
| SHA-256 | `857247689bd408a0297ae96736eea0b0bad67df2b3f29714d730498911ea229c` |
| SHA3-384 | `c7d133255cc9bffc61106e71b610024b9025e10eabf39884673138ca4e9f6cc005955cb244485f04d4ebf2796ef2eedb` |
| TLSH | `T1E3B47CA6FC519A52C4C4267AFA7E8188731313BCC3DA3606ED14CA3577EF89A0D39B45` |
| TELFHASH | `t1aaf07d240bea96d1e3a7f0c9439be411495924242f42b4fdba1675194d07bc139f162c` |
| SSDEEP | `12288:PTrSacomLCIjew+mxTHygJWUb08yOePJpK1n0GM4dNJCF:7/UvSfQjyYntqo1tMGyF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_85724768
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "857247689bd408a0297ae96736eea0b0bad67df2b3f29714d730498911ea229c"
    family = "unknown"
    file_name = "bot.armv5te"
    file_type = "elf"
    first_seen = "2026-12-08 09:04:07"
  condition:
    hash.sha256(0, filesize) == "857247689bd408a0297ae96736eea0b0bad67df2b3f29714d730498911ea229c"
}
```

### Sample 37: `a723c328725d5276`

| Field | Value |
|---|---|
| SHA-256 | `a723c328725d527633101919b43e765bcf19e307a31f9cc8588278ae9ec14e29` |
| Family label | `unknown` |
| File name | `bot.armv6` |
| File type | `elf` |
| First seen | `2026-12-08 09:04:05` |
| Reporter | `BlinkzSec` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3a319396df8dbebf4f8121edc32d4cf` |
| SHA-1 | `6c32f0685ca419bae40fc30f3735821c6936e807` |
| SHA-256 | `a723c328725d527633101919b43e765bcf19e307a31f9cc8588278ae9ec14e29` |
| SHA3-384 | `d3ef0449fdc84692ccdbf94e7fad51c605b865f0a135915f56acb0e5f33fa162af13ad75d13742625b274023a8b52c56` |
| TLSH | `T194A47C66FD419952C4C026BAFA7D8188730313BCC3DA7206ED05CB3967EF89A0E39A55` |
| TELFHASH | `t109c0223b06e0013b51f740c8824e94400c996424220234b482a2319c4e0728220d2d28` |
| SSDEEP | `12288:mFwMAifHted2pXolRbocYaqFvZSPpYynR/9EmzRrq9J0WPz:mFAUlREScLCvZSPpomtiJV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_a723c328
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a723c328725d527633101919b43e765bcf19e307a31f9cc8588278ae9ec14e29"
    family = "unknown"
    file_name = "bot.armv6"
    file_type = "elf"
    first_seen = "2026-12-08 09:04:05"
  condition:
    hash.sha256(0, filesize) == "a723c328725d527633101919b43e765bcf19e307a31f9cc8588278ae9ec14e29"
}
```

### Sample 38: `9572532dca56d77f`

| Field | Value |
|---|---|
| SHA-256 | `9572532dca56d77f81db0d1b2f36a9e93765bd0b1241d6a5d6c962e114ba0f75` |
| Family label | `Mirai` |
| File name | `Space.arm` |
| File type | `elf` |
| First seen | `2026-12-08 09:02:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3e1ec23703fec3a7a1b183d0fe629a4` |
| SHA-1 | `75c55f321a54d820f03b25ff806ce70d1af72073` |
| SHA-256 | `9572532dca56d77f81db0d1b2f36a9e93765bd0b1241d6a5d6c962e114ba0f75` |
| SHA3-384 | `68e4e3368cc7d0ee0f6304f4c6dd35ac9f94d5b56dfb0c49035229f40abb1e2512c281ef229ed6001db1dae635c03dc7` |
| TLSH | `T16C733B56FC814A23C6C1127BF76E468D3B2653E8E2EA72039E259F3133C751B0D6B895` |
| TELFHASH | `t1bf4143b1e7b40bdc67c0c704c24a9265aeb4316d771034a38b2d978b92d3bc1b11e42b` |
| SSDEEP | `1536:uB/VU93ilj19ZBpCO72Rbu1U+qhxp8f8vNI:uB/VBBpCO72RDRZNI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_9572532d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9572532dca56d77f81db0d1b2f36a9e93765bd0b1241d6a5d6c962e114ba0f75"
    family = "Mirai"
    file_name = "Space.arm"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:42"
  condition:
    hash.sha256(0, filesize) == "9572532dca56d77f81db0d1b2f36a9e93765bd0b1241d6a5d6c962e114ba0f75"
}
```

### Sample 39: `9c16138f1aa05937`

| Field | Value |
|---|---|
| SHA-256 | `9c16138f1aa059376d2c56e9cb8a6c2f9147bb8b117989b336470531e7e09a14` |
| Family label | `Mirai` |
| File name | `Space.arm7` |
| File type | `elf` |
| First seen | `2026-12-08 09:02:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf00f6a97465542e52f9537939c27f04` |
| SHA-1 | `4d4c5fe25d7c7811b42ddc6475154f78843b885a` |
| SHA-256 | `9c16138f1aa059376d2c56e9cb8a6c2f9147bb8b117989b336470531e7e09a14` |
| SHA3-384 | `10b5b8987d1fb19dcea199289ab495b6f640454a6f4f3e9b61310696ea7b6e3fe67445dd41035f39773f67fa98079fdc` |
| TLSH | `T13EF33A46F6418B13C0D61779BA9F420533239BA4E3DB73069928BFF43F8679A0E67905` |
| TELFHASH | `t1f821f071133645146a71caa88decb7b2052887122385ff33ef3ac8dc5809095e939c0f` |
| SSDEEP | `3072:i2bmltnY4BRae/xGPZ06v/mYp+C9T6MjSHDjyoM/9Gc03:xbmltXRae/xGPd/z+cT6OSHDj1M/9l03` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_039_9c16138f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c16138f1aa059376d2c56e9cb8a6c2f9147bb8b117989b336470531e7e09a14"
    family = "Mirai"
    file_name = "Space.arm7"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:38"
  condition:
    hash.sha256(0, filesize) == "9c16138f1aa059376d2c56e9cb8a6c2f9147bb8b117989b336470531e7e09a14"
}
```

### Sample 40: `78e776d3a5ecb661`

| Field | Value |
|---|---|
| SHA-256 | `78e776d3a5ecb6618f709fead9dc2b05b1ef1f5e5bc6391f8a63310f00929c0f` |
| Family label | `Mirai` |
| File name | `Space.ppc` |
| File type | `elf` |
| First seen | `2026-12-08 09:02:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7754668792c49f462b38c619534a4e26` |
| SHA-1 | `5616dbbe18089742f48832e4d6bf900382d3c1f4` |
| SHA-256 | `78e776d3a5ecb6618f709fead9dc2b05b1ef1f5e5bc6391f8a63310f00929c0f` |
| SHA3-384 | `fce156d84225e00fe3affa44ac4168d6b945f01360653bd3ecdcd89a637fdb6e7e81d697299dc45ad4f783b72e268daa` |
| TLSH | `T162735B41B38C0D43D1971DB03A3F2BD6D7AFE9D122E4FA852A5F9B8691B1933054ADC8` |
| SSDEEP | `1536:k3fm9vWGC9nCFwUzQz4ln7IHl+94tCy/fVE6t:IfmhxCMRkg7IF+7SEA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_78e776d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78e776d3a5ecb6618f709fead9dc2b05b1ef1f5e5bc6391f8a63310f00929c0f"
    family = "Mirai"
    file_name = "Space.ppc"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:35"
  condition:
    hash.sha256(0, filesize) == "78e776d3a5ecb6618f709fead9dc2b05b1ef1f5e5bc6391f8a63310f00929c0f"
}
```

### Sample 41: `d4367eba86f2e448`

| Field | Value |
|---|---|
| SHA-256 | `d4367eba86f2e448993d5d5aec2cf363f430b83e24843323293d5248106411b4` |
| Family label | `Mirai` |
| File name | `Space.mpsl` |
| File type | `elf` |
| First seen | `2026-12-08 09:02:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `60f9d9a5942f7eb4009954636aca7837` |
| SHA-1 | `5c901ed3e99a5730106032831ea0aa8f2f41a6f8` |
| SHA-256 | `d4367eba86f2e448993d5d5aec2cf363f430b83e24843323293d5248106411b4` |
| SHA3-384 | `863fa31e882c9a1e456ee7df70cad5043845b6ad2aa2198b6c0545a1cacd6f9cff2e1f0c80f106fc741800cee92f1a47` |
| TLSH | `T1B0A3C509BF510EBBD8AFCC3709AD1B4228CD655722B93B797634C528B64B24F29D3C64` |
| SSDEEP | `1536:JxODm3pPRWNqq28QDSfIMFQfgAZ+0u8vZjemPT9ESKhC7qFr:J0DOpPRWu8ERZ+0u8vjhhqFr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_d4367eba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4367eba86f2e448993d5d5aec2cf363f430b83e24843323293d5248106411b4"
    family = "Mirai"
    file_name = "Space.mpsl"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:32"
  condition:
    hash.sha256(0, filesize) == "d4367eba86f2e448993d5d5aec2cf363f430b83e24843323293d5248106411b4"
}
```

### Sample 42: `53e67bbe5123eccf`

| Field | Value |
|---|---|
| SHA-256 | `53e67bbe5123eccf531cbb0fdffaf873c6c1da8ec0ab4a24d567a977d89b5d1f` |
| Family label | `Mirai` |
| File name | `Space.arm6` |
| File type | `elf` |
| First seen | `2026-12-08 09:02:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `423900f6dd7a8a63bab4be32a6549fc9` |
| SHA-1 | `1dbf566044fe9e9962d577bdcfc5464d1aa31723` |
| SHA-256 | `53e67bbe5123eccf531cbb0fdffaf873c6c1da8ec0ab4a24d567a977d89b5d1f` |
| SHA3-384 | `d6f5d0489b44fafd953d5c61000fd8a653bb0ad78ea7c308b3313d0db46326c22d7390ffa5dfba079e46eb8b44af0701` |
| TLSH | `T1E583185AF8814B21D5C512BAFA1E164E331307FCE3DE72239E24AF7137CA51B0E6A855` |
| TELFHASH | `t1ac012090098939cda4b88f6580dd75297a6d3876fc32183a8fa3b71a81236d72739409` |
| SSDEEP | `1536:GpnQQmY6CpD2sAKv7isPtBBREZEfSHYMac6f3cIIhniT4Bi9gn7O45zYt7:4m0D2ym4EZCSHYMactW4Bi9gnS4V07` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_042_53e67bbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53e67bbe5123eccf531cbb0fdffaf873c6c1da8ec0ab4a24d567a977d89b5d1f"
    family = "Mirai"
    file_name = "Space.arm6"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:28"
  condition:
    hash.sha256(0, filesize) == "53e67bbe5123eccf531cbb0fdffaf873c6c1da8ec0ab4a24d567a977d89b5d1f"
}
```

### Sample 43: `a5e064b14035e795`

| Field | Value |
|---|---|
| SHA-256 | `a5e064b14035e795d39e4017e4e3082b41e635630cca8101141930a304207ba0` |
| Family label | `Mirai` |
| File name | `Space.arm5` |
| File type | `elf` |
| First seen | `2026-12-08 09:02:25` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0dee312cdc0f74d207f3810ab697be4` |
| SHA-1 | `1b7a11ee58848ed603d91708d7fe4cd73e0aac31` |
| SHA-256 | `a5e064b14035e795d39e4017e4e3082b41e635630cca8101141930a304207ba0` |
| SHA3-384 | `3ffbc4afa0141158605f5de4820544629a3a69b56656fba53494014e08c11a908019231dced0ae869c78d5c47fd3d915` |
| TLSH | `T1E0132986FCC24A3FC2C013B9A66E5A4E3761E3E4D2CB76079E54577136C620F1D6AD84` |
| TELFHASH | `t1e4e06840fc755e1854e76570dcdc47b095012223606a4b20cf55dae0883f110e30ce4d` |
| SSDEEP | `768:XG2/l2Q2SsD3pDi9ZbyE2hk4G+6ZQ+QVgOJUCmJdtBNCwEoOM:X3+SsDUJn2hPq8VgOdGP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_a5e064b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5e064b14035e795d39e4017e4e3082b41e635630cca8101141930a304207ba0"
    family = "Mirai"
    file_name = "Space.arm5"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:25"
  condition:
    hash.sha256(0, filesize) == "a5e064b14035e795d39e4017e4e3082b41e635630cca8101141930a304207ba0"
}
```

### Sample 44: `fe6df38d30ee0058`

| Field | Value |
|---|---|
| SHA-256 | `fe6df38d30ee005847c8e85c21a38074184fd25f133c1c4d371dc43203678cb0` |
| Family label | `Mirai` |
| File name | `Space.arm` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:58` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `02c019bbfc40b07350dca837cfc55d8c` |
| SHA-1 | `117067a813fc8d270064899daca350a2512b8f1e` |
| SHA-256 | `fe6df38d30ee005847c8e85c21a38074184fd25f133c1c4d371dc43203678cb0` |
| SHA3-384 | `624ff357ec2e8ef3a639eac59b2a5dced2fdac49e1c05a134af100c5bd99b251047443cdc335e157700a44fc3af8b39e` |
| TLSH | `T155F2E1712646B8B5CE744137F9B2CF47F35AA3B895FB306912050A14E8E262358F63CA` |
| SSDEEP | `768:EJTKmOVP3WWkPgb7lPBIqxwQEECBah3zGKaLQ7Q3YL0ds3Uoz3:EAmO4POPN5Evo3FOsQ3hgz3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_fe6df38d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe6df38d30ee005847c8e85c21a38074184fd25f133c1c4d371dc43203678cb0"
    family = "Mirai"
    file_name = "Space.arm"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:58"
  condition:
    hash.sha256(0, filesize) == "fe6df38d30ee005847c8e85c21a38074184fd25f133c1c4d371dc43203678cb0"
}
```

### Sample 45: `8708f47b71b405cc`

| Field | Value |
|---|---|
| SHA-256 | `8708f47b71b405cce09c5e4fe1f781f7f95b9cee12baecf121f8354ca51a15c9` |
| Family label | `Mirai` |
| File name | `Space.spc` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:56` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8a6d348ea7abe8632939143c7da4e4c` |
| SHA-1 | `2e2ee19d758a5e75cfc68d71c6da3ef2460d606d` |
| SHA-256 | `8708f47b71b405cce09c5e4fe1f781f7f95b9cee12baecf121f8354ca51a15c9` |
| SHA3-384 | `b315282e689aebf126fa2cc227424ea36c4e797abe60698cd9f7be89796fff7bf9b49f32971852b3a420029bfd5e0bc5` |
| TLSH | `T1AC734B31F9390927C0D4917A61F74B23B5F297CA20A8861F3E720F9DBF615403A57AB9` |
| SSDEEP | `1536:U2kN6QCXbqt5guvvF7tR7SYm5BHxS1H1tTlfT:HhilL7SYOBR2lfT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_8708f47b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8708f47b71b405cce09c5e4fe1f781f7f95b9cee12baecf121f8354ca51a15c9"
    family = "Mirai"
    file_name = "Space.spc"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:56"
  condition:
    hash.sha256(0, filesize) == "8708f47b71b405cce09c5e4fe1f781f7f95b9cee12baecf121f8354ca51a15c9"
}
```

### Sample 46: `d64f4639079f6691`

| Field | Value |
|---|---|
| SHA-256 | `d64f4639079f66916f921ad7503f90563cefa49a5ff592c33fe6fa0b92a2ca1f` |
| Family label | `Mirai` |
| File name | `Space.arm7` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:54` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01001e826924e1b9155d1a158f1097c7` |
| SHA-1 | `8c3262c2dcc5f6855384b80f2d1f142c1646897d` |
| SHA-256 | `d64f4639079f66916f921ad7503f90563cefa49a5ff592c33fe6fa0b92a2ca1f` |
| SHA3-384 | `ac8c7d7dfe1ade7b240f0c62ae04239565651ffa969214898df8db8df2d361a5e6ffa1cea8948b64c10975e8f77bcc86` |
| TLSH | `T18E5301D26440E1E7D74903BF65A4D807FBA51AFCB9DA306E2679824CA1D2C4878D7BC2` |
| SSDEEP | `1536:CVQSmwtMJXmejt7lLTM5Tfv83KJ2crl2EWf:CVywt8XZPLgTX83KHl2EWf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_d64f4639
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d64f4639079f66916f921ad7503f90563cefa49a5ff592c33fe6fa0b92a2ca1f"
    family = "Mirai"
    file_name = "Space.arm7"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:54"
  condition:
    hash.sha256(0, filesize) == "d64f4639079f66916f921ad7503f90563cefa49a5ff592c33fe6fa0b92a2ca1f"
}
```

### Sample 47: `79a80c3a69c61481`

| Field | Value |
|---|---|
| SHA-256 | `79a80c3a69c614817366c2af24302495664c11b3928430a2d52cf0decdc1cb15` |
| Family label | `Mirai` |
| File name | `Space.ppc` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:54` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11646e88c9970703312b6ddc1b3ae956` |
| SHA-1 | `9ffc8931cdebca266ae6a3a7bfb7510a55681ff2` |
| SHA-256 | `79a80c3a69c614817366c2af24302495664c11b3928430a2d52cf0decdc1cb15` |
| SHA3-384 | `68d7fde759b103fb5648237c5e36feb0ebfdf537783369dcbd055c5e5da1eb1be0bf8d5889f45db151353f0f66bf4af8` |
| TLSH | `T13DF2E160F65528DADE9A48381CD1E1C573F69FF973586FF2A6C04F01190D82BAD92EC8` |
| SSDEEP | `768:x7160aX0xrq5uHZEUZxhIvTyWKeB/SB2Ytzsd4uVcqgw09Z:x7160akRou5EoxqyChlIQd4u+qgw09Z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_79a80c3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79a80c3a69c614817366c2af24302495664c11b3928430a2d52cf0decdc1cb15"
    family = "Mirai"
    file_name = "Space.ppc"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:54"
  condition:
    hash.sha256(0, filesize) == "79a80c3a69c614817366c2af24302495664c11b3928430a2d52cf0decdc1cb15"
}
```

### Sample 48: `2097801bc63239b1`

| Field | Value |
|---|---|
| SHA-256 | `2097801bc63239b151d2128d82c54c5d5715fe63d0d788af7aec077174d4c24a` |
| Family label | `Mirai` |
| File name | `Space.mpsl` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:54` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3489bacef3398abae9d1483981065a65` |
| SHA-1 | `911b645a39c8f8730fef99057f3a7e4fdf8ec6a4` |
| SHA-256 | `2097801bc63239b151d2128d82c54c5d5715fe63d0d788af7aec077174d4c24a` |
| SHA3-384 | `06e54caae9ad398354bc3227429fc4fd1d44b8101e888d395ce92cfb01135de1987ba41dfce1e7f803e2145902854a75` |
| TLSH | `T16303E1DD15D32098CFEC5CF5A4BE06B10F5020C96F716B8D375A2C8C66625D7BE194B8` |
| SSDEEP | `768:qhpGLq2YEQh5q10MxYWt/y/1tgPUcDpEy3YBMWE:+pD2Ynjq10Qt/U89/Yg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_2097801b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2097801bc63239b151d2128d82c54c5d5715fe63d0d788af7aec077174d4c24a"
    family = "Mirai"
    file_name = "Space.mpsl"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:54"
  condition:
    hash.sha256(0, filesize) == "2097801bc63239b151d2128d82c54c5d5715fe63d0d788af7aec077174d4c24a"
}
```

### Sample 49: `4bc78e14e50b237d`

| Field | Value |
|---|---|
| SHA-256 | `4bc78e14e50b237d713a3354e7c1dfdee1101ca868d371bfb8672c0479ee2927` |
| Family label | `Mirai` |
| File name | `Space.arm6` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:49` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1fb6ac2d13d3e339faab9cf2456f134f` |
| SHA-1 | `0754b8fee0fa787cba94ddb6277040e28e086719` |
| SHA-256 | `4bc78e14e50b237d713a3354e7c1dfdee1101ca868d371bfb8672c0479ee2927` |
| SHA3-384 | `7e52ce58fcfc2a50a706318d67e8d87a2aba91d82f01a7718e471040abae9e538fcf91f2ae5a990bdfdd6d1827a30099` |
| TLSH | `T18F03F1BC211AC523C8226C77DEB207C16D688674D1E79517C97B4A6CD327398F78938B` |
| SSDEEP | `768:xGPjXBOTsh1aqh3kosh+IkLpFw71qB7IuszFKwMKBJ9Gk2M9q3UELy8:0LYptVh0whqFIlQ/KzeLb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_4bc78e14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4bc78e14e50b237d713a3354e7c1dfdee1101ca868d371bfb8672c0479ee2927"
    family = "Mirai"
    file_name = "Space.arm6"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:49"
  condition:
    hash.sha256(0, filesize) == "4bc78e14e50b237d713a3354e7c1dfdee1101ca868d371bfb8672c0479ee2927"
}
```

### Sample 50: `016f5d2015702a01`

| Field | Value |
|---|---|
| SHA-256 | `016f5d2015702a01fb3fb151587a891cc0afe1c8258d4181c26af5834e3df0f6` |
| Family label | `Mirai` |
| File name | `Space.arm5` |
| File type | `elf` |
| First seen | `2026-12-08 09:01:49` |
| Reporter | `BlinkzSec` |
| Tags | `Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3914d163d62ec0392eb1ab55286faf83` |
| SHA-1 | `a4d7c28089b3cee6fe6d8ed3a64d0de881db2e21` |
| SHA-256 | `016f5d2015702a01fb3fb151587a891cc0afe1c8258d4181c26af5834e3df0f6` |
| SHA3-384 | `397be64d052df4dc93a59cb46ffde238e7c52b4664603df8e12baa08eb7c67f979af6686b6e6107bec17c3f040ac35d3` |
| TLSH | `T16392BFAF6450A0C1D5619837E6E9CECBF2660BFDE3E4307217AA5A2CF26524037B505F` |
| SSDEEP | `384:J3CFDQy54M7zLnmZFiPThj6r8CKozfdchYC+Gyx2QSHWvXDohymdGUop5htm:RCmyqM7zLnmZQLh+IWfdzFG/QPvTos3c` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_016f5d20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "016f5d2015702a01fb3fb151587a891cc0afe1c8258d4181c26af5834e3df0f6"
    family = "Mirai"
    file_name = "Space.arm5"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:49"
  condition:
    hash.sha256(0, filesize) == "016f5d2015702a01fb3fb151587a891cc0afe1c8258d4181c26af5834e3df0f6"
}
```

### Sample 51: `dcd59c3e2d1564d7`

| Field | Value |
|---|---|
| SHA-256 | `dcd59c3e2d1564d70c2bf7f9aa0fb7a0ee5c4c97a4ad79cfd83901e27b7f1e1c` |
| Family label | `Mirai` |
| File name | `Space.mips` |
| File type | `elf` |
| First seen | `2026-12-08 09:00:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `257a578950c9e04b82c4a642c07661db` |
| SHA-1 | `b35fd702d98185e7020bd966836ba1b103041854` |
| SHA-256 | `dcd59c3e2d1564d70c2bf7f9aa0fb7a0ee5c4c97a4ad79cfd83901e27b7f1e1c` |
| SHA3-384 | `cf52e50481803a5582703ce6dbc69c19263cf2d788e9e6384bf753505bb513a51a0bc7d7b674535481dcb94e895639af` |
| TLSH | `T172A3B44D7E318FBEFBEC823447B39A12A65927D533E1C585D2ADD2011E7024E681FBA4` |
| TELFHASH | `t11a117c18893812f097751c9d6bedff76e6a130cf4a265e378d00f85eaa2dd425e00c1c` |
| SSDEEP | `1536:WpaZOuT/Q30SQXa1r3J62yqPy/RWLW0edmpwjeANY0:lZzTJa1rZ62yqPy/ULWzjeANP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_dcd59c3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcd59c3e2d1564d70c2bf7f9aa0fb7a0ee5c4c97a4ad79cfd83901e27b7f1e1c"
    family = "Mirai"
    file_name = "Space.mips"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:34"
  condition:
    hash.sha256(0, filesize) == "dcd59c3e2d1564d70c2bf7f9aa0fb7a0ee5c4c97a4ad79cfd83901e27b7f1e1c"
}
```

### Sample 52: `1db2db50b61b7b5c`

| Field | Value |
|---|---|
| SHA-256 | `1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e` |
| Family label | `Mirai` |
| File name | `Space.m68k` |
| File type | `elf` |
| First seen | `2026-12-08 09:00:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `080a045ec88f2594669b443f210b58e9` |
| SHA-1 | `7d0177875c4f6ef1d50da5ff96d92e003a0c2465` |
| SHA-256 | `1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e` |
| SHA3-384 | `68cb26288cf17be39bdd2cbc3af357879c6acee843bfecd5d10fedfe5ef0d238e439dcccfbc1c2b12f0f8f47b9bcf5ff` |
| TLSH | `T17983099BF800DDBDF80FD6B74463490EB931E3910A931B367767BD63AC721A14826E85` |
| SSDEEP | `1536:fQijxmw2V2xAsV8eUL/ydYA9lJPc89s8br0hpsBq1HHbqFiQpsrH7I3n:fQi4gnd9lJP4npeqp+psrbI3n` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_1db2db50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e"
    family = "Mirai"
    file_name = "Space.m68k"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:14"
  condition:
    hash.sha256(0, filesize) == "1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e"
}
```

### Sample 53: `1ce3f697aafa4ecc`

| Field | Value |
|---|---|
| SHA-256 | `1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d` |
| Family label | `Mirai` |
| File name | `Space.sh4` |
| File type | `elf` |
| First seen | `2026-12-08 09:00:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `249ed41f65068ad5c682c87413de07ea` |
| SHA-1 | `e4324a55440a3eb7eea7360d8b6baf18125cf041` |
| SHA-256 | `1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d` |
| SHA3-384 | `89805a208589b0dddd0f0b78074cf003d9971b727becfdf6a0c46c3ad9a933551bf32bf3fe0cb26060b42bb7095a2d9c` |
| TLSH | `T1CD639E16D82109A9C28685B471ECCE3A1B13E5C063837EF71A7AC375A067D9CF849FB4` |
| SSDEEP | `1536:daT/uMkOtg9iYv2ZKsT5Z7BPxznCI0sCp8uds:dWVkwgAYugsz9xznsxrds` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_1ce3f697
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d"
    family = "Mirai"
    file_name = "Space.sh4"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:10"
  condition:
    hash.sha256(0, filesize) == "1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d"
}
```

### Sample 54: `a85c78a87372def7`

| Field | Value |
|---|---|
| SHA-256 | `a85c78a87372def7781a3bfcc5fbeeb2295eda6083cf1d17a8a6604d4b142fe1` |
| Family label | `Mirai` |
| File name | `Space.arc` |
| File type | `elf` |
| First seen | `2026-12-08 09:00:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7e8efb5cd75392d6eb59bf6b69b788c3` |
| SHA-1 | `7a49ab2fe2a704cf7a259baa428fa75849e49117` |
| SHA-256 | `a85c78a87372def7781a3bfcc5fbeeb2295eda6083cf1d17a8a6604d4b142fe1` |
| SHA3-384 | `39ddd1d5b7a15df831da6dffb441e7dc2b84667c8b131ec41fb49993dc6e1de35a6a2f61c8321661def870381f0b89ec` |
| TLSH | `T11AB3AEEBF64715A2C85243F013C79F8E3E2323909E57A4E76D1E267B15760DB1D06B81` |
| SSDEEP | `1536:pkA9afIgfNMW3zC8aRGGTtJM/qrlpmxJ6nDgJN/LWW:6fIw3e8ZE3MYlphDgJNq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_a85c78a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a85c78a87372def7781a3bfcc5fbeeb2295eda6083cf1d17a8a6604d4b142fe1"
    family = "Mirai"
    file_name = "Space.arc"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:08"
  condition:
    hash.sha256(0, filesize) == "a85c78a87372def7781a3bfcc5fbeeb2295eda6083cf1d17a8a6604d4b142fe1"
}
```

### Sample 55: `ba29117b23832d7f`

| Field | Value |
|---|---|
| SHA-256 | `ba29117b23832d7f8e82f4951d28385de849be29d528539faa72d2a35af7aa5e` |
| Family label | `Mirai` |
| File name | `Space.mips` |
| File type | `elf` |
| First seen | `2026-12-08 09:00:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3022816d9a31723c631983a8aad89167` |
| SHA-1 | `c457b2dbfdecf7450bf1ce1c8c7f3306fc18ae66` |
| SHA-256 | `ba29117b23832d7f8e82f4951d28385de849be29d528539faa72d2a35af7aa5e` |
| SHA3-384 | `f09de62336e4fbd7eed6b39c518a6d947e9ecbab4ffef3e89d62367534f63176e5e8dd03af99b9195abc2c5072b52f32` |
| TLSH | `T14103E066F8300949DA7CE0780FAC0B315D785F61946A5939B9D3EB53CBE20B23486ADD` |
| SSDEEP | `768:kyI187beFSc+RX4qCw7kwGDGRfHBzocJgGlzDpbuR1J1:kyf7beMbIqCw7jcGXLVJuf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_ba29117b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba29117b23832d7f8e82f4951d28385de849be29d528539faa72d2a35af7aa5e"
    family = "Mirai"
    file_name = "Space.mips"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:05"
  condition:
    hash.sha256(0, filesize) == "ba29117b23832d7f8e82f4951d28385de849be29d528539faa72d2a35af7aa5e"
}
```

### Sample 56: `5d00f9c76faa20c8`

| Field | Value |
|---|---|
| SHA-256 | `5d00f9c76faa20c81f769de2e5e98c2aa5ae95500e5a6f92f2d5a1971fc4315d` |
| Family label | `unknown` |
| File name | `Crymson-57-mirror-1203.apk` |
| File type | `apk` |
| First seen | `2026-12-08 08:57:34` |
| Reporter | `baharkhalid` |
| Tags | `signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d2ca076e95eff0cc64b8a990738b5e7` |
| SHA-1 | `a78ff757b2339441f3ee802e11a4519539bae7dd` |
| SHA-256 | `5d00f9c76faa20c81f769de2e5e98c2aa5ae95500e5a6f92f2d5a1971fc4315d` |
| SHA3-384 | `1da781e3ed2bb69bc67b11ac98a0f04ea1959b55d9b070fc3670a05c20a78ccf7fd3db510fb7fbbc1942dea1c8c5e086` |
| TLSH | `T17EE523312EDCC63CC4BF473AC15A61E190795E948882109F7C60B61D2CFBB5F6BA6AD4` |
| SSDEEP | `98304:rHGa1J9+Tfd9gCciiiR/+8ZBek0Wo8hqTfL82Of3V+SOuQK:Xt+AC/Zm50qDxa3we` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_5d00f9c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d00f9c76faa20c81f769de2e5e98c2aa5ae95500e5a6f92f2d5a1971fc4315d"
    family = "unknown"
    file_name = "Crymson-57-mirror-1203.apk"
    file_type = "apk"
    first_seen = "2026-12-08 08:57:34"
  condition:
    hash.sha256(0, filesize) == "5d00f9c76faa20c81f769de2e5e98c2aa5ae95500e5a6f92f2d5a1971fc4315d"
}
```

### Sample 57: `0fa3efb9096cbaa3`

| Field | Value |
|---|---|
| SHA-256 | `0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7` |
| Family label | `unknown` |
| File name | `0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7` |
| File type | `exe` |
| First seen | `2026-12-08 08:51:48` |
| Reporter | `adrian__luca` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e286586bf92f01d0a33901963032eaf` |
| SHA-1 | `faeb0b6c0c7a83484b811c44cad3cd9004f1be60` |
| SHA-256 | `0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7` |
| SHA3-384 | `3a2b6376df5bce1193c7715adf0df43abce66d44450fcec3f930dcc616752a9bce90f801f9c741963bd883dae0ab1a87` |
| IMPHASH | `0b96fecc3a3d555256ce4f928feb1766` |
| TLSH | `T18A056DA3F1A298E8C517D17082AFD672FB317C589335BB1B5790AA311D82FC0BB69714` |
| SSDEEP | `24576:1f0Hyuaw+nb2lhQsSplK16UQJxj2y2STFdds4PkiyI:1f0HTaw+nb2HQsZ6UQJxCy2SPds4Pkix` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_0fa3efb9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7"
    family = "unknown"
    file_name = "0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7"
    file_type = "exe"
    first_seen = "2026-12-08 08:51:48"
  condition:
    hash.sha256(0, filesize) == "0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7"
}
```

### Sample 58: `e3611318ef3f5af5`

| Field | Value |
|---|---|
| SHA-256 | `e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2` |
| Family label | `RustyStealer` |
| File name | `e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2` |
| File type | `exe` |
| First seen | `2026-12-08 08:51:08` |
| Reporter | `adrian__luca` |
| Tags | `exe, RustyStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87a73e6040ee5fb3434fd177c42b6156` |
| SHA-1 | `af359966b09083e953ff0bdb4c684dbcff734161` |
| SHA-256 | `e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2` |
| SHA3-384 | `0e4864773300a3a894b86346c1ec3db5af35283bea73c5b0338be28b4845fc0c73b2b185fa0272c9e87a34edb449c499` |
| IMPHASH | `f9617ffc3b1c6c7388ebc119ada71cc0` |
| TLSH | `T116572381E094ADB5EB3204F3776EE4A4127B776709BC6BDF849C6A27BB03AD14706311` |
| SSDEEP | `3072:C7eBFwENaMyiAXjjmniRmZ9lwXl6hGeaUK84+hUsGxkJKGBlxjSxUQHpewfH95Ug:CMkMvA/RmZQX8GFzsgyHdQh59EPH5u9` |

#### Technical Assessment

- The sample is tracked as `RustyStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RustyStealer_058_e3611318
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2"
    family = "RustyStealer"
    file_name = "e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2"
    file_type = "exe"
    first_seen = "2026-12-08 08:51:08"
  condition:
    hash.sha256(0, filesize) == "e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2"
}
```

### Sample 59: `5d40d15275cd246b`

| Field | Value |
|---|---|
| SHA-256 | `5d40d15275cd246b3869bb4f65dae887302c27cb78c038602c4410d9c9e93cd6` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-08 08:51:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db72d6e5e6aef7c75fe4d8fb0ee43dd7` |
| SHA-1 | `b4c864969878cebd1fe31485ca737066fd519613` |
| SHA-256 | `5d40d15275cd246b3869bb4f65dae887302c27cb78c038602c4410d9c9e93cd6` |
| SHA3-384 | `4f2c62089121377402a8a0172b10c4363cb75725009bb62e7f8f927e4d1196d4a6dce62995faa7087f1210af3a1443b9` |
| TLSH | `T1A9556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSO:SDjxB4m5n8XlaPWi+d+a4TjxQP40` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_059_5d40d152
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d40d15275cd246b3869bb4f65dae887302c27cb78c038602c4410d9c9e93cd6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-08 08:51:04"
  condition:
    hash.sha256(0, filesize) == "5d40d15275cd246b3869bb4f65dae887302c27cb78c038602c4410d9c9e93cd6"
}
```

### Sample 60: `12b16afe0ea2d10b`

| Field | Value |
|---|---|
| SHA-256 | `12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad` |
| Family label | `unknown` |
| File name | `12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad` |
| File type | `elf` |
| First seen | `2026-12-08 08:49:53` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04ff4a208d989a805f4157bcc29d15d8` |
| SHA-1 | `42e7ed3c8015a6bd34c68e04bc54546b14d90091` |
| SHA-256 | `12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad` |
| SHA3-384 | `aa32aaa562674a74ffce9970076de8c46e1f0ac8de71d2a6cb4e476cf20d80618a364a3f0d0b3b67522ae7dde51460b4` |
| TLSH | `T19B673303F787A1BDD0BAC1B54547D32673B174964B223B379991D2AA1CB3A848F52EF0` |
| SSDEEP | `786432:29HpVq/0V7kuE3VH15rngyckjhT1g+6IR5H8FaJ5S4:29HK/0V7OVVlRT1g+64V8aJ5x` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_12b16afe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad"
    family = "unknown"
    file_name = "12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad"
    file_type = "elf"
    first_seen = "2026-12-08 08:49:53"
  condition:
    hash.sha256(0, filesize) == "12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad"
}
```

### Sample 61: `d92d0a4fd6da5c65`

| Field | Value |
|---|---|
| SHA-256 | `d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63` |
| Family label | `unknown` |
| File name | `d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63` |
| File type | `elf` |
| First seen | `2026-12-08 08:48:51` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b4140d08a769a79607b224fd668b071` |
| SHA-1 | `5ff3e9c75d6590d7e926c07c805a1678789c1239` |
| SHA-256 | `d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63` |
| SHA3-384 | `4a9f90bbf6609a1bef81afa8a1458430058b352a1abfafd60f6f10ee13fbb6efe28091919c2fb748c0781d37affe6ffd` |
| TLSH | `T196173303B247A1BEC0FAC270564B833533B674D29B2237374994E37A5CA7B449F52EA5` |
| SSDEEP | `393216:2OCVHpRDeP/0V7kuE3VHHj2cf9JjrngqV5IPPkjhTrxgyNcUq4:29HpVq/0V7kuE3VH15rngyckjhT1g+64` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_d92d0a4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63"
    family = "unknown"
    file_name = "d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63"
    file_type = "elf"
    first_seen = "2026-12-08 08:48:51"
  condition:
    hash.sha256(0, filesize) == "d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63"
}
```

### Sample 62: `78e992c424975479`

| Field | Value |
|---|---|
| SHA-256 | `78e992c4249754792d54dd352953812e3d70d1b58fc1540bf9f75ce6495e78a3` |
| Family label | `unknown` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-08 08:43:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d7c64b3ab1b1376c6649e24e29f59f03` |
| SHA-1 | `1f89b867c54a1ec503f1db8649e40d2d59a19007` |
| SHA-256 | `78e992c4249754792d54dd352953812e3d70d1b58fc1540bf9f75ce6495e78a3` |
| SHA3-384 | `7c265c68ca363dcbc4f5113472650efe849720a0d25c9d021adb326355c1da720bd5137024a30938a098426c65c4eb61` |
| TLSH | `T15F560697B9D24A42C4E43A77B8BE81C433630EBA9B8756565D05EE3C3EBE1D90E35304` |
| TELFHASH | `t113e0d8f55f6e33cc17d1c4880a5a066dcedc35f813407b4c8f1a371b4a624cb319862a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:2BTwaVWK5DJewQqiM8AC9Zgbq7U/36ayeVplL+qjjJRWywLw3clEg5Eb:2BX1qO8AC9iKeL+HLEb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_78e992c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78e992c4249754792d54dd352953812e3d70d1b58fc1540bf9f75ce6495e78a3"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-08 08:43:14"
  condition:
    hash.sha256(0, filesize) == "78e992c4249754792d54dd352953812e3d70d1b58fc1540bf9f75ce6495e78a3"
}
```

### Sample 63: `069b74775f5b5025`

| Field | Value |
|---|---|
| SHA-256 | `069b74775f5b50256a508bbbf5e7cdda2b507f88b02afedba0ac316317dd83ad` |
| Family label | `unknown` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-08 08:43:02` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c552c63f030354c43f69eae2ae367e2b` |
| SHA-1 | `73589aebc3228e5792d3d4c38a4e54495ff16568` |
| SHA-256 | `069b74775f5b50256a508bbbf5e7cdda2b507f88b02afedba0ac316317dd83ad` |
| SHA3-384 | `cb2321467cf881c5f5f633ca0fed3ebadb9f11716b0f23b746dc1ec45429304c288cfe579d68cb1c043fde8633822490` |
| TLSH | `T135562801FECB58F6E9071D3114ABA22F63315D094F28DBD7EA447F2AF9776A11832249` |
| TELFHASH | `t19cd2e1b3059ca4ec67e04407976f7520cef6e07725e078b159e7b8c09a72d43aa36978` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:7PEHG7lOCjzNB0zWK3ZahYh8jP4MflcqsI228qRWIEdbYEWGkEH3Q5FE25Ee:YHG7lOY7hL/Ncq5228qUjuEe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_069b7477
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "069b74775f5b50256a508bbbf5e7cdda2b507f88b02afedba0ac316317dd83ad"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-08 08:43:02"
  condition:
    hash.sha256(0, filesize) == "069b74775f5b50256a508bbbf5e7cdda2b507f88b02afedba0ac316317dd83ad"
}
```

### Sample 64: `39b018204cf874b2`

| Field | Value |
|---|---|
| SHA-256 | `39b018204cf874b2bd2b101f40e927b279ce06b54ec37e353245ae3dd5fd4edc` |
| Family label | `DDoSAgent` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:57` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `322a4e7462b3a969549ae93fc1f95b51` |
| SHA-1 | `9cf337b6cd259c525d4892abf12e6d4f54b128a7` |
| SHA-256 | `39b018204cf874b2bd2b101f40e927b279ce06b54ec37e353245ae3dd5fd4edc` |
| SHA3-384 | `d9c88738e0476a0229cae26ad0253183a830eccab79e8e41c730fc286f6f99217e1f019f33b230af3f3a571363eb07e8` |
| TLSH | `T170564B03FC9555E9C0EAE2308A629153BA717C496B3123D72F90F7782F72BD0AA79750` |
| TELFHASH | `t174629a714dbd74b5a6a6d511f3a6b5b4963329b062f838f01023ad85efc1e801cea877` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Y4nlqEa+Zvmdn+5ZpivQ57GIvxLGP3RWVPSPNGDs4ErIaNRMsi2PKOKDKbvCUEHJ:Yu4+Ig7GEGP3IsWszd5v0Ej+` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_064_39b01820
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39b018204cf874b2bd2b101f40e927b279ce06b54ec37e353245ae3dd5fd4edc"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:57"
  condition:
    hash.sha256(0, filesize) == "39b018204cf874b2bd2b101f40e927b279ce06b54ec37e353245ae3dd5fd4edc"
}
```

### Sample 65: `a9f2d1e1672c1cb5`

| Field | Value |
|---|---|
| SHA-256 | `a9f2d1e1672c1cb527d74f21857aec2b639d0616fcf724927fcdb21b8efb9cd2` |
| Family label | `DDoSAgent` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:52` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1de5233a77974b5390df9dde6f49f2ba` |
| SHA-1 | `9ab32afa4595eda4177c4308a0de3f5ac0dadea6` |
| SHA-256 | `a9f2d1e1672c1cb527d74f21857aec2b639d0616fcf724927fcdb21b8efb9cd2` |
| SHA3-384 | `23ff3760bfbbe070ed1594e3c6bc08821b60b7b6d0fbe0697479d8ba0e640d02d7abe9124182f7b3e7f38a9c465c56bd` |
| TLSH | `T12C565B03FA082F91C964497385B74EA127666D856B314792EB44F3BEBCB33460F16F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:mMif9YI7EfAemW2vXC1nZf01RDERhSpVV9NnHR2PWVqJ5sNE35EJ:/if9YnfAemWsXOnZf0tDZURPEJ` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_065_a9f2d1e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9f2d1e1672c1cb527d74f21857aec2b639d0616fcf724927fcdb21b8efb9cd2"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:52"
  condition:
    hash.sha256(0, filesize) == "a9f2d1e1672c1cb527d74f21857aec2b639d0616fcf724927fcdb21b8efb9cd2"
}
```

### Sample 66: `8c62cb625045b351`

| Field | Value |
|---|---|
| SHA-256 | `8c62cb625045b351ac3d87cb8910f896c54066d8eee4c9921730f6f4f501283f` |
| Family label | `DDoSAgent` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:47` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d76d7a4c8d0ba849d1f696afbc85136` |
| SHA-1 | `e513570cf2241131c0a7a0bb772d631a9acebafc` |
| SHA-256 | `8c62cb625045b351ac3d87cb8910f896c54066d8eee4c9921730f6f4f501283f` |
| SHA3-384 | `40fc6820202e9c502bdc6a1db6fa04557452ea67575f0e42cfe8af02e040a001a3c894d4d69df6c663987da473d55150` |
| TLSH | `T182560797B8924982C4E43A77B9BE81C433630EBA9B8752565D05FE3C3EBE1D90E35314` |
| TELFHASH | `t14fe0d8a5ef0d23cc5be04390428d166c8dd93afc4340bb998e5e169709639cb7056419` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:b++dFyzvxfH6Ls8BhH1uLBIDBaQo/xGR9mBUztuFsdWdMzdAQlEg5Ez:i+dOtaLF11uLB2xUO0EzdjEz` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_066_8c62cb62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c62cb625045b351ac3d87cb8910f896c54066d8eee4c9921730f6f4f501283f"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:47"
  condition:
    hash.sha256(0, filesize) == "8c62cb625045b351ac3d87cb8910f896c54066d8eee4c9921730f6f4f501283f"
}
```

### Sample 67: `b297717847e35dd3`

| Field | Value |
|---|---|
| SHA-256 | `b297717847e35dd31f14cef9c761cf44e11d1e250a9acb9424666496cee239fc` |
| Family label | `DDoSAgent` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:42` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1be8688888d547e10daecdbd5c52d9b7` |
| SHA-1 | `756a21f3320456c729b537a83efd021c37bc212c` |
| SHA-256 | `b297717847e35dd31f14cef9c761cf44e11d1e250a9acb9424666496cee239fc` |
| SHA3-384 | `3e87bec36e8f922d310b1667fbb5448cb005ccc37145eb603ef3c0e92e25b4855896a4e6b5342f669b56eb4a641405ba` |
| TLSH | `T1BE560797B8924943C4E43A77B8BE81C433634EBA9B8A52565D05FE3C3EBE1D90E34354` |
| TELFHASH | `t174e0d8555e0d33cd6be08655434c05ad9de93efc03907fa88f6dba5a04938ce7099829` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:zMxfWGo3JX1D6tItpKJd2T4mZ0U7sSfXkuuEOQZxlEg5EB:4xf3e1D6tIbidZwAEOQZZEB` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_067_b2977178
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b297717847e35dd31f14cef9c761cf44e11d1e250a9acb9424666496cee239fc"
    family = "DDoSAgent"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:42"
  condition:
    hash.sha256(0, filesize) == "b297717847e35dd31f14cef9c761cf44e11d1e250a9acb9424666496cee239fc"
}
```

### Sample 68: `40cb00179e887b22`

| Field | Value |
|---|---|
| SHA-256 | `40cb00179e887b2283b936b100bfab0f24265c0e8e6527ce7ad8b5001d886325` |
| Family label | `CoinMiner` |
| File name | `deploy.sh` |
| File type | `sh` |
| First seen | `2026-12-08 08:42:40` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2faa09a8f606712ef90590f887cfd938` |
| SHA-1 | `ea46e8da9e34c1f1f909297aa33c5db07b584eb8` |
| SHA-256 | `40cb00179e887b2283b936b100bfab0f24265c0e8e6527ce7ad8b5001d886325` |
| SHA3-384 | `e562345669b27dda62d722be2e8f91f58f8a8dbcd1536c359a49b14f46d6f1fad8177eb354186557183a59f9bd71f410` |
| TLSH | `T15572A6A2BE76DA7125ADC12C5C8F9100F65B1AA706093C5578AD79003F3C71DA2FE72B` |
| SSDEEP | `192:28czivlcQSYKDs+HGySFqRnnIw5AQbiSIlSJjgA+5g3Kd/26n51GZ+jO51RLt4aL:t9MDXm5Fq+5qgKavS15L4n5Pjxa` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_068_40cb0017
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40cb00179e887b2283b936b100bfab0f24265c0e8e6527ce7ad8b5001d886325"
    family = "CoinMiner"
    file_name = "deploy.sh"
    file_type = "sh"
    first_seen = "2026-12-08 08:42:40"
  condition:
    hash.sha256(0, filesize) == "40cb00179e887b2283b936b100bfab0f24265c0e8e6527ce7ad8b5001d886325"
}
```

### Sample 69: `273d519897e3e280`

| Field | Value |
|---|---|
| SHA-256 | `273d519897e3e2802f43811ad526b41dcf4f7cf1b6af5c7d9ce40491f5ef9feb` |
| Family label | `CoinMiner` |
| File name | `ce.sh` |
| File type | `sh` |
| First seen | `2026-12-08 08:42:37` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `630444213ae31e7c24cac46b5ff992fd` |
| SHA-1 | `208847e24ab2390e04b9825f0ddf22d5b5abc71c` |
| SHA-256 | `273d519897e3e2802f43811ad526b41dcf4f7cf1b6af5c7d9ce40491f5ef9feb` |
| SHA3-384 | `03a02d4e89f23ffcd727489f51a08df26f61b17accc52fe56d1632e36835d485cd7f4ba9ebd4b7f3c8a17c8468b7fc42` |
| TLSH | `T123012FCD7709373622C38FADF759D551E5065EF3515A24B4F2062839308444D752AA7E` |
| SSDEEP | `12:+Cm+OuyLCEUavo0MFMDlMFhu7NrRYITpdUHo+4k/uyNrRYITpdUH0cJ:lmGWlvcJCyNHo+q6yNH0cJ` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_069_273d5198
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "273d519897e3e2802f43811ad526b41dcf4f7cf1b6af5c7d9ce40491f5ef9feb"
    family = "CoinMiner"
    file_name = "ce.sh"
    file_type = "sh"
    first_seen = "2026-12-08 08:42:37"
  condition:
    hash.sha256(0, filesize) == "273d519897e3e2802f43811ad526b41dcf4f7cf1b6af5c7d9ce40491f5ef9feb"
}
```

### Sample 70: `0130542166a0879b`

| Field | Value |
|---|---|
| SHA-256 | `0130542166a0879b4a6e2d9b535a6452db51cf4ac7389a2849a96b73c5841e93` |
| Family label | `unknown` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6d2f60566673080212f17d4639729f4` |
| SHA-1 | `57b07d6f0a705152a6ca6e601d4755c882f18259` |
| SHA-256 | `0130542166a0879b4a6e2d9b535a6452db51cf4ac7389a2849a96b73c5841e93` |
| SHA3-384 | `f1269aa2881883ab415c747242a80455e5994e4186994478ecd41fdf9ea216c333ee415b72d1593b7611c9f86d0d5c89` |
| TLSH | `T12E566C55FC1D7462D6C97A742F665298323DBC449F81C3232624BB7CADF23688F632A1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:oSaF89slaql2lYB2sbBagJPfv2Tw/tzhiv0A/bOv9hfHavUW4E35EK:oHF89GaqOYB2sFagJPfuM/t9ZAS6sUEK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_01305421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0130542166a0879b4a6e2d9b535a6452db51cf4ac7389a2849a96b73c5841e93"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:37"
  condition:
    hash.sha256(0, filesize) == "0130542166a0879b4a6e2d9b535a6452db51cf4ac7389a2849a96b73c5841e93"
}
```

### Sample 71: `a62bebb3491a77a3`

| Field | Value |
|---|---|
| SHA-256 | `a62bebb3491a77a3b64e722c3cf283488ff28ceb22b6e8276c8ed9fe963032f6` |
| Family label | `CoinMiner` |
| File name | `x.sh` |
| File type | `sh` |
| First seen | `2026-12-08 08:42:35` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `20ac18f39ae36278eaecb1de92d2923b` |
| SHA-1 | `ee9ee1d9fb3b8a56d765c20369c3a7b8f9cccaf7` |
| SHA-256 | `a62bebb3491a77a3b64e722c3cf283488ff28ceb22b6e8276c8ed9fe963032f6` |
| SHA3-384 | `520c57d8cbb170bdea7937853096f8b496c420dfc9ccb7ea6fa7e01f84cea789c02a49fdd69006f77764bb61b2f25706` |
| TLSH | `T1DCD0C7C906691EA1A20B8D4DB3774E6EA0C4C4D260E30921F2EE2D7285C534DB126759` |
| SSDEEP | `3:TKH/eheXSJnEhyKBoCOViN5v3XLISJnENaAuNSIKBoNb9NTaAjCN54uMCWmISJnB:RDJYZBqoL3Jqa+3B+j1uLWm3JuNOB4li` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_071_a62bebb3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a62bebb3491a77a3b64e722c3cf283488ff28ceb22b6e8276c8ed9fe963032f6"
    family = "CoinMiner"
    file_name = "x.sh"
    file_type = "sh"
    first_seen = "2026-12-08 08:42:35"
  condition:
    hash.sha256(0, filesize) == "a62bebb3491a77a3b64e722c3cf283488ff28ceb22b6e8276c8ed9fe963032f6"
}
```

### Sample 72: `ee7e54971d6130b3`

| Field | Value |
|---|---|
| SHA-256 | `ee7e54971d6130b3bb3a15fd68688f9b51a05a935ceada8b0a25680fa6b1f94d` |
| Family label | `DDoSAgent` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:32` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5636ced4cdf865eed59e0cb066a0c5c1` |
| SHA-1 | `0e89be51f73f50a913618319957a620edf3d6a14` |
| SHA-256 | `ee7e54971d6130b3bb3a15fd68688f9b51a05a935ceada8b0a25680fa6b1f94d` |
| SHA3-384 | `01d828170d793234b5b9c396b1053f6e41de01c769d9ab8d4a82e6052c9a537f7221fbb362779753d38f9eb7dbb07ae6` |
| TLSH | `T167466B55BC5D7462D9C976752F7213843238BC4A9F82C3272614BB7DAAF23588F232B1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:oWXF6fHormt30pWbpFBEuxoTtYtxs/pdiDZ4H64ClW/HE35E4:oKF6fHxt30pwpFquKTtwNK6J7E4` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_072_ee7e5497
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee7e54971d6130b3bb3a15fd68688f9b51a05a935ceada8b0a25680fa6b1f94d"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:32"
  condition:
    hash.sha256(0, filesize) == "ee7e54971d6130b3bb3a15fd68688f9b51a05a935ceada8b0a25680fa6b1f94d"
}
```

### Sample 73: `2494eb03c7c0fb54`

| Field | Value |
|---|---|
| SHA-256 | `2494eb03c7c0fb543f149e6f53f40f918ebddf9457a527c6cf2bed520e2ccd19` |
| Family label | `unknown` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:32` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c612a22be6c2be53c385f899aee17151` |
| SHA-1 | `43acb59016d8504b4e1c2e62d24ce6b660baa28c` |
| SHA-256 | `2494eb03c7c0fb543f149e6f53f40f918ebddf9457a527c6cf2bed520e2ccd19` |
| SHA3-384 | `1d3a0276fb4bc55abde486172870f6fda6c59800ed32f537f311f15bfefd325fd29a8e5d11e83abfca5aa1797941c2f6` |
| TLSH | `T1FB66F8C1E991D24AD63D6D31EFD6EFD8E2662E315DC85A4AC9C8F33E0DB218480F55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:0qB9IG/N5VFH6lUtiASmthKTz+OdDuVW1rcF033ELgXBio6ekkkgytHHDt5EG:0qB9IG/NLFHSBjDuVW116P9nDjEG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_2494eb03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2494eb03c7c0fb543f149e6f53f40f918ebddf9457a527c6cf2bed520e2ccd19"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:32"
  condition:
    hash.sha256(0, filesize) == "2494eb03c7c0fb543f149e6f53f40f918ebddf9457a527c6cf2bed520e2ccd19"
}
```

### Sample 74: `57ca930213bcc7ea`

| Field | Value |
|---|---|
| SHA-256 | `57ca930213bcc7ea3329c40972ae7f63dc0ee0e2f0ccd0a38fd7a30e8763eb9f` |
| Family label | `DDoSAgent` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:29` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `576eff31ffee52d236d155028177b577` |
| SHA-1 | `2026b1640fcc56c4187db16b0af0d259d8a9f82d` |
| SHA-256 | `57ca930213bcc7ea3329c40972ae7f63dc0ee0e2f0ccd0a38fd7a30e8763eb9f` |
| SHA3-384 | `e3ac7db05c06f0ecec4e5653fa1ca877835846bc1ccac36b1ca14b0167b1228d3c037064ca8daa4b384272107b20925b` |
| TLSH | `T1C06608137B28E70FC22922341DB2DAD42B6A5C9641D69527B385F319E9F21BC4D6ECF0` |
| TELFHASH | `t1d39002120855544c65640875692cf30167e0ad12d0340c28ba181d86001d414630c468` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:XHbpCcAGiIRhX0xM2CaEWfcghuXcWTc7DHrdYXS2Ftt+6lbJhed1g6FkHHEt5ET:MCguWcP/hed1g6FknEjET` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_074_57ca9302
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57ca930213bcc7ea3329c40972ae7f63dc0ee0e2f0ccd0a38fd7a30e8763eb9f"
    family = "DDoSAgent"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:29"
  condition:
    hash.sha256(0, filesize) == "57ca930213bcc7ea3329c40972ae7f63dc0ee0e2f0ccd0a38fd7a30e8763eb9f"
}
```

### Sample 75: `beb7d8369801ba84`

| Field | Value |
|---|---|
| SHA-256 | `beb7d8369801ba84664ee1324a5389dd870f981258ef2ced385553411696229f` |
| Family label | `unknown` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:25` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `895709780e97d48039f34b3f0c3d5487` |
| SHA-1 | `36c4bac851bf86586ea24fd771ae730b37da4748` |
| SHA-256 | `beb7d8369801ba84664ee1324a5389dd870f981258ef2ced385553411696229f` |
| SHA3-384 | `07ef77af25c42aa659fbf0a2c05b9fdc9b524326815f575a49097018d3e4dd75e30d07e2f282d90c5a1415efd6d54ec9` |
| TLSH | `T11966E809BCC43BE7D46C4A7494EAC95622B46E144AF14A2625B4FFEDBC762347F0788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:74OU6Y0eE34bEMhr0AMCQRm0NviObDthetrz0bj3FEg5Ed:x41MCevkniDEd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_beb7d836
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "beb7d8369801ba84664ee1324a5389dd870f981258ef2ced385553411696229f"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:25"
  condition:
    hash.sha256(0, filesize) == "beb7d8369801ba84664ee1324a5389dd870f981258ef2ced385553411696229f"
}
```

### Sample 76: `097e726224d1f09f`

| Field | Value |
|---|---|
| SHA-256 | `097e726224d1f09f22739bef69980776b3d4d0c014908f5b2c6b90b03906b635` |
| Family label | `unknown` |
| File name | `7` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:22` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab91c893773a59d3bb42780adb0e0957` |
| SHA-1 | `4f52ba55e3c26a959223babd9763952b13549b40` |
| SHA-256 | `097e726224d1f09f22739bef69980776b3d4d0c014908f5b2c6b90b03906b635` |
| SHA3-384 | `e5e5893746ca28bf5b250f6e367efb57821bc43f16cfd85f440af90853fdac9e7bb74ff8d9f7b568efb9045aa3f4bf47` |
| TLSH | `T1307608277A5CE70FD22832341DB1DAD42B6A1C8645D79517B385F30AE9F20AC4A6ECF1` |
| TELFHASH | `t1a99002130446584c696408746d2cf102a6e0fc1690340819ba541d82402c414231c468` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:L7xlj87xHbRrQfWW8iXze0Snad+QQoDX8zv4lyGj0PtHRRT9HAC/q6BuHHEt5Eh:yez8ro4vCMPT9HAC/fBunEjEh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_097e7262
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "097e726224d1f09f22739bef69980776b3d4d0c014908f5b2c6b90b03906b635"
    family = "unknown"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:22"
  condition:
    hash.sha256(0, filesize) == "097e726224d1f09f22739bef69980776b3d4d0c014908f5b2c6b90b03906b635"
}
```

### Sample 77: `9003fe8f94cbf329`

| Field | Value |
|---|---|
| SHA-256 | `9003fe8f94cbf329697d20ff4bd9e2d89c3287e692e35da212d347f6b7cd8b2e` |
| Family label | `DDoSAgent` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:19` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc2d6eeadd8daed7b23f8af4e156e43a` |
| SHA-1 | `bac84fd286ed8e069988d39779ac035fd6fab716` |
| SHA-256 | `9003fe8f94cbf329697d20ff4bd9e2d89c3287e692e35da212d347f6b7cd8b2e` |
| SHA3-384 | `766759c32a5bb3aacf1ab59cb9640fe9a9feaad88a62b566d0dfd1b76ddfb387316a0d5cfbe4be865eb24e096cd599ff` |
| TLSH | `T1F6567C0EFD649F62C69003B689B902941371AD026FC75703A334F73CBCB66D8EE5A695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:qdkJIXbZFrc6Yz21u0slssbC2bC25hwY8p1EYfEei3REg5El:HJIrXc6Yz21m0Me6El` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_077_9003fe8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9003fe8f94cbf329697d20ff4bd9e2d89c3287e692e35da212d347f6b7cd8b2e"
    family = "DDoSAgent"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:19"
  condition:
    hash.sha256(0, filesize) == "9003fe8f94cbf329697d20ff4bd9e2d89c3287e692e35da212d347f6b7cd8b2e"
}
```

### Sample 78: `361309f2c64ef90d`

| Field | Value |
|---|---|
| SHA-256 | `361309f2c64ef90da761d84366131b2d3baefceafd83657242a12c516337d80d` |
| Family label | `unknown` |
| File name | `8` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:15` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be88c0151719b419d3ce9a279c7b7895` |
| SHA-1 | `1b21c3bdd1a97b6570e9ad6b74467fec7018dc31` |
| SHA-256 | `361309f2c64ef90da761d84366131b2d3baefceafd83657242a12c516337d80d` |
| SHA3-384 | `afc9012e1945c7d608d180aeb096989aa79c2d8fa1d9dcf08f821707a095301778679f21ce598d7ff5e16ad0f4e41eb3` |
| TLSH | `T11276F809ADC42BAAC42C4B7494EECA5622745D144AF14A3625A4FFEDBC772797F03C8C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:XAyU9ORRwWpuaeyJvnJg2ET4Mzo94GR7Wv5VCbt2CP+fAFEg5EV:vvni0MzEiU+MEV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_361309f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "361309f2c64ef90da761d84366131b2d3baefceafd83657242a12c516337d80d"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:15"
  condition:
    hash.sha256(0, filesize) == "361309f2c64ef90da761d84366131b2d3baefceafd83657242a12c516337d80d"
}
```

### Sample 79: `28767bb6f656a615`

| Field | Value |
|---|---|
| SHA-256 | `28767bb6f656a61589b5f64431d9eff443e0f5454d904a010655b87d0b48945c` |
| Family label | `DDoSAgent` |
| File name | `l11` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:12` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2875113352539c212030d7abd938d1d1` |
| SHA-1 | `527a28757f99f56064f6fd8c46cd721b2e3076cb` |
| SHA-256 | `28767bb6f656a61589b5f64431d9eff443e0f5454d904a010655b87d0b48945c` |
| SHA3-384 | `2c9bc26ec4ad346ce9d683fa82dab8a31032a6cdcc8e681c5a18409c6db225c0e0cc5cf0ac09f7c0249fbd6f470a9c93` |
| TLSH | `T1D9566C81F7089136D94A0B3248B30F74B3616D86D5F8896B5309F72F49B26FA694FED0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:c4/Mt0Bp2GVCnHcRvAnqdm0qnl4W0InEjEW:vgU2GVwHcanqGl4vInfW` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_079_28767bb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28767bb6f656a61589b5f64431d9eff443e0f5454d904a010655b87d0b48945c"
    family = "DDoSAgent"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:12"
  condition:
    hash.sha256(0, filesize) == "28767bb6f656a61589b5f64431d9eff443e0f5454d904a010655b87d0b48945c"
}
```

### Sample 80: `82edd127a41d11c2`

| Field | Value |
|---|---|
| SHA-256 | `82edd127a41d11c216ac2058b4accde1229c14550b0cebe54d04299fc23c4a21` |
| Family label | `unknown` |
| File name | `l5` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `32d4200a1cdb9e78dec480c4604b5e14` |
| SHA-1 | `424e53f43675ee67749b9797328d2c6ad47026cf` |
| SHA-256 | `82edd127a41d11c216ac2058b4accde1229c14550b0cebe54d04299fc23c4a21` |
| SHA3-384 | `edb9d0f3c061afbdad7dd177b8ba8f8e6913b51d93ea90937c478bf3bfaec7af2a82415910b9b0d453daf03a9200d790` |
| TLSH | `T1D78533AD9EC33031E340AE6DA7002B4B791BE18A5B7843996CFB9E510DB6E0D5F21647` |
| TELFHASH | `t1cf9002710b141055512c153841c84e23b3611a0128808675510456910510088623c005` |
| SSDEEP | `49152:Qnc1KCvQvUSfALEDQF3pXZeAL/9Z/aS5GV:e6KrvUiNDUjeALzaxV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_82edd127
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82edd127a41d11c216ac2058b4accde1229c14550b0cebe54d04299fc23c4a21"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:09"
  condition:
    hash.sha256(0, filesize) == "82edd127a41d11c216ac2058b4accde1229c14550b0cebe54d04299fc23c4a21"
}
```

### Sample 81: `4c6f1e661710e7b9`

| Field | Value |
|---|---|
| SHA-256 | `4c6f1e661710e7b99b393aa49439d17b457f9c60f3894143c992a1a7e66409c1` |
| Family label | `unknown` |
| File name | `l1` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f825fa0cd3b06aa5b77c57a3690174c3` |
| SHA-1 | `87ab8ac9eeca5cad0a84cd99811540a28bdf8e95` |
| SHA-256 | `4c6f1e661710e7b99b393aa49439d17b457f9c60f3894143c992a1a7e66409c1` |
| SHA3-384 | `70225532a984a131f4188b4f212b2d0f7b0cb60ac95c0afae85b5dc5a2bafa7f415570a3f620cc003832e261cf157fd3` |
| TLSH | `T1AA85334072D749DDB9D4E9BA1C10982BBB3B8D1D961E3A7673743190ACEF0F06774A88` |
| SSDEEP | `49152:wT0kzikDtRFYwBzirJdzuJqMlxNymsR4kEA0gt5v0gfGfHjpu34LOm:wTdikDhvdiddzClxQP/Z003+Om` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_4c6f1e66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c6f1e661710e7b99b393aa49439d17b457f9c60f3894143c992a1a7e66409c1"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:06"
  condition:
    hash.sha256(0, filesize) == "4c6f1e661710e7b99b393aa49439d17b457f9c60f3894143c992a1a7e66409c1"
}
```

### Sample 82: `b29bfc31961976cc`

| Field | Value |
|---|---|
| SHA-256 | `b29bfc31961976ccc89d72e161abdba904c71c7eaf5e6bc6db5e05090e08ae47` |
| Family label | `unknown` |
| File name | `zk_bridge_mips_tcp_9004` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3dbdb1cb002de2012f2afd2a9f4fe7d5` |
| SHA-1 | `973482ae0d9a74a69913a1853187407f734df553` |
| SHA-256 | `b29bfc31961976ccc89d72e161abdba904c71c7eaf5e6bc6db5e05090e08ae47` |
| SHA3-384 | `373a536073c88b93d2c8897508d7325f555bd2e3dcc6ed9dd63a668e5fe15587d8acde36c2893e47124d8d15227ea2d5` |
| TLSH | `T1FF51773FBB206E5FCC4D4530467F82673767D45422D7412FB12C998A0EA7AD598938EC` |
| SSDEEP | `48:uRtQl0Ybv1RhXr/wgu+k7w7RgzapQyTk9mYpw/0ysiCmwdDrD:u7QiYbv3hb3u/w7RgzIwYh0ysiCmWf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_b29bfc31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b29bfc31961976ccc89d72e161abdba904c71c7eaf5e6bc6db5e05090e08ae47"
    family = "unknown"
    file_name = "zk_bridge_mips_tcp_9004"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:03"
  condition:
    hash.sha256(0, filesize) == "b29bfc31961976ccc89d72e161abdba904c71c7eaf5e6bc6db5e05090e08ae47"
}
```

### Sample 83: `131baaafef9e8d73`

| Field | Value |
|---|---|
| SHA-256 | `131baaafef9e8d7300136933f3e34bce60419ffcea67a7ff585b41954c5555f4` |
| Family label | `unknown` |
| File name | `t7` |
| File type | `elf` |
| First seen | `2026-12-08 08:42:01` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a40ce60cff9d4361456bc814cf94e72` |
| SHA-1 | `61d4957956995c2ff911f700a534fcc46778c42d` |
| SHA-256 | `131baaafef9e8d7300136933f3e34bce60419ffcea67a7ff585b41954c5555f4` |
| SHA3-384 | `7611da0a4bc6c2e1ec14477afe9412b06fe2f0b49bc31a2389d6e052d6125211f3a7d5fe6aebbeb8af75b27b67692f35` |
| TLSH | `T1C361728FBF511DF9CBF8AAB001AF1B2317A29F5249620F9F1554815C480C2893CB1CB4` |
| SSDEEP | `48:oToTr7cx+nn9j2yf/wgeHsQ2H4wwAoXx190PmVkGKQASexzw:qo37qU9j2TfMQ2HF+190PInVSU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_131baaaf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "131baaafef9e8d7300136933f3e34bce60419ffcea67a7ff585b41954c5555f4"
    family = "unknown"
    file_name = "t7"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:01"
  condition:
    hash.sha256(0, filesize) == "131baaafef9e8d7300136933f3e34bce60419ffcea67a7ff585b41954c5555f4"
}
```

### Sample 84: `963deaacfb27be53`

| Field | Value |
|---|---|
| SHA-256 | `963deaacfb27be539c080df2f7f6b131e9da02e202f60997c7e211754659e6e5` |
| Family label | `unknown` |
| File name | `zk_bridge_arm_9005` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:58` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d300207119c8d982f271688c08be2da6` |
| SHA-1 | `d1f075d5c5b43b58ad4aaf28e703ea40c2e4f41c` |
| SHA-256 | `963deaacfb27be539c080df2f7f6b131e9da02e202f60997c7e211754659e6e5` |
| SHA3-384 | `faaa3e942da20e1a9c163cfaf58d36a370556ef5abb44ed2caa3d2c8be62c568032c5c81b87abce14444266b65f03631` |
| TLSH | `T1CE41AA4CDB105720DEA8627ABE7F47AC3393C775F25F2353560416118159368CB3F54A` |
| TELFHASH | `t1afb00101ab8816adabd6944142955f66894736a9005504458b607baf0a1eec2652aa33` |
| SSDEEP | `48:YYLSA0c+rFUBBhb5ddUnKhYnWAr2WGye/dZbrU:/7+rqhbT9hYWK2WJodZc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_963deaac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "963deaacfb27be539c080df2f7f6b131e9da02e202f60997c7e211754659e6e5"
    family = "unknown"
    file_name = "zk_bridge_arm_9005"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:58"
  condition:
    hash.sha256(0, filesize) == "963deaacfb27be539c080df2f7f6b131e9da02e202f60997c7e211754659e6e5"
}
```

### Sample 85: `5b26e3edc851c554`

| Field | Value |
|---|---|
| SHA-256 | `5b26e3edc851c554fa31f1ad3e2f4ad536404d97790bb22daf8cacec797e0cce` |
| Family label | `DDoSAgent` |
| File name | `l2` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:56` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a640fe9466f4076cd11d134c74e37eeb` |
| SHA-1 | `cc20768679d4da04286232c2bdba22e3852091ee` |
| SHA-256 | `5b26e3edc851c554fa31f1ad3e2f4ad536404d97790bb22daf8cacec797e0cce` |
| SHA3-384 | `caf711af9617d2e64957777af65105ad54637bcdb4cef3723ea28c45acb4a616217ac64960f165c48196b08a78352508` |
| TLSH | `T141953328574728709D913837CF17AD6E29B15B1F6818E98F37CBC5B9249CD1F22818EB` |
| SSDEEP | `49152:B/SoYcBSlEqu6pGqy3waLM26AmVOYTVMj:NSzc0mqFAqy3w8t6tRqj` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_085_5b26e3ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b26e3edc851c554fa31f1ad3e2f4ad536404d97790bb22daf8cacec797e0cce"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:56"
  condition:
    hash.sha256(0, filesize) == "5b26e3edc851c554fa31f1ad3e2f4ad536404d97790bb22daf8cacec797e0cce"
}
```

### Sample 86: `1a8422a28051d902`

| Field | Value |
|---|---|
| SHA-256 | `1a8422a28051d902c4d3e9d237cd85a4c5773f46de6b392209f8504c863c0c12` |
| Family label | `DDoSAgent` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:53` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e456f94d013b6aef8535095047b7d137` |
| SHA-1 | `be9ecf24e8ae28944bc4f78b74834320ac5bd626` |
| SHA-256 | `1a8422a28051d902c4d3e9d237cd85a4c5773f46de6b392209f8504c863c0c12` |
| SHA3-384 | `ceb1118719703194274be56915bd8631b2cc2a5e244e5be8133f42cd6818eddbb3ed93de8eb19b0169788a10c01d92cf` |
| TLSH | `T16A85335FFBA3DCF889E30195E268185D5E236A6334099503EB15D3BAECAE0C1784439F` |
| SSDEEP | `49152:ALw77TvFuXb/bxVcSw0Knp5PYVqyECneMI:ALG3IbxcDtaI` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_086_1a8422a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a8422a28051d902c4d3e9d237cd85a4c5773f46de6b392209f8504c863c0c12"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:53"
  condition:
    hash.sha256(0, filesize) == "1a8422a28051d902c4d3e9d237cd85a4c5773f46de6b392209f8504c863c0c12"
}
```

### Sample 87: `f11317a1f9c769b4`

| Field | Value |
|---|---|
| SHA-256 | `f11317a1f9c769b4948dd25271557692ad8c3925029dd9f2c4c5176d6bb3104e` |
| Family label | `Mirai` |
| File name | `main_arm6` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:50` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f762382cd8bc44d583c89abe3f9c47e2` |
| SHA-1 | `ab660f660fe2a733e98c3f5cb9df4b6be2ac6624` |
| SHA-256 | `f11317a1f9c769b4948dd25271557692ad8c3925029dd9f2c4c5176d6bb3104e` |
| SHA3-384 | `da69b2708a08d8da7280f45a7ab8e717ce8e633508e86f15349791c69c336bd6dfa7ba6f7d6ffd4f19c593c88ef435da` |
| TLSH | `T1C1D43A55F8809FA2C6C02976F65D86AC73174B79C3EB720689254B343BE786B0F3B641` |
| TELFHASH | `t1f9a0220e220080a0830e8080c0cc383a80f08a23c0030fe800e0a0030028ae2f020030` |
| SSDEEP | `12288:b9ic3olwvfZs2Szd9leNQ5GyzaAKbTYlapJRdgpONtFx:bIfwvfZha2e1zzK/AEJzH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_f11317a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f11317a1f9c769b4948dd25271557692ad8c3925029dd9f2c4c5176d6bb3104e"
    family = "Mirai"
    file_name = "main_arm6"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:50"
  condition:
    hash.sha256(0, filesize) == "f11317a1f9c769b4948dd25271557692ad8c3925029dd9f2c4c5176d6bb3104e"
}
```

### Sample 88: `30f92ebfd323dd2d`

| Field | Value |
|---|---|
| SHA-256 | `30f92ebfd323dd2da39a18b50524c91cf7d35c6c4318c9687f99eda18e653a9b` |
| Family label | `unknown` |
| File name | `9` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:47` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f1ebbc9caf72c37f146076cd5e66bee0` |
| SHA-1 | `9e75e8175417bd00f692422d875412bfd2d55ec2` |
| SHA-256 | `30f92ebfd323dd2da39a18b50524c91cf7d35c6c4318c9687f99eda18e653a9b` |
| SHA3-384 | `5a7ddfd9aaef43182221503c49a50395520f86a0618c46a3e27cfd12d12a99f70c2b5718ed8ca9f411297368a64e1886` |
| TLSH | `T1B0762A51BF48EE0FD2A831348AB7C33873C57D0085B161369A56F71E5EBE2A0991BDD8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:AIp6sjNGpmlUxnYbL245XWv6HfYNMdRblKikeHHEt5EA:QYygvEikenEjEA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_30f92ebf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30f92ebfd323dd2da39a18b50524c91cf7d35c6c4318c9687f99eda18e653a9b"
    family = "unknown"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:47"
  condition:
    hash.sha256(0, filesize) == "30f92ebfd323dd2da39a18b50524c91cf7d35c6c4318c9687f99eda18e653a9b"
}
```

### Sample 89: `0d61d750b50b3019`

| Field | Value |
|---|---|
| SHA-256 | `0d61d750b50b3019f82f3ed739e0905c47c8b608bfa3c07d28b50a34e7568b63` |
| Family label | `DDoSAgent` |
| File name | `l9` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:44` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dcb537da45e97819e7de94c0e721a6f0` |
| SHA-1 | `a2ffbf9be71f018de4ba7120a12d365bb99f4225` |
| SHA-256 | `0d61d750b50b3019f82f3ed739e0905c47c8b608bfa3c07d28b50a34e7568b63` |
| SHA3-384 | `4349a30922524b68e26d713e9f67ff76f01d4db6d42ae336ddb357bf9d6a01f2e602975b1006f25975564415832f8c76` |
| TLSH | `T10B6606627F59EE4FE29531348AB6C23433D63D10C1E025368652FB1D2EBE2A49D1BDD8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:+UJO+A7dhhqMyp66G6JY6+VJbPkIbW6WHHEt5EGd:+vnqvhK3t66WnEjEGd` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_089_0d61d750
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d61d750b50b3019f82f3ed739e0905c47c8b608bfa3c07d28b50a34e7568b63"
    family = "DDoSAgent"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:44"
  condition:
    hash.sha256(0, filesize) == "0d61d750b50b3019f82f3ed739e0905c47c8b608bfa3c07d28b50a34e7568b63"
}
```

### Sample 90: `cbabcbd970670273`

| Field | Value |
|---|---|
| SHA-256 | `cbabcbd970670273a35660b265e0b3a99bef319f6a8c4758684cc5377e164d6b` |
| Family label | `DDoSAgent` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92e8aea54f9b1f0b938537de7133f4a4` |
| SHA-1 | `5405063afaf7b184032c0bb703ceacae87ebac01` |
| SHA-256 | `cbabcbd970670273a35660b265e0b3a99bef319f6a8c4758684cc5377e164d6b` |
| SHA3-384 | `ca7a0f16d8ed062688bfc6d6ed19a3f215a3bfb1efd083d3adfbe80247f313f3222bac210553ad39fb047015e0320df9` |
| TLSH | `T1F185337241FDAEF18B9110BD8A3225440BA169A76A7FCE8426B53D4D0F85D84C4FFCE2` |
| SSDEEP | `49152:gb6A4yIHF6/mgd38iEWOw2fuVhEs4SlN6J/gNXOJO:LWIHE/mm3uWj2faEVSlKI5OJO` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_090_cbabcbd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbabcbd970670273a35660b265e0b3a99bef319f6a8c4758684cc5377e164d6b"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:40"
  condition:
    hash.sha256(0, filesize) == "cbabcbd970670273a35660b265e0b3a99bef319f6a8c4758684cc5377e164d6b"
}
```

### Sample 91: `b747d11a9283f993`

| Field | Value |
|---|---|
| SHA-256 | `b747d11a9283f993de8012e822cec94e7f0be142f4c12d29a66ea489e39f064c` |
| Family label | `DDoSAgent` |
| File name | `l10` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:38` |
| Reporter | `abuse_ch` |
| Tags | `DDoSAgent, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `724db403e8b49639e651addfcff38b0c` |
| SHA-1 | `6222b6bfdee2e7d6748a6c490bf7cee3b7001d41` |
| SHA-256 | `b747d11a9283f993de8012e822cec94e7f0be142f4c12d29a66ea489e39f064c` |
| SHA3-384 | `5055adfe1da00ed5485be7b013bf14a70bba599d60e932edca1db2374cb6098fb47742f5771fb82a5796f1d937e8d2bf` |
| TLSH | `T1D7661A55ADC22F66C19C037941ED626663913E158AA1032363A4FBFC3E7773CEF5A848` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:qocFZFdq3U1aQfebK2F4XA08UVlbT8JbVUlrGfEg5EX:qJBo3U1aQfXT26RgEX` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_091_b747d11a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b747d11a9283f993de8012e822cec94e7f0be142f4c12d29a66ea489e39f064c"
    family = "DDoSAgent"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:38"
  condition:
    hash.sha256(0, filesize) == "b747d11a9283f993de8012e822cec94e7f0be142f4c12d29a66ea489e39f064c"
}
```

### Sample 92: `3f1aace6f7b0a21e`

| Field | Value |
|---|---|
| SHA-256 | `3f1aace6f7b0a21e6936c103c9d3ad214ee7b12da58f099e4f557de7b48106a4` |
| Family label | `DDoSAgent` |
| File name | `l3` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d89d28a9021359a8cd31dae51badf98` |
| SHA-1 | `f729c02307426a3bb26ba9d41a38d048cd71e8b5` |
| SHA-256 | `3f1aace6f7b0a21e6936c103c9d3ad214ee7b12da58f099e4f557de7b48106a4` |
| SHA3-384 | `28c51a610d1e15a46d4f9c6edb5e681e43e9490f93901bad724bef7dfcd8a1ac3fc0e5a897f007a0908c0836aabfe6e6` |
| TLSH | `T18E8533946486C9FC96DC97644DCB9F614E3C9B8C0DCE7367381A18EC01096CBB6E78E6` |
| SSDEEP | `24576:m07XaRRcY/KqGS3hesmlJdwJsAIfmpZqrQ3IPSR7vfV0E4cDhVlxeHTlBxvX2tWS:nLa42USxOiqe3wwfDDbzeBj/2tkcd` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_092_3f1aace6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f1aace6f7b0a21e6936c103c9d3ad214ee7b12da58f099e4f557de7b48106a4"
    family = "DDoSAgent"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:31"
  condition:
    hash.sha256(0, filesize) == "3f1aace6f7b0a21e6936c103c9d3ad214ee7b12da58f099e4f557de7b48106a4"
}
```

### Sample 93: `8be0da8cbe167507`

| Field | Value |
|---|---|
| SHA-256 | `8be0da8cbe167507c396fe5ec3d7a370ef325a902966e3f1216ad842b94133c9` |
| Family label | `unknown` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d0c475a0c523a0ecbd823eafc0aa8e6` |
| SHA-1 | `b4a8b0d70623b6afe6e7cc990f4f0c5c72d28459` |
| SHA-256 | `8be0da8cbe167507c396fe5ec3d7a370ef325a902966e3f1216ad842b94133c9` |
| SHA3-384 | `5ba9c4e7b0531fdb1e07704f421de7c0dfeb446ffbd254b1b0be9e42497cbb3aafc87532ea4b761e598b59cb5ccc6fd4` |
| TLSH | `T19C853351A329CA4AE0349BE494938F98AFF8D4863F04D0FED59EA31F529F73C8595231` |
| SSDEEP | `49152:p8u8xnGyzb7/BRG0t1ZBm/fMxYhJVSUQNDm:pWGyz/ZrUm+V7QNDm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_8be0da8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8be0da8cbe167507c396fe5ec3d7a370ef325a902966e3f1216ad842b94133c9"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:27"
  condition:
    hash.sha256(0, filesize) == "8be0da8cbe167507c396fe5ec3d7a370ef325a902966e3f1216ad842b94133c9"
}
```

### Sample 94: `d286f2aedf178c01`

| Field | Value |
|---|---|
| SHA-256 | `d286f2aedf178c010a0d78d3eac11335bae3275ccb014eb880bf89f4c05a3e40` |
| Family label | `DDoSAgent` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `230e597f78cb7cb8b5876b436e115452` |
| SHA-1 | `f1c27c26908b7c205bf8b35c24bdec9752ac3328` |
| SHA-256 | `d286f2aedf178c010a0d78d3eac11335bae3275ccb014eb880bf89f4c05a3e40` |
| SHA3-384 | `95710f313cf520e5f07f35c9afab3579ffb1af2380262d19e90ada54106d655aa7ef3bdb51537d78cc4351f88eb17e51` |
| TLSH | `T1CD8533D0FA8AB45EEEE6EF367320D69E7CB294F452C7DB81115218D075444AAE63B330` |
| SSDEEP | `49152:GHVCJDBT0x/ILjUCrPrvqmUHdZ3h96z2NTMAXMAuJRjRpYH1:S8JDqSUY7S3h96zuTp5u3dpI` |

#### Technical Assessment

- The sample is tracked as `DDoSAgent` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DDoSAgent_094_d286f2ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d286f2aedf178c010a0d78d3eac11335bae3275ccb014eb880bf89f4c05a3e40"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:22"
  condition:
    hash.sha256(0, filesize) == "d286f2aedf178c010a0d78d3eac11335bae3275ccb014eb880bf89f4c05a3e40"
}
```

### Sample 95: `60b429f8d1704bf6`

| Field | Value |
|---|---|
| SHA-256 | `60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c` |
| Family label | `unknown` |
| File name | `zk_bridge_mips_9003` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:18` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc11e3abd16cc8796d90422eaed08105` |
| SHA-1 | `e336d2fd29fd37a29eac815ac1749ebee859fee1` |
| SHA-256 | `60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c` |
| SHA3-384 | `1b53b8b786d87ee7d04f622908595a9f65e096828a020b810cca5d9467c48f7d8cc2d0026b7ec1cd252233209951aeb6` |
| TLSH | `T1CB519727EF241E5FC81D193105BF821B67A7D86052D3451F725C9A8F4E636906CC35DC` |
| SSDEEP | `48:xWlR0OBYbv1RhcVHBrDfrEdiM3O8Ecck1GURYjyB/NZysiYfexwdjL5p:0caYbv3hcDIdiM3X9cqGURYjENZysivi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_60b429f8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c"
    family = "unknown"
    file_name = "zk_bridge_mips_9003"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:18"
  condition:
    hash.sha256(0, filesize) == "60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c"
}
```

### Sample 96: `df4ce7d631909e8b`

| Field | Value |
|---|---|
| SHA-256 | `df4ce7d631909e8b242e2238de8ffc35b599b21c5acb8dbd1cf309f2b4a1ddaa` |
| Family label | `unknown` |
| File name | `zk_bridge` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:15` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `985cfb73cca09dcdc2c2f36be83adfbe` |
| SHA-1 | `9c3402cd6a94af7483e8f6c5c834fccc90ad40c8` |
| SHA-256 | `df4ce7d631909e8b242e2238de8ffc35b599b21c5acb8dbd1cf309f2b4a1ddaa` |
| SHA3-384 | `85468a9a156dc9dab555ba6a8f7b751535728fc5a6c6708cf28c53fcd05e0eacc693cdc867c791442b66b0f895dfc977` |
| TLSH | `T1FD51A427AF242E9FC81D093005BF811A6697D87062D3411FB35C868E5F62B915D939EC` |
| SSDEEP | `48:xulR0OBYbv1RhcVXCXMmUffQ/FSM30cj9LYjy5/f7ysiYfeZwdjL5p:AcaYbv3hcRCXmA/FSM3tRLYjsf7ysiva` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_df4ce7d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df4ce7d631909e8b242e2238de8ffc35b599b21c5acb8dbd1cf309f2b4a1ddaa"
    family = "unknown"
    file_name = "zk_bridge"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:15"
  condition:
    hash.sha256(0, filesize) == "df4ce7d631909e8b242e2238de8ffc35b599b21c5acb8dbd1cf309f2b4a1ddaa"
}
```

### Sample 97: `36a00a4448a46548`

| Field | Value |
|---|---|
| SHA-256 | `36a00a4448a4654833284783f21351a317456e6dadd54a9a0dd1b2576ed440e9` |
| Family label | `unknown` |
| File name | `t2` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:12` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1af8766d97a246ad7bc61606de29f306` |
| SHA-1 | `3bb19efd3775da827f25a62f1d13228be7967154` |
| SHA-256 | `36a00a4448a4654833284783f21351a317456e6dadd54a9a0dd1b2576ed440e9` |
| SHA3-384 | `24973562c79d5a4b4efbdd348ae0cfcc390001c660905285e1e96afe9a5dc91a6f4824ba2921b05d13335010b2643e09` |
| TLSH | `T1C0121007E391289CE99D9338656E5696EBFBFC7805616F2E3E641A290E17D001D32B42` |
| SSDEEP | `48:G8SU1ttcRP1vxSvp1Ktz1MyPQmoECVXP8ooaTG:GHUXAtxSv7Kw6QmvKX0ooK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_36a00a44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36a00a4448a4654833284783f21351a317456e6dadd54a9a0dd1b2576ed440e9"
    family = "unknown"
    file_name = "t2"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:12"
  condition:
    hash.sha256(0, filesize) == "36a00a4448a4654833284783f21351a317456e6dadd54a9a0dd1b2576ed440e9"
}
```

### Sample 98: `c854a0d813eb13fa`

| Field | Value |
|---|---|
| SHA-256 | `c854a0d813eb13fa0a15194e73daabdf0c38e281dda503184b74186be5a31c77` |
| Family label | `unknown` |
| File name | `t8` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:10` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7db0ab0fb502d926753aaa20ded791fe` |
| SHA-1 | `0f19ff04b413031a5a6e01854c195279d7c5657b` |
| SHA-256 | `c854a0d813eb13fa0a15194e73daabdf0c38e281dda503184b74186be5a31c77` |
| SHA3-384 | `7ca238ef39f74ec1c6d03f9f7ad7a097e9297ae4cec00fabc37a824263e45853c9b8f2057d6a17565429381311353e18` |
| TLSH | `T120616457E752AFC9C86C5231543B52626FA3F7A569C08F7777FC700A0C8E1981DA2CA8` |
| SSDEEP | `48:30PuIt2NKFkKNhDszA4K0KUBFLbR4JJKxbb04tSCxVmNEiWASU:302It2g1bszAXzUBxb+Jc9bOCPmyiW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_c854a0d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c854a0d813eb13fa0a15194e73daabdf0c38e281dda503184b74186be5a31c77"
    family = "unknown"
    file_name = "t8"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:10"
  condition:
    hash.sha256(0, filesize) == "c854a0d813eb13fa0a15194e73daabdf0c38e281dda503184b74186be5a31c77"
}
```

### Sample 99: `d54cc1e0027fc275`

| Field | Value |
|---|---|
| SHA-256 | `d54cc1e0027fc275dfdb6039b6c8eed65e95b961acb73b98970ee4b7c9bd64cb` |
| Family label | `unknown` |
| File name | `t3` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c09fb7afe6ca7817f66a5164310ee58` |
| SHA-1 | `32c21196d47697e13c199ad567fd4b6f49bc2980` |
| SHA-256 | `d54cc1e0027fc275dfdb6039b6c8eed65e95b961acb73b98970ee4b7c9bd64cb` |
| SHA3-384 | `6d7e2c92cbd245ce8d40912dab8bbd7f65fb79a7c60ea54c21f336c94527b508df74217d01fc677c73aa732e704d14a8` |
| TLSH | `T12151B895ABC20C2BCAA6437B126147407B34E99213F3CB0B074809785F973981EBC6D4` |
| SSDEEP | `48:OUR0T8zlO5zzdF6r0bdyWieFVGdUTVbV8:j0IzId4rGjinQV2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_d54cc1e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d54cc1e0027fc275dfdb6039b6c8eed65e95b961acb73b98970ee4b7c9bd64cb"
    family = "unknown"
    file_name = "t3"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:07"
  condition:
    hash.sha256(0, filesize) == "d54cc1e0027fc275dfdb6039b6c8eed65e95b961acb73b98970ee4b7c9bd64cb"
}
```

### Sample 100: `57938fb4c81f83de`

| Field | Value |
|---|---|
| SHA-256 | `57938fb4c81f83de1f7ba2add30146b5031805a27679bdb38c70c6fca5e10191` |
| Family label | `unknown` |
| File name | `t5` |
| File type | `elf` |
| First seen | `2026-12-08 08:41:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d09e5ce7507df6b4943dd289d4ac991` |
| SHA-1 | `964d70fb10a46d6d677444ae7ab868dd4066030c` |
| SHA-256 | `57938fb4c81f83de1f7ba2add30146b5031805a27679bdb38c70c6fca5e10191` |
| SHA3-384 | `6adc79bbfad8747b232402a5b84f802ab86fe72d2f3d14601e296ecd6ba5ab1ff323d1e7fc9163653cb1b6a717cda1cd` |
| TLSH | `T1B641C659D6D04E26E909467F25D90340633AE5A893FBC71B130880B20E833CA9CF1EA1` |
| SSDEEP | `24:ieJszmwO9pos7vWc9DDX/xvbLEiBx/FJUYLR42N+Z2et+0dlDNlU/3lAdUf/jXFz:ZSmhWyJx/cY+2VeZB3U/V5zpbIM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_57938fb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57938fb4c81f83de1f7ba2add30146b5031805a27679bdb38c70c6fca5e10191"
    family = "unknown"
    file_name = "t5"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:03"
  condition:
    hash.sha256(0, filesize) == "57938fb4c81f83de1f7ba2add30146b5031805a27679bdb38c70c6fca5e10191"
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
 * Generated: 2026-12-08T11:00:11.796269+00:00
 */

rule MalwareBazaar_unknown_001_5db23b70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5db23b704265282d2e48e79301548c18e753173ddbe368b8cad360491bc174e8"
    family = "unknown"
    file_name = "Punjab-Police-Webiste-Migration-Issues-Meeting.pdf.vhdx"
    file_type = "vhdx"
    first_seen = "2026-12-08 10:50:46"
  condition:
    hash.sha256(0, filesize) == "5db23b704265282d2e48e79301548c18e753173ddbe368b8cad360491bc174e8"
}

rule MalwareBazaar_RustyStealer_002_ed1df55b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed1df55bbfb9101b28f8b0e3e3a4bab9ad584fe2e63c75c815d3d2f3307291ca"
    family = "RustyStealer"
    file_name = "Copilot.zip"
    file_type = "zip"
    first_seen = "2026-12-08 10:46:13"
  condition:
    hash.sha256(0, filesize) == "ed1df55bbfb9101b28f8b0e3e3a4bab9ad584fe2e63c75c815d3d2f3307291ca"
}

rule MalwareBazaar_unknown_003_c1e3049d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083"
    family = "unknown"
    file_name = "c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083"
    file_type = "dll"
    first_seen = "2026-12-08 10:43:16"
  condition:
    hash.sha256(0, filesize) == "c1e3049d6cfb855f6d3144040bc3edae73a457a3bf52c3b8b52180d6f8823083"
}

rule MalwareBazaar_RustyStealer_004_f0c6d00a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373"
    family = "RustyStealer"
    file_name = "f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373.exe"
    file_type = "exe"
    first_seen = "2026-12-08 10:41:56"
  condition:
    hash.sha256(0, filesize) == "f0c6d00a2b04e1360819a3bb9d7138a6e3350dcaf4cb3a9abf6575df012e1373"
}

rule MalwareBazaar_unknown_005_dd1a51d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7"
    family = "unknown"
    file_name = "dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7"
    file_type = "exe"
    first_seen = "2026-12-08 10:41:55"
  condition:
    hash.sha256(0, filesize) == "dd1a51d295fe5e64cca55e72317291e82b20bc888f7d1cacc0a87715e3aab5b7"
}

rule MalwareBazaar_unknown_006_ce901328
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e"
    family = "unknown"
    file_name = "ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e"
    file_type = "exe"
    first_seen = "2026-12-08 10:40:30"
  condition:
    hash.sha256(0, filesize) == "ce901328883a137d680bd1c2e78b9a105d9fd50806bed9204229d6666a9ceb4e"
}

rule MalwareBazaar_unknown_007_700ea5fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912"
    family = "unknown"
    file_name = "DefenderUpdate.msi"
    file_type = "msi"
    first_seen = "2026-12-08 10:39:06"
  condition:
    hash.sha256(0, filesize) == "700ea5fe60889281272c453cf14323b16016215653f51292d6d08cb52acd7912"
}

rule MalwareBazaar_Mirai_008_e43ec557
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf"
    family = "Mirai"
    file_name = "spider.x86"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:54"
  condition:
    hash.sha256(0, filesize) == "e43ec557b678021c6d3b1be53a36b4f1b3ac58fef34f0d2eb57dc66e768e96bf"
}

rule MalwareBazaar_Mirai_009_2c5caaa2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865"
    family = "Mirai"
    file_name = "spider.powerpc"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:47"
  condition:
    hash.sha256(0, filesize) == "2c5caaa2429215ebe372d9732220cbd0a3037fc167adf89c8b541903a9b99865"
}

rule MalwareBazaar_Mirai_010_f5bb5c17
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f"
    family = "Mirai"
    file_name = "spider.mipsel"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:40"
  condition:
    hash.sha256(0, filesize) == "f5bb5c17ce9d228c3b30619fcdb14aa42a3c31b91b5010e4b66df1e9cd1a483f"
}

rule MalwareBazaar_Mirai_011_aa19f69b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0"
    family = "Mirai"
    file_name = "spider.mips"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:33"
  condition:
    hash.sha256(0, filesize) == "aa19f69b169c46ec7288cfa60a02164919986fb193f4d624f42421fc5f13bef0"
}

rule MalwareBazaar_Mirai_012_b682f73d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568"
    family = "Mirai"
    file_name = "spider.armv7l"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:26"
  condition:
    hash.sha256(0, filesize) == "b682f73d6e52ba7a8e00b31b936dbcf2743ac47316e580ceeaae82a1d5be8568"
}

rule MalwareBazaar_Mirai_013_d0b993e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118"
    family = "Mirai"
    file_name = "spider.armv6l"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:20"
  condition:
    hash.sha256(0, filesize) == "d0b993e243a17a4d690b80030d37e100f9ccce7cc99addc9d9adb77c34c49118"
}

rule MalwareBazaar_unknown_014_eff20273
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691"
    family = "unknown"
    file_name = "spider.aarch64"
    file_type = "elf"
    first_seen = "2026-12-08 10:37:13"
  condition:
    hash.sha256(0, filesize) == "eff2027356c914bbcbbd052e8c323ec74dd24d776fa147fa7d01ffb62124e691"
}

rule MalwareBazaar_Mirai_015_c8802462
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e"
    family = "Mirai"
    file_name = "c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e"
    file_type = "elf"
    first_seen = "2026-12-08 10:31:51"
  condition:
    hash.sha256(0, filesize) == "c8802462ca239181c00bda6ac76c4c78b3eb3f49b720347d7e4cb8592114454e"
}

rule MalwareBazaar_MopsStealer_016_05a9dffc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7"
    family = "MopsStealer"
    file_name = "App.exe"
    file_type = "exe"
    first_seen = "2026-12-08 10:18:52"
  condition:
    hash.sha256(0, filesize) == "05a9dffc4564d47d36278b4a28826ebc58529d2c5a043b32839348b9f87965a7"
}

rule MalwareBazaar_unknown_017_5ca26873
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ca26873e8f4374612b8947ec3dd8ad8bb75255715497bfd3afa1291eac3caab"
    family = "unknown"
    file_name = "AtlcanCraft-da077d59e3be8560.jar"
    file_type = "jar"
    first_seen = "2026-12-08 10:15:06"
  condition:
    hash.sha256(0, filesize) == "5ca26873e8f4374612b8947ec3dd8ad8bb75255715497bfd3afa1291eac3caab"
}

rule MalwareBazaar_Arechclient2_018_6e1de653
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e1de653c259d693724a4d8c9289c5508bb642abe17991083420fae8f80e3742"
    family = "Arechclient2"
    file_name = "9245e3a.msi"
    file_type = "msi"
    first_seen = "2026-12-08 10:13:39"
  condition:
    hash.sha256(0, filesize) == "6e1de653c259d693724a4d8c9289c5508bb642abe17991083420fae8f80e3742"
}

rule MalwareBazaar_unknown_019_6773e179
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9"
    family = "unknown"
    file_name = "6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9"
    file_type = "elf"
    first_seen = "2026-12-08 10:12:51"
  condition:
    hash.sha256(0, filesize) == "6773e17988334d0dbaf7f5ef7b951feb1e3e366c12f72856a0c524908851fae9"
}

rule MalwareBazaar_unknown_020_62431967
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62431967931bee0baf94c5f0a42a25c41f719f99c803be39f53cf8d139e512cb"
    family = "unknown"
    file_name = "EdgeUpdate.exe"
    file_type = "exe"
    first_seen = "2026-12-08 10:11:51"
  condition:
    hash.sha256(0, filesize) == "62431967931bee0baf94c5f0a42a25c41f719f99c803be39f53cf8d139e512cb"
}

rule MalwareBazaar_unknown_021_f1873afb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1873afbef76d57a57155f8ff46cd04849c51295a15963e05cd1da957ef965ee"
    family = "unknown"
    file_name = "harbor8764.msi"
    file_type = "msi"
    first_seen = "2026-12-08 10:05:46"
  condition:
    hash.sha256(0, filesize) == "f1873afbef76d57a57155f8ff46cd04849c51295a15963e05cd1da957ef965ee"
}

rule MalwareBazaar_unknown_022_8e2b2383
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82"
    family = "unknown"
    file_name = "client.exe"
    file_type = "exe"
    first_seen = "2026-12-08 09:55:02"
  condition:
    hash.sha256(0, filesize) == "8e2b2383317476019795cb48f6435dd24bdb2854344939042e286c457386dd82"
}

rule MalwareBazaar_unknown_023_027af047
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50"
    family = "unknown"
    file_name = "027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50"
    file_type = "exe"
    first_seen = "2026-12-08 09:50:51"
  condition:
    hash.sha256(0, filesize) == "027af0477f34e183032c0c247ea777385c71f304e9630d43812495ca100fed50"
}

rule MalwareBazaar_Mirai_024_9a103846
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a10384621566654b66485c97a68775ba9e08bc4c86460e3f7821630f4ca4925"
    family = "Mirai"
    file_name = "newarm"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:33"
  condition:
    hash.sha256(0, filesize) == "9a10384621566654b66485c97a68775ba9e08bc4c86460e3f7821630f4ca4925"
}

rule MalwareBazaar_Mirai_025_24cc30f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24cc30f661180b7f2384e7ba30981659b5bf62ba78df62f4a4e52ada2649f8e0"
    family = "Mirai"
    file_name = "newmips"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:30"
  condition:
    hash.sha256(0, filesize) == "24cc30f661180b7f2384e7ba30981659b5bf62ba78df62f4a4e52ada2649f8e0"
}

rule MalwareBazaar_Mirai_026_eccea3f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eccea3f2231034fd0940b339b86814dff877396ce39a7ee85d9ce92c978f6975"
    family = "Mirai"
    file_name = "newppc"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:28"
  condition:
    hash.sha256(0, filesize) == "eccea3f2231034fd0940b339b86814dff877396ce39a7ee85d9ce92c978f6975"
}

rule MalwareBazaar_Mirai_027_8266f2f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8266f2f2384933e985dc9f2c73f531a46ae63450ca985f8028eed3a94bc4ef71"
    family = "Mirai"
    file_name = "newm68k"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:25"
  condition:
    hash.sha256(0, filesize) == "8266f2f2384933e985dc9f2c73f531a46ae63450ca985f8028eed3a94bc4ef71"
}

rule MalwareBazaar_Mirai_028_c94e527a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c94e527abdad21d2f0dfd44e49c068b4673f293de1b93c15201229e443df1e5e"
    family = "Mirai"
    file_name = "newarm7"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:22"
  condition:
    hash.sha256(0, filesize) == "c94e527abdad21d2f0dfd44e49c068b4673f293de1b93c15201229e443df1e5e"
}

rule MalwareBazaar_Mirai_029_c7ea9b8e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7ea9b8e9abb5e0e2b4b344a45bb2b6e639bae0c1e4e28f58341287f73d354ec"
    family = "Mirai"
    file_name = "newarm5"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:20"
  condition:
    hash.sha256(0, filesize) == "c7ea9b8e9abb5e0e2b4b344a45bb2b6e639bae0c1e4e28f58341287f73d354ec"
}

rule MalwareBazaar_Mirai_030_eb12d9b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb12d9b1f8e7050f4559870ff0ba25c37856bbb67c63d3ca2e74f1ba768e8361"
    family = "Mirai"
    file_name = "newx86"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:17"
  condition:
    hash.sha256(0, filesize) == "eb12d9b1f8e7050f4559870ff0ba25c37856bbb67c63d3ca2e74f1ba768e8361"
}

rule MalwareBazaar_Mirai_031_90ccf545
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90ccf545cdf662647e09ee6245488c5fea9e576a0eed6fed7cd60322cf79d126"
    family = "Mirai"
    file_name = "newspc"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:15"
  condition:
    hash.sha256(0, filesize) == "90ccf545cdf662647e09ee6245488c5fea9e576a0eed6fed7cd60322cf79d126"
}

rule MalwareBazaar_Mirai_032_408ab5fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "408ab5fb6a02e6313c191003fd7ea01c25ec885598983bfc68f735b87185f714"
    family = "Mirai"
    file_name = "newarm6"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:12"
  condition:
    hash.sha256(0, filesize) == "408ab5fb6a02e6313c191003fd7ea01c25ec885598983bfc68f735b87185f714"
}

rule MalwareBazaar_Mirai_033_557bdabd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "557bdabd634642f8466a9e0c3cac30bdc708176a3e546f5cd809c76453ddbbe2"
    family = "Mirai"
    file_name = "newx64"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:10"
  condition:
    hash.sha256(0, filesize) == "557bdabd634642f8466a9e0c3cac30bdc708176a3e546f5cd809c76453ddbbe2"
}

rule MalwareBazaar_Mirai_034_506aebf6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "506aebf629bcfab5417b20848cb83b5361a6872cc1e7d56abfdcc11206feb32d"
    family = "Mirai"
    file_name = "newmpsl"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:07"
  condition:
    hash.sha256(0, filesize) == "506aebf629bcfab5417b20848cb83b5361a6872cc1e7d56abfdcc11206feb32d"
}

rule MalwareBazaar_Mirai_035_6348370f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6348370f4320196bb3462331f2906eeab0cec313026b3545477c234c512843d0"
    family = "Mirai"
    file_name = "newsh4"
    file_type = "elf"
    first_seen = "2026-12-08 09:22:05"
  condition:
    hash.sha256(0, filesize) == "6348370f4320196bb3462331f2906eeab0cec313026b3545477c234c512843d0"
}

rule MalwareBazaar_unknown_036_85724768
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "857247689bd408a0297ae96736eea0b0bad67df2b3f29714d730498911ea229c"
    family = "unknown"
    file_name = "bot.armv5te"
    file_type = "elf"
    first_seen = "2026-12-08 09:04:07"
  condition:
    hash.sha256(0, filesize) == "857247689bd408a0297ae96736eea0b0bad67df2b3f29714d730498911ea229c"
}

rule MalwareBazaar_unknown_037_a723c328
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a723c328725d527633101919b43e765bcf19e307a31f9cc8588278ae9ec14e29"
    family = "unknown"
    file_name = "bot.armv6"
    file_type = "elf"
    first_seen = "2026-12-08 09:04:05"
  condition:
    hash.sha256(0, filesize) == "a723c328725d527633101919b43e765bcf19e307a31f9cc8588278ae9ec14e29"
}

rule MalwareBazaar_Mirai_038_9572532d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9572532dca56d77f81db0d1b2f36a9e93765bd0b1241d6a5d6c962e114ba0f75"
    family = "Mirai"
    file_name = "Space.arm"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:42"
  condition:
    hash.sha256(0, filesize) == "9572532dca56d77f81db0d1b2f36a9e93765bd0b1241d6a5d6c962e114ba0f75"
}

rule MalwareBazaar_Mirai_039_9c16138f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c16138f1aa059376d2c56e9cb8a6c2f9147bb8b117989b336470531e7e09a14"
    family = "Mirai"
    file_name = "Space.arm7"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:38"
  condition:
    hash.sha256(0, filesize) == "9c16138f1aa059376d2c56e9cb8a6c2f9147bb8b117989b336470531e7e09a14"
}

rule MalwareBazaar_Mirai_040_78e776d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78e776d3a5ecb6618f709fead9dc2b05b1ef1f5e5bc6391f8a63310f00929c0f"
    family = "Mirai"
    file_name = "Space.ppc"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:35"
  condition:
    hash.sha256(0, filesize) == "78e776d3a5ecb6618f709fead9dc2b05b1ef1f5e5bc6391f8a63310f00929c0f"
}

rule MalwareBazaar_Mirai_041_d4367eba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4367eba86f2e448993d5d5aec2cf363f430b83e24843323293d5248106411b4"
    family = "Mirai"
    file_name = "Space.mpsl"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:32"
  condition:
    hash.sha256(0, filesize) == "d4367eba86f2e448993d5d5aec2cf363f430b83e24843323293d5248106411b4"
}

rule MalwareBazaar_Mirai_042_53e67bbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "53e67bbe5123eccf531cbb0fdffaf873c6c1da8ec0ab4a24d567a977d89b5d1f"
    family = "Mirai"
    file_name = "Space.arm6"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:28"
  condition:
    hash.sha256(0, filesize) == "53e67bbe5123eccf531cbb0fdffaf873c6c1da8ec0ab4a24d567a977d89b5d1f"
}

rule MalwareBazaar_Mirai_043_a5e064b1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5e064b14035e795d39e4017e4e3082b41e635630cca8101141930a304207ba0"
    family = "Mirai"
    file_name = "Space.arm5"
    file_type = "elf"
    first_seen = "2026-12-08 09:02:25"
  condition:
    hash.sha256(0, filesize) == "a5e064b14035e795d39e4017e4e3082b41e635630cca8101141930a304207ba0"
}

rule MalwareBazaar_Mirai_044_fe6df38d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fe6df38d30ee005847c8e85c21a38074184fd25f133c1c4d371dc43203678cb0"
    family = "Mirai"
    file_name = "Space.arm"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:58"
  condition:
    hash.sha256(0, filesize) == "fe6df38d30ee005847c8e85c21a38074184fd25f133c1c4d371dc43203678cb0"
}

rule MalwareBazaar_Mirai_045_8708f47b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8708f47b71b405cce09c5e4fe1f781f7f95b9cee12baecf121f8354ca51a15c9"
    family = "Mirai"
    file_name = "Space.spc"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:56"
  condition:
    hash.sha256(0, filesize) == "8708f47b71b405cce09c5e4fe1f781f7f95b9cee12baecf121f8354ca51a15c9"
}

rule MalwareBazaar_Mirai_046_d64f4639
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d64f4639079f66916f921ad7503f90563cefa49a5ff592c33fe6fa0b92a2ca1f"
    family = "Mirai"
    file_name = "Space.arm7"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:54"
  condition:
    hash.sha256(0, filesize) == "d64f4639079f66916f921ad7503f90563cefa49a5ff592c33fe6fa0b92a2ca1f"
}

rule MalwareBazaar_Mirai_047_79a80c3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79a80c3a69c614817366c2af24302495664c11b3928430a2d52cf0decdc1cb15"
    family = "Mirai"
    file_name = "Space.ppc"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:54"
  condition:
    hash.sha256(0, filesize) == "79a80c3a69c614817366c2af24302495664c11b3928430a2d52cf0decdc1cb15"
}

rule MalwareBazaar_Mirai_048_2097801b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2097801bc63239b151d2128d82c54c5d5715fe63d0d788af7aec077174d4c24a"
    family = "Mirai"
    file_name = "Space.mpsl"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:54"
  condition:
    hash.sha256(0, filesize) == "2097801bc63239b151d2128d82c54c5d5715fe63d0d788af7aec077174d4c24a"
}

rule MalwareBazaar_Mirai_049_4bc78e14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4bc78e14e50b237d713a3354e7c1dfdee1101ca868d371bfb8672c0479ee2927"
    family = "Mirai"
    file_name = "Space.arm6"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:49"
  condition:
    hash.sha256(0, filesize) == "4bc78e14e50b237d713a3354e7c1dfdee1101ca868d371bfb8672c0479ee2927"
}

rule MalwareBazaar_Mirai_050_016f5d20
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "016f5d2015702a01fb3fb151587a891cc0afe1c8258d4181c26af5834e3df0f6"
    family = "Mirai"
    file_name = "Space.arm5"
    file_type = "elf"
    first_seen = "2026-12-08 09:01:49"
  condition:
    hash.sha256(0, filesize) == "016f5d2015702a01fb3fb151587a891cc0afe1c8258d4181c26af5834e3df0f6"
}

rule MalwareBazaar_Mirai_051_dcd59c3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcd59c3e2d1564d70c2bf7f9aa0fb7a0ee5c4c97a4ad79cfd83901e27b7f1e1c"
    family = "Mirai"
    file_name = "Space.mips"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:34"
  condition:
    hash.sha256(0, filesize) == "dcd59c3e2d1564d70c2bf7f9aa0fb7a0ee5c4c97a4ad79cfd83901e27b7f1e1c"
}

rule MalwareBazaar_Mirai_052_1db2db50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e"
    family = "Mirai"
    file_name = "Space.m68k"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:14"
  condition:
    hash.sha256(0, filesize) == "1db2db50b61b7b5c00ebb32c5f2e4e45c11101840de08807d184baab8b01cb9e"
}

rule MalwareBazaar_Mirai_053_1ce3f697
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d"
    family = "Mirai"
    file_name = "Space.sh4"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:10"
  condition:
    hash.sha256(0, filesize) == "1ce3f697aafa4ecc80b2405b078b5df1dc12a40e1a6cff6d63c85f375a396c7d"
}

rule MalwareBazaar_Mirai_054_a85c78a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a85c78a87372def7781a3bfcc5fbeeb2295eda6083cf1d17a8a6604d4b142fe1"
    family = "Mirai"
    file_name = "Space.arc"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:08"
  condition:
    hash.sha256(0, filesize) == "a85c78a87372def7781a3bfcc5fbeeb2295eda6083cf1d17a8a6604d4b142fe1"
}

rule MalwareBazaar_Mirai_055_ba29117b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba29117b23832d7f8e82f4951d28385de849be29d528539faa72d2a35af7aa5e"
    family = "Mirai"
    file_name = "Space.mips"
    file_type = "elf"
    first_seen = "2026-12-08 09:00:05"
  condition:
    hash.sha256(0, filesize) == "ba29117b23832d7f8e82f4951d28385de849be29d528539faa72d2a35af7aa5e"
}

rule MalwareBazaar_unknown_056_5d00f9c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d00f9c76faa20c81f769de2e5e98c2aa5ae95500e5a6f92f2d5a1971fc4315d"
    family = "unknown"
    file_name = "Crymson-57-mirror-1203.apk"
    file_type = "apk"
    first_seen = "2026-12-08 08:57:34"
  condition:
    hash.sha256(0, filesize) == "5d00f9c76faa20c81f769de2e5e98c2aa5ae95500e5a6f92f2d5a1971fc4315d"
}

rule MalwareBazaar_unknown_057_0fa3efb9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7"
    family = "unknown"
    file_name = "0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7"
    file_type = "exe"
    first_seen = "2026-12-08 08:51:48"
  condition:
    hash.sha256(0, filesize) == "0fa3efb9096cbaa330a1d46b246f779149f75bea9a18e54da84bd09f1b6a63e7"
}

rule MalwareBazaar_RustyStealer_058_e3611318
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2"
    family = "RustyStealer"
    file_name = "e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2"
    file_type = "exe"
    first_seen = "2026-12-08 08:51:08"
  condition:
    hash.sha256(0, filesize) == "e3611318ef3f5af56c46be4c660cb4fd168cd8078aaa9ae0aa145ef3b38383e2"
}

rule MalwareBazaar_Prometei_059_5d40d152
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d40d15275cd246b3869bb4f65dae887302c27cb78c038602c4410d9c9e93cd6"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-08 08:51:04"
  condition:
    hash.sha256(0, filesize) == "5d40d15275cd246b3869bb4f65dae887302c27cb78c038602c4410d9c9e93cd6"
}

rule MalwareBazaar_unknown_060_12b16afe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad"
    family = "unknown"
    file_name = "12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad"
    file_type = "elf"
    first_seen = "2026-12-08 08:49:53"
  condition:
    hash.sha256(0, filesize) == "12b16afe0ea2d10b81c1d2b343fd175c82a22102bf03b3a57951458d514c98ad"
}

rule MalwareBazaar_unknown_061_d92d0a4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63"
    family = "unknown"
    file_name = "d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63"
    file_type = "elf"
    first_seen = "2026-12-08 08:48:51"
  condition:
    hash.sha256(0, filesize) == "d92d0a4fd6da5c65a6327d2ffde5316defbf66dccf3be688c6d9afef5c7e5e63"
}

rule MalwareBazaar_unknown_062_78e992c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78e992c4249754792d54dd352953812e3d70d1b58fc1540bf9f75ce6495e78a3"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-08 08:43:14"
  condition:
    hash.sha256(0, filesize) == "78e992c4249754792d54dd352953812e3d70d1b58fc1540bf9f75ce6495e78a3"
}

rule MalwareBazaar_unknown_063_069b7477
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "069b74775f5b50256a508bbbf5e7cdda2b507f88b02afedba0ac316317dd83ad"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-08 08:43:02"
  condition:
    hash.sha256(0, filesize) == "069b74775f5b50256a508bbbf5e7cdda2b507f88b02afedba0ac316317dd83ad"
}

rule MalwareBazaar_DDoSAgent_064_39b01820
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39b018204cf874b2bd2b101f40e927b279ce06b54ec37e353245ae3dd5fd4edc"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:57"
  condition:
    hash.sha256(0, filesize) == "39b018204cf874b2bd2b101f40e927b279ce06b54ec37e353245ae3dd5fd4edc"
}

rule MalwareBazaar_DDoSAgent_065_a9f2d1e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9f2d1e1672c1cb527d74f21857aec2b639d0616fcf724927fcdb21b8efb9cd2"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:52"
  condition:
    hash.sha256(0, filesize) == "a9f2d1e1672c1cb527d74f21857aec2b639d0616fcf724927fcdb21b8efb9cd2"
}

rule MalwareBazaar_DDoSAgent_066_8c62cb62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c62cb625045b351ac3d87cb8910f896c54066d8eee4c9921730f6f4f501283f"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:47"
  condition:
    hash.sha256(0, filesize) == "8c62cb625045b351ac3d87cb8910f896c54066d8eee4c9921730f6f4f501283f"
}

rule MalwareBazaar_DDoSAgent_067_b2977178
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b297717847e35dd31f14cef9c761cf44e11d1e250a9acb9424666496cee239fc"
    family = "DDoSAgent"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:42"
  condition:
    hash.sha256(0, filesize) == "b297717847e35dd31f14cef9c761cf44e11d1e250a9acb9424666496cee239fc"
}

rule MalwareBazaar_CoinMiner_068_40cb0017
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40cb00179e887b2283b936b100bfab0f24265c0e8e6527ce7ad8b5001d886325"
    family = "CoinMiner"
    file_name = "deploy.sh"
    file_type = "sh"
    first_seen = "2026-12-08 08:42:40"
  condition:
    hash.sha256(0, filesize) == "40cb00179e887b2283b936b100bfab0f24265c0e8e6527ce7ad8b5001d886325"
}

rule MalwareBazaar_CoinMiner_069_273d5198
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "273d519897e3e2802f43811ad526b41dcf4f7cf1b6af5c7d9ce40491f5ef9feb"
    family = "CoinMiner"
    file_name = "ce.sh"
    file_type = "sh"
    first_seen = "2026-12-08 08:42:37"
  condition:
    hash.sha256(0, filesize) == "273d519897e3e2802f43811ad526b41dcf4f7cf1b6af5c7d9ce40491f5ef9feb"
}

rule MalwareBazaar_unknown_070_01305421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0130542166a0879b4a6e2d9b535a6452db51cf4ac7389a2849a96b73c5841e93"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:37"
  condition:
    hash.sha256(0, filesize) == "0130542166a0879b4a6e2d9b535a6452db51cf4ac7389a2849a96b73c5841e93"
}

rule MalwareBazaar_CoinMiner_071_a62bebb3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a62bebb3491a77a3b64e722c3cf283488ff28ceb22b6e8276c8ed9fe963032f6"
    family = "CoinMiner"
    file_name = "x.sh"
    file_type = "sh"
    first_seen = "2026-12-08 08:42:35"
  condition:
    hash.sha256(0, filesize) == "a62bebb3491a77a3b64e722c3cf283488ff28ceb22b6e8276c8ed9fe963032f6"
}

rule MalwareBazaar_DDoSAgent_072_ee7e5497
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee7e54971d6130b3bb3a15fd68688f9b51a05a935ceada8b0a25680fa6b1f94d"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:32"
  condition:
    hash.sha256(0, filesize) == "ee7e54971d6130b3bb3a15fd68688f9b51a05a935ceada8b0a25680fa6b1f94d"
}

rule MalwareBazaar_unknown_073_2494eb03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2494eb03c7c0fb543f149e6f53f40f918ebddf9457a527c6cf2bed520e2ccd19"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:32"
  condition:
    hash.sha256(0, filesize) == "2494eb03c7c0fb543f149e6f53f40f918ebddf9457a527c6cf2bed520e2ccd19"
}

rule MalwareBazaar_DDoSAgent_074_57ca9302
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57ca930213bcc7ea3329c40972ae7f63dc0ee0e2f0ccd0a38fd7a30e8763eb9f"
    family = "DDoSAgent"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:29"
  condition:
    hash.sha256(0, filesize) == "57ca930213bcc7ea3329c40972ae7f63dc0ee0e2f0ccd0a38fd7a30e8763eb9f"
}

rule MalwareBazaar_unknown_075_beb7d836
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "beb7d8369801ba84664ee1324a5389dd870f981258ef2ced385553411696229f"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:25"
  condition:
    hash.sha256(0, filesize) == "beb7d8369801ba84664ee1324a5389dd870f981258ef2ced385553411696229f"
}

rule MalwareBazaar_unknown_076_097e7262
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "097e726224d1f09f22739bef69980776b3d4d0c014908f5b2c6b90b03906b635"
    family = "unknown"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:22"
  condition:
    hash.sha256(0, filesize) == "097e726224d1f09f22739bef69980776b3d4d0c014908f5b2c6b90b03906b635"
}

rule MalwareBazaar_DDoSAgent_077_9003fe8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9003fe8f94cbf329697d20ff4bd9e2d89c3287e692e35da212d347f6b7cd8b2e"
    family = "DDoSAgent"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:19"
  condition:
    hash.sha256(0, filesize) == "9003fe8f94cbf329697d20ff4bd9e2d89c3287e692e35da212d347f6b7cd8b2e"
}

rule MalwareBazaar_unknown_078_361309f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "361309f2c64ef90da761d84366131b2d3baefceafd83657242a12c516337d80d"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:15"
  condition:
    hash.sha256(0, filesize) == "361309f2c64ef90da761d84366131b2d3baefceafd83657242a12c516337d80d"
}

rule MalwareBazaar_DDoSAgent_079_28767bb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28767bb6f656a61589b5f64431d9eff443e0f5454d904a010655b87d0b48945c"
    family = "DDoSAgent"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:12"
  condition:
    hash.sha256(0, filesize) == "28767bb6f656a61589b5f64431d9eff443e0f5454d904a010655b87d0b48945c"
}

rule MalwareBazaar_unknown_080_82edd127
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82edd127a41d11c216ac2058b4accde1229c14550b0cebe54d04299fc23c4a21"
    family = "unknown"
    file_name = "l5"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:09"
  condition:
    hash.sha256(0, filesize) == "82edd127a41d11c216ac2058b4accde1229c14550b0cebe54d04299fc23c4a21"
}

rule MalwareBazaar_unknown_081_4c6f1e66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c6f1e661710e7b99b393aa49439d17b457f9c60f3894143c992a1a7e66409c1"
    family = "unknown"
    file_name = "l1"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:06"
  condition:
    hash.sha256(0, filesize) == "4c6f1e661710e7b99b393aa49439d17b457f9c60f3894143c992a1a7e66409c1"
}

rule MalwareBazaar_unknown_082_b29bfc31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b29bfc31961976ccc89d72e161abdba904c71c7eaf5e6bc6db5e05090e08ae47"
    family = "unknown"
    file_name = "zk_bridge_mips_tcp_9004"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:03"
  condition:
    hash.sha256(0, filesize) == "b29bfc31961976ccc89d72e161abdba904c71c7eaf5e6bc6db5e05090e08ae47"
}

rule MalwareBazaar_unknown_083_131baaaf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "131baaafef9e8d7300136933f3e34bce60419ffcea67a7ff585b41954c5555f4"
    family = "unknown"
    file_name = "t7"
    file_type = "elf"
    first_seen = "2026-12-08 08:42:01"
  condition:
    hash.sha256(0, filesize) == "131baaafef9e8d7300136933f3e34bce60419ffcea67a7ff585b41954c5555f4"
}

rule MalwareBazaar_unknown_084_963deaac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "963deaacfb27be539c080df2f7f6b131e9da02e202f60997c7e211754659e6e5"
    family = "unknown"
    file_name = "zk_bridge_arm_9005"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:58"
  condition:
    hash.sha256(0, filesize) == "963deaacfb27be539c080df2f7f6b131e9da02e202f60997c7e211754659e6e5"
}

rule MalwareBazaar_DDoSAgent_085_5b26e3ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b26e3edc851c554fa31f1ad3e2f4ad536404d97790bb22daf8cacec797e0cce"
    family = "DDoSAgent"
    file_name = "l2"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:56"
  condition:
    hash.sha256(0, filesize) == "5b26e3edc851c554fa31f1ad3e2f4ad536404d97790bb22daf8cacec797e0cce"
}

rule MalwareBazaar_DDoSAgent_086_1a8422a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a8422a28051d902c4d3e9d237cd85a4c5773f46de6b392209f8504c863c0c12"
    family = "DDoSAgent"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:53"
  condition:
    hash.sha256(0, filesize) == "1a8422a28051d902c4d3e9d237cd85a4c5773f46de6b392209f8504c863c0c12"
}

rule MalwareBazaar_Mirai_087_f11317a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f11317a1f9c769b4948dd25271557692ad8c3925029dd9f2c4c5176d6bb3104e"
    family = "Mirai"
    file_name = "main_arm6"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:50"
  condition:
    hash.sha256(0, filesize) == "f11317a1f9c769b4948dd25271557692ad8c3925029dd9f2c4c5176d6bb3104e"
}

rule MalwareBazaar_unknown_088_30f92ebf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30f92ebfd323dd2da39a18b50524c91cf7d35c6c4318c9687f99eda18e653a9b"
    family = "unknown"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:47"
  condition:
    hash.sha256(0, filesize) == "30f92ebfd323dd2da39a18b50524c91cf7d35c6c4318c9687f99eda18e653a9b"
}

rule MalwareBazaar_DDoSAgent_089_0d61d750
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d61d750b50b3019f82f3ed739e0905c47c8b608bfa3c07d28b50a34e7568b63"
    family = "DDoSAgent"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:44"
  condition:
    hash.sha256(0, filesize) == "0d61d750b50b3019f82f3ed739e0905c47c8b608bfa3c07d28b50a34e7568b63"
}

rule MalwareBazaar_DDoSAgent_090_cbabcbd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbabcbd970670273a35660b265e0b3a99bef319f6a8c4758684cc5377e164d6b"
    family = "DDoSAgent"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:40"
  condition:
    hash.sha256(0, filesize) == "cbabcbd970670273a35660b265e0b3a99bef319f6a8c4758684cc5377e164d6b"
}

rule MalwareBazaar_DDoSAgent_091_b747d11a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b747d11a9283f993de8012e822cec94e7f0be142f4c12d29a66ea489e39f064c"
    family = "DDoSAgent"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:38"
  condition:
    hash.sha256(0, filesize) == "b747d11a9283f993de8012e822cec94e7f0be142f4c12d29a66ea489e39f064c"
}

rule MalwareBazaar_DDoSAgent_092_3f1aace6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f1aace6f7b0a21e6936c103c9d3ad214ee7b12da58f099e4f557de7b48106a4"
    family = "DDoSAgent"
    file_name = "l3"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:31"
  condition:
    hash.sha256(0, filesize) == "3f1aace6f7b0a21e6936c103c9d3ad214ee7b12da58f099e4f557de7b48106a4"
}

rule MalwareBazaar_unknown_093_8be0da8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8be0da8cbe167507c396fe5ec3d7a370ef325a902966e3f1216ad842b94133c9"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:27"
  condition:
    hash.sha256(0, filesize) == "8be0da8cbe167507c396fe5ec3d7a370ef325a902966e3f1216ad842b94133c9"
}

rule MalwareBazaar_DDoSAgent_094_d286f2ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d286f2aedf178c010a0d78d3eac11335bae3275ccb014eb880bf89f4c05a3e40"
    family = "DDoSAgent"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:22"
  condition:
    hash.sha256(0, filesize) == "d286f2aedf178c010a0d78d3eac11335bae3275ccb014eb880bf89f4c05a3e40"
}

rule MalwareBazaar_unknown_095_60b429f8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c"
    family = "unknown"
    file_name = "zk_bridge_mips_9003"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:18"
  condition:
    hash.sha256(0, filesize) == "60b429f8d1704bf6599cee1f930dd80976f468a74a98141eac7b20b965853a6c"
}

rule MalwareBazaar_unknown_096_df4ce7d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "df4ce7d631909e8b242e2238de8ffc35b599b21c5acb8dbd1cf309f2b4a1ddaa"
    family = "unknown"
    file_name = "zk_bridge"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:15"
  condition:
    hash.sha256(0, filesize) == "df4ce7d631909e8b242e2238de8ffc35b599b21c5acb8dbd1cf309f2b4a1ddaa"
}

rule MalwareBazaar_unknown_097_36a00a44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36a00a4448a4654833284783f21351a317456e6dadd54a9a0dd1b2576ed440e9"
    family = "unknown"
    file_name = "t2"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:12"
  condition:
    hash.sha256(0, filesize) == "36a00a4448a4654833284783f21351a317456e6dadd54a9a0dd1b2576ed440e9"
}

rule MalwareBazaar_unknown_098_c854a0d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c854a0d813eb13fa0a15194e73daabdf0c38e281dda503184b74186be5a31c77"
    family = "unknown"
    file_name = "t8"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:10"
  condition:
    hash.sha256(0, filesize) == "c854a0d813eb13fa0a15194e73daabdf0c38e281dda503184b74186be5a31c77"
}

rule MalwareBazaar_unknown_099_d54cc1e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d54cc1e0027fc275dfdb6039b6c8eed65e95b961acb73b98970ee4b7c9bd64cb"
    family = "unknown"
    file_name = "t3"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:07"
  condition:
    hash.sha256(0, filesize) == "d54cc1e0027fc275dfdb6039b6c8eed65e95b961acb73b98970ee4b7c9bd64cb"
}

rule MalwareBazaar_unknown_100_57938fb4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57938fb4c81f83de1f7ba2add30146b5031805a27679bdb38c70c6fca5e10191"
    family = "unknown"
    file_name = "t5"
    file_type = "elf"
    first_seen = "2026-12-08 08:41:03"
  condition:
    hash.sha256(0, filesize) == "57938fb4c81f83de1f7ba2add30146b5031805a27679bdb38c70c6fca5e10191"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
