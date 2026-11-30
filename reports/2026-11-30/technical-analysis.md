# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-11-30

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 671 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 671 |
| Unique family labels | 15 |
| Unique file types | 10 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 38 |
| Mirai | 17 |
| Snowlight | 16 |
| Prometei | 12 |
| RemcosRAT | 4 |
| AMOS | 3 |
| SalatStealer | 2 |
| XWorm | 1 |
| CoinMiner | 1 |
| WARDENStealer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 60 |
| exe | 16 |
| macho | 7 |
| sh | 4 |
| apk | 4 |
| vbs | 3 |
| js | 2 |
| jar | 2 |
| xlsx | 1 |
| bat | 1 |

## Per-Sample Analysis

### Sample 1: `40cab1add62fad73`

| Field | Value |
|---|---|
| SHA-256 | `40cab1add62fad730ae58ca483801b5b6117b95474422b2b050be5e34964402f` |
| Family label | `unknown` |
| File name | `ALGHANDIXNewXOrderXInquiry.xlam` |
| File type | `xlsx` |
| First seen | `2026-11-30 08:27:34` |
| Reporter | `lowmal3` |
| Tags | `CVE-2017-11882, xlsx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a92bb05e92fa2c5425f7503d6380ad8` |
| SHA-1 | `b0d815afabc679dc8a8cd9f22c2a8297fa36191b` |
| SHA-256 | `40cab1add62fad730ae58ca483801b5b6117b95474422b2b050be5e34964402f` |
| SHA3-384 | `8c8c6ca401fd19202d98778556bbac8d0b3ab822e40ca235c72adb98f15281fe2223617532f191d9f5c4c86dd6054931` |
| TLSH | `T13CD4239DEC5F1497D37A807E7578C92CE837A40E246C12633C8B6BBB686CB1245738B5` |
| SSDEEP | `12288:S/1K2gJb1HI250/lF4sjcU6TUbEbHkb8nVWkgjr:Ss/5HI250/lCRUvIbs8nwk8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `xlsx`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_40cab1ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40cab1add62fad730ae58ca483801b5b6117b95474422b2b050be5e34964402f"
    family = "unknown"
    file_name = "ALGHANDIXNewXOrderXInquiry.xlam"
    file_type = "xlsx"
    first_seen = "2026-11-30 08:27:34"
  condition:
    hash.sha256(0, filesize) == "40cab1add62fad730ae58ca483801b5b6117b95474422b2b050be5e34964402f"
}
```

### Sample 2: `bb8454cbbe13a2b7`

| Field | Value |
|---|---|
| SHA-256 | `bb8454cbbe13a2b7d0488ed81d812891e23e6277fba7ee0dbb3687407af55774` |
| Family label | `unknown` |
| File name | `IMAGES-REQUESTFORQUOTAIONRO-C-2729928275.28277279212828228276RFQ730038262CLOSINGDATE04-12-2026.img..exe` |
| File type | `exe` |
| First seen | `2026-11-30 08:20:10` |
| Reporter | `ni_fi_70` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0386c74bbc0c5f7e79b04b74e584da3c` |
| SHA-1 | `b71a9a677c7f017778e5d1ee1cbb3fa4f644e4f2` |
| SHA-256 | `bb8454cbbe13a2b7d0488ed81d812891e23e6277fba7ee0dbb3687407af55774` |
| SHA3-384 | `7361c94e87f195cfd8ba17b733480368a3c68be7c1f4f803684b33c6154f40ef5bb88a6eac9211e90f1109b6b3dc8e56` |
| IMPHASH | `b34f154ec913d2d2c435cbd644e91687` |
| TLSH | `T1894512817380D91AC25A1F3745E2B31E6E7ECFC12F1E922606993157DF3BE9D0B99488` |
| SSDEEP | `24576:7NUjEo1YoVIP3JllKF8zbfU/fTj/4PwnJTprxDgxkVNm4rp2kaeIfR:BUh1YiQ3TlKazbfU/3TJTprJIyg4rPKJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_bb8454cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb8454cbbe13a2b7d0488ed81d812891e23e6277fba7ee0dbb3687407af55774"
    family = "unknown"
    file_name = "IMAGES-REQUESTFORQUOTAIONRO-C-2729928275.28277279212828228276RFQ730038262CLOSINGDATE04-12-2026.img..exe"
    file_type = "exe"
    first_seen = "2026-11-30 08:20:10"
  condition:
    hash.sha256(0, filesize) == "bb8454cbbe13a2b7d0488ed81d812891e23e6277fba7ee0dbb3687407af55774"
}
```

### Sample 3: `ef89dcd50ffc665a`

| Field | Value |
|---|---|
| SHA-256 | `ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea` |
| Family label | `unknown` |
| File name | `ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea.bin` |
| File type | `exe` |
| First seen | `2026-11-30 08:16:35` |
| Reporter | `harperjohns` |
| Tags | `exe, REF2859, REVSTEALER, SetupCenter, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ae0eead611ad509fb102b6a569b6fd5` |
| SHA-1 | `0ca8b5534cece44fe4c98c9536b5e3b6df8ce0ac` |
| SHA-256 | `ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea` |
| SHA3-384 | `2770e56d084fcef8ce3e2b2f07626049cb89dc4c7a0fcbfca4cfcc7837ad3f97b67c0bf4a7294dff705c818a1cdf5996` |
| IMPHASH | `6986e2a1b5bfc8bbb3d96cb898fcf1fd` |
| TLSH | `T1237723C266D4A2F8D5834634A68723CE75D0305BD2EE5A2D3ACB5C037930C6A855EFB7` |
| SSDEEP | `393216:CJ6r3Yno+YZto5eiHYJGqirbGmUDFjgcpblKlUG2/Ga/mpckzMIPnrBM:V3Yo+mGiJGbmBscNGYZkhO` |
| ICON-DHASH | `30f8f4b0e0f03030` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_ef89dcd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea"
    family = "unknown"
    file_name = "ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea.bin"
    file_type = "exe"
    first_seen = "2026-11-30 08:16:35"
  condition:
    hash.sha256(0, filesize) == "ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea"
}
```

### Sample 4: `5a9c99e4a160fe66`

| Field | Value |
|---|---|
| SHA-256 | `5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18` |
| Family label | `unknown` |
| File name | `5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18.bin` |
| File type | `exe` |
| First seen | `2026-11-30 08:15:37` |
| Reporter | `harperjohns` |
| Tags | `exe, REF2859, REVSTEALER, SetupCenter, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17ae36c6bcb9b3272d91f2d00636ba92` |
| SHA-1 | `d3a6381cceb55958a52fab859850f80f40fdfc26` |
| SHA-256 | `5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18` |
| SHA3-384 | `8de157ffe1cc0dbb92e7a70ee780dc17d564b1f1b3b722981c4734043fd603f65b4570c31ed3dab08c5c9618243c72c2` |
| IMPHASH | `68bc6a5363e31845b50a8bfb4673d03a` |
| TLSH | `T18A948CADEB4401F8E977E078C947A60BF2F2744985705B1F07B55AA21F73262E93E309` |
| SSDEEP | `6144:q8172j6iLJ+FA8Sf5h3urwblhoD7X7LGM9O+fT6MsQKiOGcj6Zhxv7AgeN/mhUz7:N2j9JSA8AEwblUX7qM9O+KYh9bKZem` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_5a9c99e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18"
    family = "unknown"
    file_name = "5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18.bin"
    file_type = "exe"
    first_seen = "2026-11-30 08:15:37"
  condition:
    hash.sha256(0, filesize) == "5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18"
}
```

### Sample 5: `3404fc5c9197bf9d`

| Field | Value |
|---|---|
| SHA-256 | `3404fc5c9197bf9de2e9c7e1ae87d29bbcdeffec9622af87c9508e85faf6f35c` |
| Family label | `unknown` |
| File name | `run` |
| File type | `sh` |
| First seen | `2026-11-30 07:56:28` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea2998b58ab27f5a908ebf68ab23e856` |
| SHA-1 | `0d1d46100d73aad682c05d87e3b305e86bbd94b1` |
| SHA-256 | `3404fc5c9197bf9de2e9c7e1ae87d29bbcdeffec9622af87c9508e85faf6f35c` |
| SHA3-384 | `56a676e05520b918945de5d280749227f4fb6620e41bdb066c44ccf0311bddfee054d3ffb2fd6a412e02adda541e71ce` |
| TLSH | `T11ED05E8A742235339AC68F2323A0492CD405D9C928DD8788D689C6F2771EC80B06FA0A` |
| SSDEEP | `3:TKH4vABFGRRX/pbHUq+Y1gdLjKu2LBXp+Y1gdLjKu2LVGF1TVW1gdLjKu2LfWauP:h1R9p7GPW9pGPW8FTDPWfWvN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_3404fc5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3404fc5c9197bf9de2e9c7e1ae87d29bbcdeffec9622af87c9508e85faf6f35c"
    family = "unknown"
    file_name = "run"
    file_type = "sh"
    first_seen = "2026-11-30 07:56:28"
  condition:
    hash.sha256(0, filesize) == "3404fc5c9197bf9de2e9c7e1ae87d29bbcdeffec9622af87c9508e85faf6f35c"
}
```

### Sample 6: `190b3cc590009328`

| Field | Value |
|---|---|
| SHA-256 | `190b3cc590009328b2136c058dfd4d5acbc3ffe8ec355984f592f738499fd0f4` |
| Family label | `Prometei` |
| File name | `zsvc` |
| File type | `elf` |
| First seen | `2026-11-30 07:55:43` |
| Reporter | `adliwahid` |
| Tags | `Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2f06a66e801f2639468e627c2fb5cafe` |
| SHA-1 | `1e6a4f5fbecd51fd83f012766c07a119fb01c21b` |
| SHA-256 | `190b3cc590009328b2136c058dfd4d5acbc3ffe8ec355984f592f738499fd0f4` |
| SHA3-384 | `7d0ea764b397928770e5bd3d2096d8d9246642cd2489d365f6bbffb12d9fbed81f1a784f18e43b8a891fc417178bc2c1` |
| TLSH | `T18FA423EF776D8D3DF62AE674FB994342C42064705496248B9F6E9BC88230983092D76F` |
| SSDEEP | `6144:T0QXWJDXKRRBkJyEYxGpCH+aXOWYLr+G+0zgT6kUPrXH6sYvOffPlY7girs47kFE:otJDkjyyVGpCif+G0nGrKK3P+blSoHF` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_006_190b3cc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "190b3cc590009328b2136c058dfd4d5acbc3ffe8ec355984f592f738499fd0f4"
    family = "Prometei"
    file_name = "zsvc"
    file_type = "elf"
    first_seen = "2026-11-30 07:55:43"
  condition:
    hash.sha256(0, filesize) == "190b3cc590009328b2136c058dfd4d5acbc3ffe8ec355984f592f738499fd0f4"
}
```

### Sample 7: `5005b95e96edc230`

| Field | Value |
|---|---|
| SHA-256 | `5005b95e96edc230810bc2d3274594575d61d850f8149b3c0e2a9acaecd262a6` |
| Family label | `Prometei` |
| File name | `zsvc` |
| File type | `elf` |
| First seen | `2026-11-30 07:55:21` |
| Reporter | `adliwahid` |
| Tags | `Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1fa59090f7184d51b94093a13dbbe9bb` |
| SHA-1 | `fa88da06e9a03e1dd26aada7a1f4e2546c981b7d` |
| SHA-256 | `5005b95e96edc230810bc2d3274594575d61d850f8149b3c0e2a9acaecd262a6` |
| SHA3-384 | `9e79d4a502832c9c4fe0377c1cfdcd1e2e35f45729cdcf6b7cf2ec60436e023a7fdf1fa48d9bbf6b01d51103b72bc5f3` |
| TLSH | `T1BFA4237EBAE3213FF8259970770F75CAD010A0E89A6F0A7B931C6A138B3D4525D75872` |
| SSDEEP | `12288:qooQepOXnbyu+aDL9nS19GEMFz3D9p4FRVeTm7H8Vaap:zo7peVVnSizT9pqHoVaap` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_007_5005b95e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5005b95e96edc230810bc2d3274594575d61d850f8149b3c0e2a9acaecd262a6"
    family = "Prometei"
    file_name = "zsvc"
    file_type = "elf"
    first_seen = "2026-11-30 07:55:21"
  condition:
    hash.sha256(0, filesize) == "5005b95e96edc230810bc2d3274594575d61d850f8149b3c0e2a9acaecd262a6"
}
```

### Sample 8: `bddbb78a6dbc381e`

| Field | Value |
|---|---|
| SHA-256 | `bddbb78a6dbc381e73999fbc2c9112d4a74fa3d64c160115c657d1ad1d4494e5` |
| Family label | `unknown` |
| File name | `0x14DFAB44A28671E` |
| File type | `js` |
| First seen | `2026-11-30 07:50:11` |
| Reporter | `ni_fi_70` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `25bd920a5548e1b43ff2c3ff05beeb2c` |
| SHA-1 | `5870d9709531c287f37e796d93d993cc2f383fe6` |
| SHA-256 | `bddbb78a6dbc381e73999fbc2c9112d4a74fa3d64c160115c657d1ad1d4494e5` |
| SHA3-384 | `140a977215ade93c81a41ef8a0954b035842d185a89fc0a47d495421eceec7db9bc5cb5e9fd9878e4d37bb8ae778a4bf` |
| TLSH | `T1C01402C69BC9856F537ECD72511C361E2AE40E621C4CD9AEC49B85C32339A7D82E352F` |
| SSDEEP | `3072:Ay9B+Fk4lwYSDE9mrzmX8a60ukOK8WgL8MlyoZLVPLCQM7i/qnlMspdSy7j:AdxwEYrIm6OK8hYRoZLRCJOCnlMspdJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_bddbb78a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bddbb78a6dbc381e73999fbc2c9112d4a74fa3d64c160115c657d1ad1d4494e5"
    family = "unknown"
    file_name = "0x14DFAB44A28671E"
    file_type = "js"
    first_seen = "2026-11-30 07:50:11"
  condition:
    hash.sha256(0, filesize) == "bddbb78a6dbc381e73999fbc2c9112d4a74fa3d64c160115c657d1ad1d4494e5"
}
```

### Sample 9: `8d2cbe08fc5717b6`

| Field | Value |
|---|---|
| SHA-256 | `8d2cbe08fc5717b6d92fdb0319fd94f8d44d07af9678ddcbe0ed08ffae05da0a` |
| Family label | `unknown` |
| File name | `app.jar` |
| File type | `jar` |
| First seen | `2026-11-30 07:46:52` |
| Reporter | `KodaDr` |
| Tags | `Discord, hijacked, jar, Minecraft, modpack` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7d246c7bb218ecba4bef9d773ff85c1` |
| SHA-1 | `918c1731734f4466c6f9f724cdb8db99a959b8d6` |
| SHA-256 | `8d2cbe08fc5717b6d92fdb0319fd94f8d44d07af9678ddcbe0ed08ffae05da0a` |
| SHA3-384 | `1d77bbf56a5f44bd7fed948cac66a4a24821e220545cd707fab3237a5fb32156327171c51efe8032e54d12f3201221bd` |
| TLSH | `T186B61223EB0A8824DD5763B351CB4A61742E33D1F8EB90EFC6F10DC07A925CA5B52769` |
| SSDEEP | `196608:2HDcRk77E/AmdSVd6joF291YiqKm5c5nyVAH5I8xPx6Cf5LFS2tNb:2HDcRkvxd6j42PlPmAyVAZI8xDfR0w` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_8d2cbe08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d2cbe08fc5717b6d92fdb0319fd94f8d44d07af9678ddcbe0ed08ffae05da0a"
    family = "unknown"
    file_name = "app.jar"
    file_type = "jar"
    first_seen = "2026-11-30 07:46:52"
  condition:
    hash.sha256(0, filesize) == "8d2cbe08fc5717b6d92fdb0319fd94f8d44d07af9678ddcbe0ed08ffae05da0a"
}
```

### Sample 10: `f6ed84d313ceb92f`

| Field | Value |
|---|---|
| SHA-256 | `f6ed84d313ceb92fa9a883513fd89ad5d01a80201dffb3d5b70e2f26626da5ba` |
| Family label | `unknown` |
| File name | `macho_f6ed84d313ce.bin` |
| File type | `macho` |
| First seen | `2026-11-30 07:44:13` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35bb3bb150d4724e887724fa979ffeb4` |
| SHA-1 | `0201d33c7ef6197132f6cc60dbe9e5b3aadaea83` |
| SHA-256 | `f6ed84d313ceb92fa9a883513fd89ad5d01a80201dffb3d5b70e2f26626da5ba` |
| SHA3-384 | `75f179231a1b1f10e4f729d47097f52ff13d3cb9c76d9716624d22ea3ba9a59532eae075d89e15962acf122c5e22a8b7` |
| TLSH | `T1922622D0A67D2E25C09D10B20C654F4A1B5066B0DE48B2E47B70E6677E373C3EBA7663` |
| SSDEEP | `49152:I1R0RBqbT1rPcrPQoZ3utfG0weYlPAWJFf7TP8HrSqhnWtfGUf:I1GRBqMpVp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_f6ed84d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6ed84d313ceb92fa9a883513fd89ad5d01a80201dffb3d5b70e2f26626da5ba"
    family = "unknown"
    file_name = "macho_f6ed84d313ce.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:44:13"
  condition:
    hash.sha256(0, filesize) == "f6ed84d313ceb92fa9a883513fd89ad5d01a80201dffb3d5b70e2f26626da5ba"
}
```

### Sample 11: `ffd07729f36cf31f`

| Field | Value |
|---|---|
| SHA-256 | `ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe` |
| Family label | `unknown` |
| File name | `ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe.exe` |
| File type | `exe` |
| First seen | `2026-11-30 07:25:58` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6d013ccea180a80a4b42778940348ba7` |
| SHA-1 | `a6bb2d7b86decfea7f233b0a540828e51f68f58a` |
| SHA-256 | `ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe` |
| SHA3-384 | `fb24ff65eadead0dde40bd83a8b12522f584f0c119f3b21c6762cfcf04ede1466f5ea1c2de272e833aee957423db3507` |
| TLSH | `T18576944750FB61BF9618C5BF497D98A02F99FF7E0108C8A7ED059F211E3A9C056E0A1E` |
| SSDEEP | `24576:dG0IY1D6KNrZf+aKAQitTAYJrEp/zaeLGOnsIWiEMqTBmnP4SSr:dXFrZf/mbTLGOnRWiE/TYnO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_ffd07729
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe"
    family = "unknown"
    file_name = "ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe.exe"
    file_type = "exe"
    first_seen = "2026-11-30 07:25:58"
  condition:
    hash.sha256(0, filesize) == "ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe"
}
```

### Sample 12: `03ca01fd295c210a`

| Field | Value |
|---|---|
| SHA-256 | `03ca01fd295c210a75d527d02a81f088b8d5edd6d3694f382298045e75912127` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-11-30 07:23:25` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3843a120d91b372ff3a118dec42d877` |
| SHA-1 | `86f99ccb296afcc53d61ffac0a1677b3ec055a90` |
| SHA-256 | `03ca01fd295c210a75d527d02a81f088b8d5edd6d3694f382298045e75912127` |
| SHA3-384 | `5c6b2bdd9bf66fff70e8925450ab9c9105db1cb3d114028ccba676f9b36aad66b8e01cb0dd4ae8e94e3604d1105f138a` |
| TLSH | `T1ED21F1F7F9348A327ACC44686A8D1054FDA79EBBA1703B83A8815924302F60DF1DCD6C` |
| SSDEEP | `24:2E/8CtYApsE8JKL8+/BWBNfmf+fTsMTGC/Ti+JL4Bh3ca9vEc:2IB78JJKf+fTsMiC/hJLs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_03ca01fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03ca01fd295c210a75d527d02a81f088b8d5edd6d3694f382298045e75912127"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-11-30 07:23:25"
  condition:
    hash.sha256(0, filesize) == "03ca01fd295c210a75d527d02a81f088b8d5edd6d3694f382298045e75912127"
}
```

### Sample 13: `a8a0364b903d4f9d`

| Field | Value |
|---|---|
| SHA-256 | `a8a0364b903d4f9d6846438b1a2c6ecb6bd2eb3b81d06705bcf28456f6d6a435` |
| Family label | `unknown` |
| File name | `日本年金機構.apk` |
| File type | `apk` |
| First seen | `2026-11-30 07:08:59` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2fc186c8fdce61ebda3751cdbec6e71f` |
| SHA-1 | `80753a5f5833ca75dcc0424d922dc979cfb30664` |
| SHA-256 | `a8a0364b903d4f9d6846438b1a2c6ecb6bd2eb3b81d06705bcf28456f6d6a435` |
| SHA3-384 | `39719c9fefb4f5aa801f5dd62eb6bf74f90d8b543f975f53421664e9948a360d6d86d4872f16a7b742e3d802bce2fddb` |
| TLSH | `T1D91723A1BB34955EC5F4353D38FB8600F72D9CBCD6C66E02424C72B9A8F62B079A11D6` |
| SSDEEP | `393216:Qt1iYQ4DBhoDEJXU+yaXvrTb3Mktzn8jGteiH/iLaGecEO9:QW4DwgJXU+yKrTbn8jGtT2n/Eq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_a8a0364b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8a0364b903d4f9d6846438b1a2c6ecb6bd2eb3b81d06705bcf28456f6d6a435"
    family = "unknown"
    file_name = "日本年金機構.apk"
    file_type = "apk"
    first_seen = "2026-11-30 07:08:59"
  condition:
    hash.sha256(0, filesize) == "a8a0364b903d4f9d6846438b1a2c6ecb6bd2eb3b81d06705bcf28456f6d6a435"
}
```

### Sample 14: `bdebb3677c1545e0`

| Field | Value |
|---|---|
| SHA-256 | `bdebb3677c1545e01df955e5139e616f74ff5ab6930c9dfb481e5b88a684ca25` |
| Family label | `unknown` |
| File name | `macho_bdebb3677c15.bin` |
| File type | `macho` |
| First seen | `2026-11-30 07:07:39` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8be5c45c11e23bc9ed2e4d63e731154f` |
| SHA-1 | `5dacb2e9881d92a03235b0c4c90c4635c31aa683` |
| SHA-256 | `bdebb3677c1545e01df955e5139e616f74ff5ab6930c9dfb481e5b88a684ca25` |
| SHA3-384 | `9ced8306f285f3cafa7c5ec6491743d3c243a278ce12c6426f56bef09d2dcb45b66d906a419dd7a4868ea053e4a9acfd` |
| TLSH | `T1BA3622D5666A160EE6CC90334C241FB7AB509EC08D08FAF873359F673935793B9A7221` |
| SSDEEP | `49152:u/SW1/j5Yf2Qg/Jl/irdK2kawcyVH72pgFNKbIrYI+zZFX2zH4e8amcYRpB8n:CSW1/j50YN7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_bdebb367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdebb3677c1545e01df955e5139e616f74ff5ab6930c9dfb481e5b88a684ca25"
    family = "unknown"
    file_name = "macho_bdebb3677c15.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:07:39"
  condition:
    hash.sha256(0, filesize) == "bdebb3677c1545e01df955e5139e616f74ff5ab6930c9dfb481e5b88a684ca25"
}
```

### Sample 15: `6cd1fa437ccec6d9`

| Field | Value |
|---|---|
| SHA-256 | `6cd1fa437ccec6d96f5852b81e1f71099bc43f47742cb003001aee1f3502ed30` |
| Family label | `unknown` |
| File name | `macho_6cd1fa437cce.bin` |
| File type | `macho` |
| First seen | `2026-11-30 07:06:46` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4e6def0d8bf70064306fa761645a17c` |
| SHA-1 | `90cd6143197ba731f5afb3c302087e4ffa821a24` |
| SHA-256 | `6cd1fa437ccec6d96f5852b81e1f71099bc43f47742cb003001aee1f3502ed30` |
| SHA3-384 | `3459b40fcb2b388c9b0fe096fb5731abeab66317c5c2384fc6fc6640f321991279affd37b62a61f820bf8d7e4ed97ec1` |
| TLSH | `T1D0362390567313AEE58D123158360F912A909AA159C4FAFA1B70C77B3937EC33E97372` |
| SSDEEP | `49152:i3SamqYdjiWK5qZlii22UOTwzKZZ9sVFtyRWJrb76O0z62lNDQ+uKq4RjYWCh0Ru:DpIv2lVQM8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_6cd1fa43
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6cd1fa437ccec6d96f5852b81e1f71099bc43f47742cb003001aee1f3502ed30"
    family = "unknown"
    file_name = "macho_6cd1fa437cce.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:06:46"
  condition:
    hash.sha256(0, filesize) == "6cd1fa437ccec6d96f5852b81e1f71099bc43f47742cb003001aee1f3502ed30"
}
```

### Sample 16: `5124995a6427fad6`

| Field | Value |
|---|---|
| SHA-256 | `5124995a6427fad6c7d21b8374e3eba24f5e93a0d1e9858bd7754337ac426e7d` |
| Family label | `unknown` |
| File name | `macho_5124995a6427.bin` |
| File type | `macho` |
| First seen | `2026-11-30 07:06:11` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9ace911dc538affc57a944d0f304d755` |
| SHA-1 | `c4e97ec011f146d87863f00e9873ca46016c65c3` |
| SHA-256 | `5124995a6427fad6c7d21b8374e3eba24f5e93a0d1e9858bd7754337ac426e7d` |
| SHA3-384 | `a76aab2d5a74ae13ba5b7b93476c9d59ed6b5b56e56a19533a0bd4093bb9a14ffea47ec7c2d8ca48eebd74209bbc9b37` |
| TLSH | `T1D4461210C3EB2AB7D4216A3264115F955EF02B91CA4CEFF55371CB1EAE3334266D36A2` |
| SSDEEP | `49152:l91cY/cuIPKpF4ASKoz1wwGIrunhtA8/GfU/tph/U4DcIJswknaRFoyoKoTR00uy:lC9` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_5124995a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5124995a6427fad6c7d21b8374e3eba24f5e93a0d1e9858bd7754337ac426e7d"
    family = "unknown"
    file_name = "macho_5124995a6427.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:06:11"
  condition:
    hash.sha256(0, filesize) == "5124995a6427fad6c7d21b8374e3eba24f5e93a0d1e9858bd7754337ac426e7d"
}
```

### Sample 17: `f7949bbb3cfc0217`

| Field | Value |
|---|---|
| SHA-256 | `f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4` |
| Family label | `RemcosRAT` |
| File name | `C6140D.exe` |
| File type | `exe` |
| First seen | `2026-11-30 06:50:50` |
| Reporter | `lowmal3` |
| Tags | `exe, RemcosRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9a22d20056526bc4cf2e0b1054850517` |
| SHA-1 | `b8c03a00ab5a7bab2f4491ef8a864f4a61bed8de` |
| SHA-256 | `f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4` |
| SHA3-384 | `a06d5556eb5b505ce9aa8040f15825a59b19c46378a7d1ce75110729ef741f794446e0c023161b00d1eeb66091035183` |
| IMPHASH | `9be4f90f50c714bc00cc8beb2e137299` |
| TLSH | `T12675231CF405D999CC71B9709373C1222560BEE8CAD4762AE6C4BF297C71990EAFE21D` |
| SSDEEP | `24576:9egbvqQeVlEpBEUH/PBzKDnPj/N9EVHmX4xoSfnprP7UJqK4KFBlK/PAtqxvaz4K:7yOpj3Sr87NPp4qK4KFBlcAMvazR` |
| ICON-DHASH | `e0e66ecebafefe5f` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_017_f7949bbb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4"
    family = "RemcosRAT"
    file_name = "C6140D.exe"
    file_type = "exe"
    first_seen = "2026-11-30 06:50:50"
  condition:
    hash.sha256(0, filesize) == "f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4"
}
```

### Sample 18: `57f86505e11a849d`

| Field | Value |
|---|---|
| SHA-256 | `57f86505e11a849d3d83b8765955d7c96e9b05e7561117ab09ff6b0df07f07bb` |
| Family label | `XWorm` |
| File name | `2025 & 2026 employee performance list.JS` |
| File type | `js` |
| First seen | `2026-11-30 06:49:10` |
| Reporter | `lowmal3` |
| Tags | `js, XWorm` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d2032a6f564b3310ff243fd84b24cc2` |
| SHA-1 | `4b5749bd14d334a8b0a40cd9155bcf362b082790` |
| SHA-256 | `57f86505e11a849d3d83b8765955d7c96e9b05e7561117ab09ff6b0df07f07bb` |
| SHA3-384 | `ae8b046bbd441a38f44bee499239efbfee70a29ec1e1052a535423affb069d039f136fae3cd6d6bfa957b5b19f5943e7` |
| TLSH | `T135E5E554630CE073FA2D6B1CD5329A604A4A210365CAEF3F30BC525B7796A4767DCAE3` |
| SSDEEP | `98304:Pn350uXlNJ/ElzmygDEDFFW8uE8NlMZ8JlTJuMiLze4t7PKty/9fcCu6Ekou7ksa:Pn35xXlUlP+8jsk3e4WI6P` |

#### Technical Assessment

- The sample is tracked as `XWorm` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_XWorm_018_57f86505
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57f86505e11a849d3d83b8765955d7c96e9b05e7561117ab09ff6b0df07f07bb"
    family = "XWorm"
    file_name = "2025 & 2026 employee performance list.JS"
    file_type = "js"
    first_seen = "2026-11-30 06:49:10"
  condition:
    hash.sha256(0, filesize) == "57f86505e11a849d3d83b8765955d7c96e9b05e7561117ab09ff6b0df07f07bb"
}
```

### Sample 19: `2e2e2ebf65f77f59`

| Field | Value |
|---|---|
| SHA-256 | `2e2e2ebf65f77f59cac9624117d6990a70962f4e1f2b705cedc0cb1b3ff6221a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:38:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `536ff838d22234286be1a1655851a047` |
| SHA-1 | `e5cfd1fc1424c05cd8f8a96748c0214b78c46357` |
| SHA-256 | `2e2e2ebf65f77f59cac9624117d6990a70962f4e1f2b705cedc0cb1b3ff6221a` |
| SHA3-384 | `2c60e5637ff78767cf708dc5e91fcc263e877c4dec246fff4d4b24ed2f8ad546901872adafd75ff5ea50b1e5fe651675` |
| TLSH | `T13E556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSI:SDjxB4m5n8XlaPWi+d+a4TjxQP4+` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_019_2e2e2ebf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e2e2ebf65f77f59cac9624117d6990a70962f4e1f2b705cedc0cb1b3ff6221a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:38:05"
  condition:
    hash.sha256(0, filesize) == "2e2e2ebf65f77f59cac9624117d6990a70962f4e1f2b705cedc0cb1b3ff6221a"
}
```

### Sample 20: `b176d68b7eef4a76`

| Field | Value |
|---|---|
| SHA-256 | `b176d68b7eef4a76c33b11253fda84d047a8866ea769285133f893a4ec1561b9` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3844f36dce879f3255345599621cf5a` |
| SHA-1 | `4e7f05131243f5553c20aca7922b9ff311b93006` |
| SHA-256 | `b176d68b7eef4a76c33b11253fda84d047a8866ea769285133f893a4ec1561b9` |
| SHA3-384 | `a497fd6ab33480f6590dd30e404a79a2e5b8ad0452503cd05faf05ff85cbcbb48ede07b54d6aad452e75117294a32161` |
| TLSH | `T17A556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSc:SDjxB4m5n8XlaPWi+d+a4TjxQP42` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_020_b176d68b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b176d68b7eef4a76c33b11253fda84d047a8866ea769285133f893a4ec1561b9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:27"
  condition:
    hash.sha256(0, filesize) == "b176d68b7eef4a76c33b11253fda84d047a8866ea769285133f893a4ec1561b9"
}
```

### Sample 21: `3a782759f27c20f2`

| Field | Value |
|---|---|
| SHA-256 | `3a782759f27c20f230f73a094f0e81359f5df97ac6fed027f64f9ff69f08a150` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `339920032fbd89c14f62e3938d301b87` |
| SHA-1 | `4977a6fb207f8448842050229125198e8bab491e` |
| SHA-256 | `3a782759f27c20f230f73a094f0e81359f5df97ac6fed027f64f9ff69f08a150` |
| SHA3-384 | `4ea2dc89592f529e547fca28bedd1a804a93c14ea059101d96ed05111516abd6dfb088fea1f390b85ab295b421d905dc` |
| TLSH | `T1A374E7073B715EF7C8AFCC3311F44B2514CCE48762F97A69F670D989F90A44A26A39A4` |
| SSDEEP | `6144:jhX6JDlaDaQsb2fUMgc8UI5LBrXDMcW5fcYAT+P:qDlaDaQsbeUMgHOLfcYAT+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_3a782759
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a782759f27c20f230f73a094f0e81359f5df97ac6fed027f64f9ff69f08a150"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:23"
  condition:
    hash.sha256(0, filesize) == "3a782759f27c20f230f73a094f0e81359f5df97ac6fed027f64f9ff69f08a150"
}
```

### Sample 22: `d6aff05ff353c1b1`

| Field | Value |
|---|---|
| SHA-256 | `d6aff05ff353c1b1ce6c4972f409bab29b9e7073f63875272580ef87d4041c26` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51a28989a3dc41602125d4c91e65a7c2` |
| SHA-1 | `3c75d9a357ebc9ef1595fdf03ed2cabf5d4742ae` |
| SHA-256 | `d6aff05ff353c1b1ce6c4972f409bab29b9e7073f63875272580ef87d4041c26` |
| SHA3-384 | `5e04f25569681f88960c22259782a12029c0d81d0bffbecedb01c4d4b96d35042e1840fb92a6b06750928677ed77e2af` |
| TLSH | `T15474D75A3A329F6EF679C67053F34B38828872D726F1D4C8E15CCA891E2414E751F7A8` |
| TELFHASH | `t13d41c2080e7817f0a3655c9d599dff3696a330db3e226c338e11e86adb399838d20c0c` |
| SSDEEP | `3072:/dMPhHQDubeEDD4+SOP8UQBbA5yDsJjHRrkVvW3qn/7k1qxyW+1bp5/7OaR+5:/AxiAjf5osNrk3n/Y1qxni5/7O75` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_022_d6aff05f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6aff05ff353c1b1ce6c4972f409bab29b9e7073f63875272580ef87d4041c26"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:21"
  condition:
    hash.sha256(0, filesize) == "d6aff05ff353c1b1ce6c4972f409bab29b9e7073f63875272580ef87d4041c26"
}
```

### Sample 23: `b5fb202a6b53aa1c`

| Field | Value |
|---|---|
| SHA-256 | `b5fb202a6b53aa1cbfda95490a8494925c922f6cdaa00e36c1bac915f3527fc7` |
| Family label | `Mirai` |
| File name | `i686` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4967378839ceb5e2ed67a81382eeac4d` |
| SHA-1 | `acffafa2e28dd7325ff70c4bcebc641056ffb389` |
| SHA-256 | `b5fb202a6b53aa1cbfda95490a8494925c922f6cdaa00e36c1bac915f3527fc7` |
| SHA3-384 | `cffea0045c9cf8023a7b1a012ee55b53425bd2ebeff2b0bce935505b9c53be328c953d2b98bd6b5de89a87f6e9b4a907` |
| TLSH | `T118343A4773BBEAF1CDA784B421A21F7D4921E8B741BBE48CDB516DD0D916080B52E3A3` |
| TELFHASH | `t1f8813d765ee609d877d09901938e1311de6c567b295035eb06f21b9833f1a43a3bec3d` |
| SSDEEP | `3072:22KxzNEa/CMC5vzr03+gu154lVNDqPKa5erYL/9hSZO+ge5e+D:23v0v0+gtXa5ermne5e+D` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_b5fb202a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5fb202a6b53aa1cbfda95490a8494925c922f6cdaa00e36c1bac915f3527fc7"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:18"
  condition:
    hash.sha256(0, filesize) == "b5fb202a6b53aa1cbfda95490a8494925c922f6cdaa00e36c1bac915f3527fc7"
}
```

### Sample 24: `31d2fe78b8662817`

| Field | Value |
|---|---|
| SHA-256 | `31d2fe78b8662817cf60d4258b50a005c0e902dc09ab438175cfe1ed99de3ec4` |
| Family label | `Mirai` |
| File name | `aarch64` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `21e44af154ba2cde1085aad6d8d98d60` |
| SHA-1 | `2340a87b4b6d111451d7d579dd572347ec5bca3d` |
| SHA-256 | `31d2fe78b8662817cf60d4258b50a005c0e902dc09ab438175cfe1ed99de3ec4` |
| SHA3-384 | `ef113525fcb0bba62be0d31ea888c748cf001d6c51f2ce740935f32435b6202e1c00d3425402ef9c65602274f6189826` |
| TLSH | `T116444A4622BEB890EED4C47C60580BF89756F49617BAE3ACEE124DD8ED08154B27C7D3` |
| SSDEEP | `6144:H5qmV2IbyNsvEURKcBXmz/Iw9i4F56zt:ZqmVnYxURKchmz9p56Z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_024_31d2fe78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31d2fe78b8662817cf60d4258b50a005c0e902dc09ab438175cfe1ed99de3ec4"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:16"
  condition:
    hash.sha256(0, filesize) == "31d2fe78b8662817cf60d4258b50a005c0e902dc09ab438175cfe1ed99de3ec4"
}
```

### Sample 25: `1f7df08f35a7da52`

| Field | Value |
|---|---|
| SHA-256 | `1f7df08f35a7da52ed66040be1d0debc6f17a11f4d854281fe8c05a29e98182d` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c99f7326abd913dc6edecb349d0ca352` |
| SHA-1 | `25a44e433fae0f31cffdf78e7322f449a349c95d` |
| SHA-256 | `1f7df08f35a7da52ed66040be1d0debc6f17a11f4d854281fe8c05a29e98182d` |
| SHA3-384 | `797002822786a510f76df26add89da676061ae359916744e32e4341acdcee14fff5fb5d7b650811fcfe141979cafb917` |
| TLSH | `T185569E2EA175566CD05BC0B0779FC2221A30B4B41679387F3B469AF42F99C6523EDF22` |
| TELFHASH | `t1be22d37459fa34b0a2e9d901f362f4b5da3218f56aec39705a32ad85dfd8f810c5e813` |
| SSDEEP | `98304:OnYnPzWE1L4SwK8DHcF2hb57tQ8Q+hrQMGvMQlOA4cf38:OsGC10KMkZ4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_1f7df08f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f7df08f35a7da52ed66040be1d0debc6f17a11f4d854281fe8c05a29e98182d"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:13"
  condition:
    hash.sha256(0, filesize) == "1f7df08f35a7da52ed66040be1d0debc6f17a11f4d854281fe8c05a29e98182d"
}
```

### Sample 26: `448e1d3b71e0b654`

| Field | Value |
|---|---|
| SHA-256 | `448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b` |
| Family label | `Mirai` |
| File name | `aarch64` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `725e8022e2c1d5365b10c37fc9f70964` |
| SHA-1 | `af0c40cbb3a13e5aaa49b2714067856294cc7f80` |
| SHA-256 | `448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b` |
| SHA3-384 | `6bad9a423154f39a62a0592e70b9d879d521206fc9ac27dd101a1c3b39c574a4b5939a681e3963e29955d12967b4f6ed` |
| TLSH | `T16E267C95FE0E3D51F3CAF27CDF4A87A1B22B79A0C36380E33D82525D84A66D5C6B1911` |
| SSDEEP | `49152:oWU78izTCIwBZi7wfs9yGLAJuuiPdfS+lC7zi61Bw:oWUwizTSrb09yG2uuEfFgzisB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_448e1d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:11"
  condition:
    hash.sha256(0, filesize) == "448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b"
}
```

### Sample 27: `07d54622482b47f9`

| Field | Value |
|---|---|
| SHA-256 | `07d54622482b47f957054816c938ede22ad5dc461651544a644c009a7ad8d2c6` |
| Family label | `Mirai` |
| File name | `armv7` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96c2b90c1e27702e6f9e1e7658d21c51` |
| SHA-1 | `d0adc295767fa15f161e703275def2b1b830faa9` |
| SHA-256 | `07d54622482b47f957054816c938ede22ad5dc461651544a644c009a7ad8d2c6` |
| SHA3-384 | `110581cc2297e77e6604663c8a2021519498325a176a75c52ea4220b8bf37cb7a5683d0732b6cd6626760ca909e2d0ad` |
| TLSH | `T120D5F0B8F3E22E82C5DC50FA0999CD850842DD5FB5D3C20B6A51657E38FEA359F09B60` |
| SSDEEP | `24576:Cv3GM4PYvXwuhnGvc1LEfpCCYYISoBoP366RwAt2Xtknp8EUrSifjW8aLocTI2c0:Goq/n+jeafVpuQf+PGz++1Tkvd/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_07d54622
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07d54622482b47f957054816c938ede22ad5dc461651544a644c009a7ad8d2c6"
    family = "Mirai"
    file_name = "armv7"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:08"
  condition:
    hash.sha256(0, filesize) == "07d54622482b47f957054816c938ede22ad5dc461651544a644c009a7ad8d2c6"
}
```

### Sample 28: `36e35deb384549cc`

| Field | Value |
|---|---|
| SHA-256 | `36e35deb384549cc774aae605ed167c29463efc41f61d322378fba3e855a16ce` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:35:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0e333b321cfe4ab373297f1d416dc8e` |
| SHA-1 | `ec4a3d68cc31c27521b7b4a7c274773ea730833e` |
| SHA-256 | `36e35deb384549cc774aae605ed167c29463efc41f61d322378fba3e855a16ce` |
| SHA3-384 | `452ebd076e983730e4f68be01752c228d162d39bab099bdb02904dd0f853540b0c03f3196a995cd03809ad6cdb9479ce` |
| TLSH | `T1C0720A6F696D60E9D96BE978D267A7167D72B000133527F34950C4F81F0AEE0AB39F01` |
| SSDEEP | `384:EpES1Tzu14RMMXQSn96ydaebV9DXgUKp/XC:E3lusbytex9DXrKJy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_36e35deb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36e35deb384549cc774aae605ed167c29463efc41f61d322378fba3e855a16ce"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:05"
  condition:
    hash.sha256(0, filesize) == "36e35deb384549cc774aae605ed167c29463efc41f61d322378fba3e855a16ce"
}
```

### Sample 29: `fb7d887b55de412c`

| Field | Value |
|---|---|
| SHA-256 | `fb7d887b55de412c7c12d696dde91eb02aba47fc82fd34caae80e56540a276b2` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:34:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd9cdebdcc3e7dd8e8510b0f2f913215` |
| SHA-1 | `b9460f4a07f8b9c9ab7c5216c2a9353d844859b3` |
| SHA-256 | `fb7d887b55de412c7c12d696dde91eb02aba47fc82fd34caae80e56540a276b2` |
| SHA3-384 | `55fbab5e09f4a33515884d3ae7c56f68c48365d6102d80ad9cfd519139ade692afeaaea07e598304c4245146b57f6bf1` |
| TLSH | `T168556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSs:SDjxB4m5n8XlaPWi+d+a4TjxQP4q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_029_fb7d887b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb7d887b55de412c7c12d696dde91eb02aba47fc82fd34caae80e56540a276b2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:34:05"
  condition:
    hash.sha256(0, filesize) == "fb7d887b55de412c7c12d696dde91eb02aba47fc82fd34caae80e56540a276b2"
}
```

### Sample 30: `4c60bfd30850058f`

| Field | Value |
|---|---|
| SHA-256 | `4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2` |
| Family label | `CoinMiner` |
| File name | `agent-linux` |
| File type | `elf` |
| First seen | `2026-11-30 06:31:04` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f3b1c1399bb1c65baf3ffc9d3ccca5d` |
| SHA-1 | `3f57c3187e65e261d4e4fc8ac4cdb65b336ee9bf` |
| SHA-256 | `4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2` |
| SHA3-384 | `0387067558cd013478b79fc9c4b7d583d93442f444c562864ff7404a7d9afe13f4dcdc1b006ba32f6b7c1948d8d78c6c` |
| TLSH | `T1C0756C07F67184B8D8EECC74835FA177E624B8498322755B2BD49B102F29FA09F1D792` |
| SSDEEP | `24576:QFI+NEjPkRI1rW1VSfErx94GuQpd1F0a:iake1rW1iqx94GuQP1n` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_030_4c60bfd3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2"
    family = "CoinMiner"
    file_name = "agent-linux"
    file_type = "elf"
    first_seen = "2026-11-30 06:31:04"
  condition:
    hash.sha256(0, filesize) == "4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2"
}
```

### Sample 31: `905e3e33020e95d9`

| Field | Value |
|---|---|
| SHA-256 | `905e3e33020e95d96251555a7b72d6fc213e998ac0596fe6f8ecffcc438a353d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09f54db8e40940e9dccf3096a99a843e` |
| SHA-1 | `934bd0f7442652f3af2a581d8ad8b581ec82c65a` |
| SHA-256 | `905e3e33020e95d96251555a7b72d6fc213e998ac0596fe6f8ecffcc438a353d` |
| SHA3-384 | `aed5a8aa3a2e90b7ab2e3fba1cf615e1f6120c1d11dc88f5c256cdd3f6754e11dc542d7a2867a951c6ae4f244297e8fb` |
| TLSH | `T150556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSQ:SDjxB4m5n8XlaPWi+d+a4TjxQP4u` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_031_905e3e33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "905e3e33020e95d96251555a7b72d6fc213e998ac0596fe6f8ecffcc438a353d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:28:04"
  condition:
    hash.sha256(0, filesize) == "905e3e33020e95d96251555a7b72d6fc213e998ac0596fe6f8ecffcc438a353d"
}
```

### Sample 32: `bf3c6c14241288a1`

| Field | Value |
|---|---|
| SHA-256 | `bf3c6c14241288a10945d3a6d6395ce395164f419581d96a4c84dac790839c15` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:25:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `049655653218fcb3ec4b118bb6a5e31f` |
| SHA-1 | `ea500ca221981397d7a7102c628a3e5ddd9c91d0` |
| SHA-256 | `bf3c6c14241288a10945d3a6d6395ce395164f419581d96a4c84dac790839c15` |
| SHA3-384 | `c729754d498ff4bf82028f54ec28144839fe6b58d22dccef18be1176a67c127fd01c85f7d5c49deaa4975aec87829a7c` |
| TLSH | `T13B556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSM:SDjxB4m5n8XlaPWi+d+a4TjxQP4+` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_032_bf3c6c14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf3c6c14241288a10945d3a6d6395ce395164f419581d96a4c84dac790839c15"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:25:04"
  condition:
    hash.sha256(0, filesize) == "bf3c6c14241288a10945d3a6d6395ce395164f419581d96a4c84dac790839c15"
}
```

### Sample 33: `efc4e760b89bfcce`

| Field | Value |
|---|---|
| SHA-256 | `efc4e760b89bfccefbc21a9ae89d025f8e51603a700c410aefbc4d52dc2b8de7` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:23:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d42a392d330cbde2d15609dd1a3ed311` |
| SHA-1 | `b2d8dee3916af5858f0e558f69d17254b0a54504` |
| SHA-256 | `efc4e760b89bfccefbc21a9ae89d025f8e51603a700c410aefbc4d52dc2b8de7` |
| SHA3-384 | `9ca8ecfd922b7dccd1c759ae3320ef8e263a2e65f83f21375ccf6967eab7c3fa42f31914976e5304c522e402fcdd3102` |
| TLSH | `T1DD556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSKV:SDjxB4m5n8XlaPWi+d+a4TjxQP4G` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_033_efc4e760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efc4e760b89bfccefbc21a9ae89d025f8e51603a700c410aefbc4d52dc2b8de7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:23:04"
  condition:
    hash.sha256(0, filesize) == "efc4e760b89bfccefbc21a9ae89d025f8e51603a700c410aefbc4d52dc2b8de7"
}
```

### Sample 34: `4f60e990697e1501`

| Field | Value |
|---|---|
| SHA-256 | `4f60e990697e15010e3a60813b4ecce724a2a107659e3139bcd4e9ffdc1d695e` |
| Family label | `Mirai` |
| File name | `most-arm` |
| File type | `elf` |
| First seen | `2026-11-30 06:18:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7cdc7ed4ec51f0e155980e7794c9b30e` |
| SHA-1 | `a50c8241cda8fbbe05cbd64cc297b3a2f646f6fa` |
| SHA-256 | `4f60e990697e15010e3a60813b4ecce724a2a107659e3139bcd4e9ffdc1d695e` |
| SHA3-384 | `ec6911fc93ff93e42a514224737fc0888f78a91a06124c2bf9cd8a9ae12a3d368b02f751a63e67ef6c38d60fee633f5d` |
| TLSH | `T136D31945F8518F23C6C212BBFB5E428C7B2A17E8D3EE320399255F24379B95B0D3A546` |
| TELFHASH | `t1822100e08b480be843d8dd0981cf83393e25705b6b07182202dbdf17e3a35c27929c27` |
| SSDEEP | `1536:w2OlQl56eiDwphPzlJiBP6qu8vAswX4V6Vr1ThqsPSFYUxxlC0l0HwywCFx+DvaZ:w2OKjKmlJi0p8vY4SRNqsPSfDEyuG6D` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_4f60e990
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f60e990697e15010e3a60813b4ecce724a2a107659e3139bcd4e9ffdc1d695e"
    family = "Mirai"
    file_name = "most-arm"
    file_type = "elf"
    first_seen = "2026-11-30 06:18:04"
  condition:
    hash.sha256(0, filesize) == "4f60e990697e15010e3a60813b4ecce724a2a107659e3139bcd4e9ffdc1d695e"
}
```

### Sample 35: `49d296f9b03958be`

| Field | Value |
|---|---|
| SHA-256 | `49d296f9b03958be34e1dbf34e88d23681e774b11f3d60dbe5ce1cc4c0b00791` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:08:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `56fe9d317842a8c91aba7c57d0cc686e` |
| SHA-1 | `d4688311c670bccd1b056d2308b3804cd5464582` |
| SHA-256 | `49d296f9b03958be34e1dbf34e88d23681e774b11f3d60dbe5ce1cc4c0b00791` |
| SHA3-384 | `161e91a6c093ef9fe61eb50d3142338d635264f2d4ba4bdd6ac960118c5d392f58ea0669ce2340122ff17072303f9eba` |
| TLSH | `T1DE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSA:SDjxB4m5n8XlaPWi+d+a4TjxQP4u` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_035_49d296f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49d296f9b03958be34e1dbf34e88d23681e774b11f3d60dbe5ce1cc4c0b00791"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:08:04"
  condition:
    hash.sha256(0, filesize) == "49d296f9b03958be34e1dbf34e88d23681e774b11f3d60dbe5ce1cc4c0b00791"
}
```

### Sample 36: `f64f6cdaf3859d63`

| Field | Value |
|---|---|
| SHA-256 | `f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0` |
| Family label | `unknown` |
| File name | `f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0` |
| File type | `sh` |
| First seen | `2026-11-30 06:02:02` |
| Reporter | `anonymous` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af128881829a6c14f8ddd914330d8d78` |
| SHA-1 | `37c0695baf0011f6517d1e69703cd8cd9ea367e5` |
| SHA-256 | `f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0` |
| SHA3-384 | `e5258089830f48f3d9f0db86efce2f45d8404b40cbc183746138064a766748923a42670982511c182c3f5a009cff746a` |
| TLSH | `T15DD05E8D342225325B4A8F1B63A2489C8405D1D528ECE398D80DCAF3BD0CC40F83BF47` |
| SSDEEP | `3:TKH4vABFGRRX/pbHUq+Y1gdLjKUUqhTFZF8p+Y1gdLjKUUqhTFZTXF1TVW1gdLj/:h1R9p7GPdhXupGPdhXbFTDPdhA2vN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_f64f6cda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0"
    family = "unknown"
    file_name = "f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0"
    file_type = "sh"
    first_seen = "2026-11-30 06:02:02"
  condition:
    hash.sha256(0, filesize) == "f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0"
}
```

### Sample 37: `81dde79777903ff6`

| Field | Value |
|---|---|
| SHA-256 | `81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe` |
| Family label | `Mirai` |
| File name | `81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe` |
| File type | `elf` |
| First seen | `2026-11-30 06:01:59` |
| Reporter | `anonymous` |
| Tags | `elf, mipsel, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a3288b815991ac8f042a54161162104b` |
| SHA-1 | `a30347ec5b93091f987e9b99fce8165c71d462b7` |
| SHA-256 | `81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe` |
| SHA3-384 | `6d1f130898b400b1b61023812c197a9f3925a15cf6b5af47bfefa19d0f246a11d174ac3c03aefc594e2c2831280ca29a` |
| TLSH | `T14441F2191F901F32DD66CC36455A2B5129CC802BB16A23965334DD60BD2EA05E7D38AC` |
| SSDEEP | `24:mNBj3HsSimpHRdixZuDa9mCt5rJL4mmlZ9qpe4g+/qc+UTK8WKUlu/eTkoRwFLCE:EQ2mnuDW3r6df9r+SMTLWPkeTLiFWXp8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_81dde797
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe"
    family = "Mirai"
    file_name = "81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe"
    file_type = "elf"
    first_seen = "2026-11-30 06:01:59"
  condition:
    hash.sha256(0, filesize) == "81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe"
}
```

### Sample 38: `518ab34b7e475340`

| Field | Value |
|---|---|
| SHA-256 | `518ab34b7e475340a1427447ec672ff25d19e7c5037a06b5801bbdecdc2bde67` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 06:00:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0f64413de26759453453d9ce28d76beb` |
| SHA-1 | `db78b6c7cc2c539febb7a3e22af17dc27a827fbf` |
| SHA-256 | `518ab34b7e475340a1427447ec672ff25d19e7c5037a06b5801bbdecdc2bde67` |
| SHA3-384 | `b0204d1a7b3d9574f5f1131b141fa7c73ca41e0d96778fca52fa9d76f45347ff87f17b75b24d6d917146d444de165ac9` |
| TLSH | `T1C1556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSw:SDjxB4m5n8XlaPWi+d+a4TjxQP4y` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_038_518ab34b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "518ab34b7e475340a1427447ec672ff25d19e7c5037a06b5801bbdecdc2bde67"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:00:05"
  condition:
    hash.sha256(0, filesize) == "518ab34b7e475340a1427447ec672ff25d19e7c5037a06b5801bbdecdc2bde67"
}
```

### Sample 39: `705078aefabbab8f`

| Field | Value |
|---|---|
| SHA-256 | `705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3` |
| Family label | `unknown` |
| File name | `GoXLR-Setup.exe` |
| File type | `exe` |
| First seen | `2026-11-30 05:58:20` |
| Reporter | `abuse_ch` |
| Tags | `de-pumped, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e0f12a9658a8f52542bd1ed6eaecc27` |
| SHA-1 | `3d2d1fc66bc3a6829f7d263892720a60993d184e` |
| SHA-256 | `705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3` |
| SHA3-384 | `f6866ff8dc6216309e1d5682b029e8b7cad8b571cf1f87b3fba220c78288f20b41bbe8d06efebfac6ffa9b53dbaf5ff5` |
| IMPHASH | `9eba512b03d8cac8a6c4424e25e9f06e` |
| TLSH | `T187C7BE1663E111AAD577D178C7AB6203EB72B40B13308BDF329C43652F63AE45E7A760` |
| SSDEEP | `393216:5J6wMaSv8BslsVwMUWKOrgP+Pl4Qyk2pIzHPOwRXxz6hg1V2Tv0dCvFaoigq7R5t:r6zTQ7hLINIl+SYVoNPKgjKpdGV/` |
| ICON-DHASH | `f89efcf8f971f2e0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_705078ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3"
    family = "unknown"
    file_name = "GoXLR-Setup.exe"
    file_type = "exe"
    first_seen = "2026-11-30 05:58:20"
  condition:
    hash.sha256(0, filesize) == "705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3"
}
```

### Sample 40: `2b5950851cbfdee3`

| Field | Value |
|---|---|
| SHA-256 | `2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f` |
| Family label | `Mirai` |
| File name | `2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f` |
| File type | `elf` |
| First seen | `2026-11-30 05:52:59` |
| Reporter | `c2hunter` |
| Tags | `elf, Mirai, wraith` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c00ef792e49130273e725ccc265e5111` |
| SHA-1 | `3f27babefb121d55a192f5e51b0faf7651ebc77b` |
| SHA-256 | `2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f` |
| SHA3-384 | `73b2e6f4f36b8ca74a28e2457ffaf63d540f1ed50885b4a83b192a056521ad538b08e24ab956df5f144e95abb9751d0a` |
| TLSH | `T1AD62B084ED4052E5CD807D7A2E4C4A31E7FB87C5FAB3A56113F8C9A6CB36D91D970110` |
| SSDEEP | `192:GCcNWvg9DA6ZG8XHoaXz5KhkWYj6hI4uU/4UGYYHtTMns6M/OMYmLBJwPiGuLMgi:GaiAgXHo4zkejSudOylMns6PmUipfaEc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_2b595085
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f"
    family = "Mirai"
    file_name = "2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f"
    file_type = "elf"
    first_seen = "2026-11-30 05:52:59"
  condition:
    hash.sha256(0, filesize) == "2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f"
}
```

### Sample 41: `bf159a152ba0e971`

| Field | Value |
|---|---|
| SHA-256 | `bf159a152ba0e9710e0994c61b7d04ba14d7b6031ed5306ee46d59731aa90534` |
| Family label | `SalatStealer` |
| File name | `bf159a152ba0e971.bin` |
| File type | `bat` |
| First seen | `2026-11-30 05:23:49` |
| Reporter | `Tuxxin` |
| Tags | `bat, powershell, SalatStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc65385f6bb9e296bc1e5216a837a212` |
| SHA-1 | `d7998812dd2ca3ce2be9a78024a7ef7cb0bb4867` |
| SHA-256 | `bf159a152ba0e9710e0994c61b7d04ba14d7b6031ed5306ee46d59731aa90534` |
| SHA3-384 | `72cc8fce8a714b8104e5b6d3ca88d96ea4aa4c0cb99f58f8fa79a4b6bb3bf13d37f490902494e1456ec954c03a853931` |
| TLSH | `T18ED69C322603BCFA3F6E6EC599142D404C4D3D974254C9A4BE4EF8B3A6DE1486FAE474` |
| SSDEEP | `49152:GYJZB1zf1AShb/lCG17d1wXhQ1+DxnSstWu5Ju2WrTmBGS4as+hQ8jxK9pXYHdzB:u` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `bat`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_041_bf159a15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf159a152ba0e9710e0994c61b7d04ba14d7b6031ed5306ee46d59731aa90534"
    family = "SalatStealer"
    file_name = "bf159a152ba0e971.bin"
    file_type = "bat"
    first_seen = "2026-11-30 05:23:49"
  condition:
    hash.sha256(0, filesize) == "bf159a152ba0e9710e0994c61b7d04ba14d7b6031ed5306ee46d59731aa90534"
}
```

### Sample 42: `8767c5890582350e`

| Field | Value |
|---|---|
| SHA-256 | `8767c5890582350ec460153baea251ff56dc3b579177c7f897ffb2b936d7f875` |
| Family label | `RemcosRAT` |
| File name | `Illiteral.vbs` |
| File type | `vbs` |
| First seen | `2026-11-30 04:55:28` |
| Reporter | `threatcat_ch` |
| Tags | `RemcosRAT, vbs` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa0869967e63ae61a756fa50bcf97b07` |
| SHA-1 | `5fa60dfce36a70de73e067da6f34d3bde98cbf45` |
| SHA-256 | `8767c5890582350ec460153baea251ff56dc3b579177c7f897ffb2b936d7f875` |
| SHA3-384 | `1493160767b49dd29e3479a3764fef59f8c4c373ca1e4c09bb4f2b88ca2b734b6f010a0a15b302192a75a9c626095e6c` |
| TLSH | `T1E3435B21DC540B794C0B0BEEA9151E71C5ECCA9E68E284FCEAED631D901616CE7BE335` |
| SSDEEP | `768:h3oHGQh2eIzJakDuohI+wWZh4h3nRjpbgaaFfgyL0eJGiqN6fj8vUsqcL:IG8GzJrqohQW74h37gaofN0eJGiqNWqL` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `vbs`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_042_8767c589
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8767c5890582350ec460153baea251ff56dc3b579177c7f897ffb2b936d7f875"
    family = "RemcosRAT"
    file_name = "Illiteral.vbs"
    file_type = "vbs"
    first_seen = "2026-11-30 04:55:28"
  condition:
    hash.sha256(0, filesize) == "8767c5890582350ec460153baea251ff56dc3b579177c7f897ffb2b936d7f875"
}
```

### Sample 43: `c857a95736794b28`

| Field | Value |
|---|---|
| SHA-256 | `c857a95736794b28ffda64f24f824b81ace9bb6b17ef310155fbeae04127b10d` |
| Family label | `unknown` |
| File name | `kyoukaikenpo.apk` |
| File type | `apk` |
| First seen | `2026-11-30 04:44:07` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ae9693fc14ac0d49a5727af311fe217` |
| SHA-1 | `fa0c4ec0fe026c558d339d5f4bd59a1feebac795` |
| SHA-256 | `c857a95736794b28ffda64f24f824b81ace9bb6b17ef310155fbeae04127b10d` |
| SHA3-384 | `d48db85586338156cf2b2b2a151d2e766c8c9dd3030dbf98ad1f0dcdd6eddc34724dba1f4cf05b7ac94b197951435562` |
| TLSH | `T188673367FB85597AC4F3833158365721294B9C308B63A2CB6918363C68B76D46FC9ECC` |
| SSDEEP | `786432:2NT2MJN+aa+8Bdn1tgxEmXFV85yhqjeIVkqfHkwne:2p2Mratnjgmm1V4ZeIOgJe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_c857a957
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c857a95736794b28ffda64f24f824b81ace9bb6b17ef310155fbeae04127b10d"
    family = "unknown"
    file_name = "kyoukaikenpo.apk"
    file_type = "apk"
    first_seen = "2026-11-30 04:44:07"
  condition:
    hash.sha256(0, filesize) == "c857a95736794b28ffda64f24f824b81ace9bb6b17ef310155fbeae04127b10d"
}
```

### Sample 44: `fbb170a1d11711c3`

| Field | Value |
|---|---|
| SHA-256 | `fbb170a1d11711c3c898f0dccb5be976ab5c2fe87af566814238c7e7d1374cd7` |
| Family label | `RemcosRAT` |
| File name | `INVOICE_002894.vbs` |
| File type | `vbs` |
| First seen | `2026-11-30 04:26:05` |
| Reporter | `threatcat_ch` |
| Tags | `RemcosRAT, vbs` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `02843f8da8a1a0cb84a0b8ff2312dd66` |
| SHA-1 | `bf08e01f1033601c6049cd6b2139e06d7dd4a774` |
| SHA-256 | `fbb170a1d11711c3c898f0dccb5be976ab5c2fe87af566814238c7e7d1374cd7` |
| SHA3-384 | `377606a08e530a95af2e90655e95e2a7fb2d3a839af2afb169bbc86862d47275545d673adfa0fa3cf4ad4357f6fd26be` |
| TLSH | `T1F8434B30ED6C09391D0B0BFDA9190E65C1E8915901E2D1ECFEEDA72D240796CE7BE279` |
| SSDEEP | `1536:yG7uQwFeXvSi5we3/r0Bh/giU7BiPT+5V47UIBBjz6+Rs2KZ5x1wipACQ:yGeFc5jTV5x1wiuCQ` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `vbs`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_044_fbb170a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbb170a1d11711c3c898f0dccb5be976ab5c2fe87af566814238c7e7d1374cd7"
    family = "RemcosRAT"
    file_name = "INVOICE_002894.vbs"
    file_type = "vbs"
    first_seen = "2026-11-30 04:26:05"
  condition:
    hash.sha256(0, filesize) == "fbb170a1d11711c3c898f0dccb5be976ab5c2fe87af566814238c7e7d1374cd7"
}
```

### Sample 45: `ef4033e5aa5ae3a7`

| Field | Value |
|---|---|
| SHA-256 | `ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e` |
| Family label | `unknown` |
| File name | `ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e` |
| File type | `elf` |
| First seen | `2026-11-30 04:08:34` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07303db9785485184ac5a55ef5e13559` |
| SHA-1 | `a2078892720a36b6351e0e820435bd20be54fc85` |
| SHA-256 | `ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e` |
| SHA3-384 | `b85c1dfdb37f21a3e11f49df17bd38705f6b2fea3709205cf3b0ad55b2e802e36bca2c88483df6a1239ff5f5d25e9c46` |
| TLSH | `T10061AEA6AEA03B3FCD0DDC315195D68A03FE126D53596FB65360C404BF0A78A55C3E9C` |
| SSDEEP | `96:XakkHz/r+HSdDioOr3GNWKOwbDrO3aHh83NLX:VkHzKyAt3GNWKOwbDrTUt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_ef4033e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e"
    family = "unknown"
    file_name = "ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e"
    file_type = "elf"
    first_seen = "2026-11-30 04:08:34"
  condition:
    hash.sha256(0, filesize) == "ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e"
}
```

### Sample 46: `f603db5a10c3d477`

| Field | Value |
|---|---|
| SHA-256 | `f603db5a10c3d477355b0949c68ca2c8cfc9fbeae8bd2fc334759bd43d810b6c` |
| Family label | `unknown` |
| File name | `TEPCO.apk` |
| File type | `apk` |
| First seen | `2026-11-30 04:03:21` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41cca950e9da2081b8ddd3e07519bf98` |
| SHA-1 | `1c213d800a1f3b5f432db279df52d9c7c42166a2` |
| SHA-256 | `f603db5a10c3d477355b0949c68ca2c8cfc9fbeae8bd2fc334759bd43d810b6c` |
| SHA3-384 | `85f6868b9dcd4dedde61268dff5bbba1e98752667f6e7f0ed7df5ef37574bd8f61a238a9c93168169dbefc53cc38d0d5` |
| TLSH | `T143673357FF84AD7BC4F3833108756721294B9C608BA392C79914723CA9B76D06ED9EC8` |
| SSDEEP | `786432:X6MBuy2D2PsA7Sjk2JXqhWB9sE8eSS8WeM++:XwN2PsA7SjkpkIE8QJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_f603db5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f603db5a10c3d477355b0949c68ca2c8cfc9fbeae8bd2fc334759bd43d810b6c"
    family = "unknown"
    file_name = "TEPCO.apk"
    file_type = "apk"
    first_seen = "2026-11-30 04:03:21"
  condition:
    hash.sha256(0, filesize) == "f603db5a10c3d477355b0949c68ca2c8cfc9fbeae8bd2fc334759bd43d810b6c"
}
```

### Sample 47: `bd60e52192ff48d7`

| Field | Value |
|---|---|
| SHA-256 | `bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641` |
| Family label | `WARDENStealer` |
| File name | `bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641.exe` |
| File type | `exe` |
| First seen | `2026-11-30 03:54:19` |
| Reporter | `Tuxxin` |
| Tags | `exe, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `55874f353b8f9484225cd50a31efe8f6` |
| SHA-1 | `6724d3293001d02b2546c629b52599c1c0dee234` |
| SHA-256 | `bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641` |
| SHA3-384 | `a4ece5fe55dd804c5aa0f473043579b0f329f05d748b473347f9358ceda8c26ebd22a8e94d9f7f54a0a65a8610543e7c` |
| IMPHASH | `33f1cb2b653063c451bb75a5a7378c5b` |
| TLSH | `T120150152F38445EDC02BC6784A156936F6627C074B20AEFB4B846B5A0E3B7E18F3DB15` |
| SSDEEP | `24576:NSHREhQTFnN0T/95YNXGPefmsvLqtukxuxY2:NSehQ00WY7sy` |
| ICON-DHASH | `0496716969711040` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_047_bd60e521
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641"
    family = "WARDENStealer"
    file_name = "bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641.exe"
    file_type = "exe"
    first_seen = "2026-11-30 03:54:19"
  condition:
    hash.sha256(0, filesize) == "bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641"
}
```

### Sample 48: `27a93a49e9cab801`

| Field | Value |
|---|---|
| SHA-256 | `27a93a49e9cab8013f24ad899da720e41fdad682e41bd29e73af1d40bfe5c1f4` |
| Family label | `unknown` |
| File name | `kworker_u8` |
| File type | `elf` |
| First seen | `2026-11-30 03:40:55` |
| Reporter | `adliwahid` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `653d3ba49b32ba4f6a9bdda7d34b091b` |
| SHA-1 | `ca1ddeb2a37f529c6a4699824e61dd2fb16922ff` |
| SHA-256 | `27a93a49e9cab8013f24ad899da720e41fdad682e41bd29e73af1d40bfe5c1f4` |
| SHA3-384 | `6536705c6d24824a3db68f5cb26915d461492fbe4a80d938e27516c978a63b4f2c2f9145abea713a7a97583ed5b0fcc0` |
| TLSH | `T177664A43ECA155E9C1ADD2348A629213BAB17C496B3173D32F50F7782F72BD0A9B9710` |
| TELFHASH | `t1665236704dbc74b4b6a5d911b3a3b4b4923729a462f838f11023ad85ffc1e805de687b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:6DRufQlARyTQtxZHsSdayh2dq2s8wQy9d74c47aR3z9XG3eVHEA0hACZQdRPKOKB:6DQ9pUdqnbv73GeVvckE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_27a93a49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27a93a49e9cab8013f24ad899da720e41fdad682e41bd29e73af1d40bfe5c1f4"
    family = "unknown"
    file_name = "kworker_u8"
    file_type = "elf"
    first_seen = "2026-11-30 03:40:55"
  condition:
    hash.sha256(0, filesize) == "27a93a49e9cab8013f24ad899da720e41fdad682e41bd29e73af1d40bfe5c1f4"
}
```

### Sample 49: `37366ea65c09c15a`

| Field | Value |
|---|---|
| SHA-256 | `37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f` |
| Family label | `unknown` |
| File name | `37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f` |
| File type | `elf` |
| First seen | `2026-11-30 03:39:05` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ac6c1d9ea032b6915d2812677f1935c9` |
| SHA-1 | `25bd21594f1037f29755012da4acbfb691c0bbde` |
| SHA-256 | `37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f` |
| SHA3-384 | `80d1c67e8a900d656e7d57d8397a20ad36efe7606c6b5c597b48eda514c9dc42d28834c5b870ebf8a994eb048a3e5cea` |
| TLSH | `T10F61DFA6AEE03B3FCC0DDC315199D68A03FE125E53596FB613A0D404BF0A68655C3E8C` |
| SSDEEP | `96:XakkHz/r+HSdDioOr3GNWKOwbDrO3aHh83NLxeUy:VkHzKyAt3GNWKOwbDrTUOP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_37366ea6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f"
    family = "unknown"
    file_name = "37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f"
    file_type = "elf"
    first_seen = "2026-11-30 03:39:05"
  condition:
    hash.sha256(0, filesize) == "37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f"
}
```

### Sample 50: `eaa8897b9977788a`

| Field | Value |
|---|---|
| SHA-256 | `eaa8897b9977788a2caff004fb75e3ee0b90728a262a0b44e9a2a2b2dfb0252d` |
| Family label | `Mirai` |
| File name | `sample` |
| File type | `elf` |
| First seen | `2026-11-30 03:01:41` |
| Reporter | `pickledrick` |
| Tags | `Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a795d34155cee85250c336645be82b3` |
| SHA-1 | `375c6f51a041c321fd2a9fed57165aa0b32e61b6` |
| SHA-256 | `eaa8897b9977788a2caff004fb75e3ee0b90728a262a0b44e9a2a2b2dfb0252d` |
| SHA3-384 | `e81e8f01e6ad6a093e37ca1ffedfeb937aa6a29501ff862c88faee07d298d31aa2ce325c921bd9fd1cc167248228c039` |
| TLSH | `T14FC2E16260FACA03C4F2837A6E3C5AA622605435A34EED2D77795BC833464D4657ACCB` |
| SSDEEP | `384:Ms79WXUx5+bkbRaliVErjrL9VD9jPwrSaf5CwTvDyLTwfflrTHOBFR0j/y5ZCA+t:X5+Kcrb9VDJee2KTgdTHOBcK5ZCAyu/O` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_eaa8897b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eaa8897b9977788a2caff004fb75e3ee0b90728a262a0b44e9a2a2b2dfb0252d"
    family = "Mirai"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-11-30 03:01:41"
  condition:
    hash.sha256(0, filesize) == "eaa8897b9977788a2caff004fb75e3ee0b90728a262a0b44e9a2a2b2dfb0252d"
}
```

### Sample 51: `6a672c90dbc90b89`

| Field | Value |
|---|---|
| SHA-256 | `6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85` |
| Family label | `unknown` |
| File name | `6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85` |
| File type | `elf` |
| First seen | `2026-11-30 02:53:57` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f11a0d0fe83f44d5c49bd0a463544bb9` |
| SHA-1 | `9dbc2b8cb80bc627ce068c99261bb3e905331a33` |
| SHA-256 | `6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85` |
| SHA3-384 | `16e998ad636af0f55f840662100ea345f2cede5a2544ef4cc2cded4247fb33af54ad395fb077557bdb88f139fc978e6b` |
| TLSH | `T1CF060843ECA540E8D0EED674C6629217BE61BC49073437E32FA0B6251F76FD0AAB9750` |
| TELFHASH | `t1d832287549bd34b4b696da20b362b474563719a122f838f55023ec94ffc1e806ce6c3b` |
| SSDEEP | `49152:xWCcyuj7N07ohdr97yCT6PbTVZwP683qCSos5Ev7c/h:Ixx7yYdpGlVZKfMEv7S` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_6a672c90
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85"
    family = "unknown"
    file_name = "6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85"
    file_type = "elf"
    first_seen = "2026-11-30 02:53:57"
  condition:
    hash.sha256(0, filesize) == "6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85"
}
```

### Sample 52: `6c4306aaf3ee171c`

| Field | Value |
|---|---|
| SHA-256 | `6c4306aaf3ee171c85047784ac5211085e8c7f71219c6410af4dc21e8dff9d72` |
| Family label | `AsyncRAT` |
| File name | `Revised PI.pdf.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:47:32` |
| Reporter | `threatcat_ch` |
| Tags | `AsyncRAT, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c943562cb64a2d90f602dedf3687d1d` |
| SHA-1 | `93a467f243d0b757b86c64835eda187afe955c27` |
| SHA-256 | `6c4306aaf3ee171c85047784ac5211085e8c7f71219c6410af4dc21e8dff9d72` |
| SHA3-384 | `ea19e4b4c66a6fced4cf7b8058ef006caaf0c6f7db5ed252e929e82a63a2dfaff95aa3f20c5cdd059ddbbbd751d21787` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T13015E0643369CC0BD23B87F84570D27483745E49F922C39A5CD7BDEF7AA970269062A3` |
| SSDEEP | `12288:J2zSQ77fMJkRM9FuiHj9qUGr4j+vp09/EJOK9iI0CZN8g0az1CJgEJZW:J2ekRM9FhDAUGr46xDiwNgaztEJ` |
| ICON-DHASH | `0000000000000000` |

#### Technical Assessment

- The sample is tracked as `AsyncRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AsyncRAT_052_6c4306aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c4306aaf3ee171c85047784ac5211085e8c7f71219c6410af4dc21e8dff9d72"
    family = "AsyncRAT"
    file_name = "Revised PI.pdf.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:47:32"
  condition:
    hash.sha256(0, filesize) == "6c4306aaf3ee171c85047784ac5211085e8c7f71219c6410af4dc21e8dff9d72"
}
```

### Sample 53: `67fce842503d5619`

| Field | Value |
|---|---|
| SHA-256 | `67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670` |
| Family label | `Snowlight` |
| File name | `67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:41:08` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `66691d5a9f201249ab75e4f053ea1033` |
| SHA-1 | `6e7436d3a111fe0e54b2494443e5213b90f0b843` |
| SHA-256 | `67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670` |
| SHA3-384 | `f83596e36dfc4ec247d10fe839745b6cd76fb880ea5b8ec2ff5436fc8bd11b73296e12c352bee2460044c3fc426fadb1` |
| TLSH | `T170E17217E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw36JheuhiK5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbKJhAEZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_053_67fce842
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670"
    family = "Snowlight"
    file_name = "67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:41:08"
  condition:
    hash.sha256(0, filesize) == "67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670"
}
```

### Sample 54: `b28e83e5cb987f0f`

| Field | Value |
|---|---|
| SHA-256 | `b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27` |
| Family label | `Mirai` |
| File name | `b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:40:56` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa82cfe3b347e22ecf6f769e1a00c004` |
| SHA-1 | `4bacbf96c50819649013711efdd2138cd9d66507` |
| SHA-256 | `b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27` |
| SHA3-384 | `3159ffca8c7110459b5476fd09028483e82cd41e8adb64a2b19b831d9262bccec24c157ce32fdc75a13aa73c0c957f03` |
| TLSH | `T136E16207E2D5CE72D8CD133846931749213AC86EAB83EF03650C19A9EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFS146Jwz7cSym4S2ofahbpZiQ:fsue7c9JSFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_b28e83e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27"
    family = "Mirai"
    file_name = "b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:40:56"
  condition:
    hash.sha256(0, filesize) == "b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27"
}
```

### Sample 55: `841a13bf83cc45ea`

| Field | Value |
|---|---|
| SHA-256 | `841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d` |
| Family label | `Babadeda` |
| File name | `841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:39:22` |
| Reporter | `Tuxxin` |
| Tags | `Babadeda, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8668d72cced67886005df07520aeb2c3` |
| SHA-1 | `7c5d3538ae49ecee862ac56f84e1915a809fac92` |
| SHA-256 | `841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d` |
| SHA3-384 | `6b53179dd259c8a0fdfc90d477954b645bbf4eae50ba54947fe21dd894f1c0068ee7fc24d9ed3f1700993a813c3b0e0d` |
| IMPHASH | `2c5f2513605e48f2d8ea5440a870cb9e` |
| TLSH | `T193D5332AB56A97BBE6CA493403E73E0F96352B20A650DDE7C35E31435C029C8557F2F8` |
| SSDEEP | `49152:TS2T4Yyl7hJOD0hXRP98nb+XVk8xIx/+zyC3eftDuXF2MHW3aU2oDh4d:O3YyVhYD4XRP9XGn+h3Qta28fUbS` |

#### Technical Assessment

- The sample is tracked as `Babadeda` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Babadeda_055_841a13bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d"
    family = "Babadeda"
    file_name = "841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:39:22"
  condition:
    hash.sha256(0, filesize) == "841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d"
}
```

### Sample 56: `1d0f4d6862ddede5`

| Field | Value |
|---|---|
| SHA-256 | `1d0f4d6862ddede5ff9b302afe60b1168d167aca5022db86411af6ab734dec7b` |
| Family label | `unknown` |
| File name | `StaCraft.jar` |
| File type | `jar` |
| First seen | `2026-11-30 02:36:35` |
| Reporter | `KodaDr` |
| Tags | `Infostealer, jar, Minecraft, mod, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6345faec76b21a2e6fa26184f16cb67` |
| SHA-1 | `ff7b692c0c3e432e46cdc6786d59e0bd02622a36` |
| SHA-256 | `1d0f4d6862ddede5ff9b302afe60b1168d167aca5022db86411af6ab734dec7b` |
| SHA3-384 | `84b2fe4959e19d483821934cadbbf21acb0e26a2f07caccec41e2158ddc0ad0b46b558f2caab5d421a5d944e3f0d19cf` |
| TLSH | `T1862723177ED9E93DDE37597715C28182A43E20B8D80BD06E06E84886CE21D5B2752FFE` |
| SSDEEP | `393216:fCxrruE4EccyHPv1fXDT5fDbFuD+1nDBbZDxDrobFG7Un:fCNX4SylDTVX1n/xYb8+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_1d0f4d68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d0f4d6862ddede5ff9b302afe60b1168d167aca5022db86411af6ab734dec7b"
    family = "unknown"
    file_name = "StaCraft.jar"
    file_type = "jar"
    first_seen = "2026-11-30 02:36:35"
  condition:
    hash.sha256(0, filesize) == "1d0f4d6862ddede5ff9b302afe60b1168d167aca5022db86411af6ab734dec7b"
}
```

### Sample 57: `639d8b7d3c3cfac4`

| Field | Value |
|---|---|
| SHA-256 | `639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291` |
| Family label | `unknown` |
| File name | `639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:35:52` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4898df4078a85db7de42f2c0fbb71679` |
| SHA-1 | `497244ad3ede9bad6da5bd026cd7e9015012f512` |
| SHA-256 | `639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291` |
| SHA3-384 | `fa13d24a44693d55da21d49fbdd54300e81096f6ab21bf5efaf52095940e9b872f2938df8afc59a2603d16372fdef624` |
| TLSH | `T11FE14482BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsL8Lmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSv1g/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_639d8b7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291"
    family = "unknown"
    file_name = "639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:35:52"
  condition:
    hash.sha256(0, filesize) == "639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291"
}
```

### Sample 58: `37a873f7d10027ee`

| Field | Value |
|---|---|
| SHA-256 | `37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7` |
| Family label | `Mirai` |
| File name | `37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:34:24` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d3a17dd9e68c51d2d58f05b0a76ccf5` |
| SHA-1 | `abcd69043bad6c549504768e533d05796a64ae23` |
| SHA-256 | `37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7` |
| SHA3-384 | `86da20a102a8f5dc14c427ba1c62125f4b0e2b27ea9de7e109f5d018893a5c94fbffc2870fe160c4353dbaac7805f509` |
| TLSH | `T112F14356BAEBCD73CCAD233A07678714337588D2AB42AB13510C08752D835ECAD76AD1` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:yE/Fxnz9kUHnXE8Dts4WC4OUoKKoMEfO9Of721a5BI31BBghcxgPaFq1sqll:r/3R/774OmO0O9OfN+1B6hcPoLl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_37a873f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7"
    family = "Mirai"
    file_name = "37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:34:24"
  condition:
    hash.sha256(0, filesize) == "37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7"
}
```

### Sample 59: `0f71aaa14f6cd58a`

| Field | Value |
|---|---|
| SHA-256 | `0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac` |
| Family label | `unknown` |
| File name | `0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:34:19` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f15bfb9223546c4d1a3017bccfedd82` |
| SHA-1 | `92512d93b76984ea2f24e5947c9695547fd6706d` |
| SHA-256 | `0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac` |
| SHA3-384 | `e064dcbbb6d9186adb3751544581a07f93c5821a19d3ad397f5af46ace1b2be321aa2ba341104602d7e291288a07c31e` |
| IMPHASH | `e3e80a143805ea18936c8f612e25d363` |
| TLSH | `T1CDD63394A74056E4E4B7C23F55A3D132C9B2BD154322C6CB12E52B233E37AF19E743A9` |
| SSDEEP | `393216:iFOKd0yjPZE34J0R+mOARfqSoiHVBSC7VzCZtS8j:iU2+OCqAcziHVB/ZzKse` |
| ICON-DHASH | `b07272b2e0a46460` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_0f71aaa1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac"
    family = "unknown"
    file_name = "0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:34:19"
  condition:
    hash.sha256(0, filesize) == "0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac"
}
```

### Sample 60: `d9bffc817fd59dac`

| Field | Value |
|---|---|
| SHA-256 | `d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6` |
| Family label | `Snowlight` |
| File name | `d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:31:45` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7e1cd36e1f82b5a240b0540487379ca9` |
| SHA-1 | `533193089807f4301dbc89c8429e71ad37a25c45` |
| SHA-256 | `d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6` |
| SHA3-384 | `e63607cb677b359561ff5f7913c4235e26715bd5a4f08043455141dc06ebaab4f86211b07e0afd4cf24c07c6a2f63021` |
| TLSH | `T1ABE17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3SIJheuhiK5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb7JhAEZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_060_d9bffc81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6"
    family = "Snowlight"
    file_name = "d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:31:45"
  condition:
    hash.sha256(0, filesize) == "d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6"
}
```

### Sample 61: `0a90346ee849b409`

| Field | Value |
|---|---|
| SHA-256 | `0a90346ee849b40903a82098f87682788bd3ff27b0c85dc5617a1d4b59e5a7c2` |
| Family label | `Gafgyt` |
| File name | `sample` |
| File type | `elf` |
| First seen | `2026-11-30 02:31:39` |
| Reporter | `pickledrick` |
| Tags | `Gafgyt` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `753e346c208b92c7c90fbdbdcef043c2` |
| SHA-1 | `bff5636f77d863bba0d730d22f8d8e57657d8d01` |
| SHA-256 | `0a90346ee849b40903a82098f87682788bd3ff27b0c85dc5617a1d4b59e5a7c2` |
| SHA3-384 | `0e0220a40ee059d6f4d03a82ed48087c6a7176aa048d0a43e24873d8a1a771a4d1abf610dfd27bcd11e940733baf1e59` |
| TLSH | `T10B145B03F6A1A4B8D44AC1745B9F8272FBB9B0661325B69B17C6B7313E39C827B1D311` |
| TELFHASH | `t127816d04a798356957e55f029acc7e3f18e720d2669b1c9d43d88f872c76fc52a50c36` |
| SSDEEP | `3072:QKIWTLo6fAZBp44zDwAUC2SsFwnctN+Wfy3uv8sQImZbxYELuK:QKIWvKZEUDwJC2SkwcnE3uXnEj` |

#### Technical Assessment

- The sample is tracked as `Gafgyt` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Gafgyt_061_0a90346e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a90346ee849b40903a82098f87682788bd3ff27b0c85dc5617a1d4b59e5a7c2"
    family = "Gafgyt"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-11-30 02:31:39"
  condition:
    hash.sha256(0, filesize) == "0a90346ee849b40903a82098f87682788bd3ff27b0c85dc5617a1d4b59e5a7c2"
}
```

### Sample 62: `596bcf846b3b05d9`

| Field | Value |
|---|---|
| SHA-256 | `596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714` |
| Family label | `unknown` |
| File name | `596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:30:48` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27430eb1555d38e57302e0bf802c8cf9` |
| SHA-1 | `bf0fa3af74472bdd78ddacb31e5630c64f6f9dc6` |
| SHA-256 | `596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714` |
| SHA3-384 | `2413e708ff69818f7ec21eea6919ca336ec808654f7bbd35ccb19265a6e33dd00e89d17e533b1235e937efab9ed6ce7d` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T13256AF1473E81F5AD2BF8B79A4B0123193B0F803E221DBCF5586E5AD1D637828D51B6B` |
| SSDEEP | `49152:6bu3m2+zXYxzeBZh3vRryE/M+D4efhCSA/Bkj0yWtO+Sp96d7bsDExrRhMpl77JS:nfleBZh35mq34SAl5Sqd0AnWplBqEo` |
| ICON-DHASH | `70fcf2eaf898c070` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_596bcf84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714"
    family = "unknown"
    file_name = "596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:30:48"
  condition:
    hash.sha256(0, filesize) == "596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714"
}
```

### Sample 63: `508a949100e10d9c`

| Field | Value |
|---|---|
| SHA-256 | `508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf` |
| Family label | `Snowlight` |
| File name | `508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:29:29` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c64fa020507422027933c6707cdcdf5` |
| SHA-1 | `11e749c08cef84b7b7f8c2b69a6d9140bd9146f6` |
| SHA-256 | `508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf` |
| SHA3-384 | `fb41cf3be715c7cb835437755557cafb5f5fa255c505d9d0804c9fed186e487bc79a5cf3e371731b753bd9dad0b1708c` |
| TLSH | `T1E1E16207E2D5CD72D8CD133847931749213AC86EAB83EF03650C1A99EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFFk146Twz7cSym4S2ofahbpZiQ:fsue7cSwJsFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_063_508a9491
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf"
    family = "Snowlight"
    file_name = "508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:29:29"
  condition:
    hash.sha256(0, filesize) == "508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf"
}
```

### Sample 64: `b09d8041429d0430`

| Field | Value |
|---|---|
| SHA-256 | `b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e` |
| Family label | `SalatStealer` |
| File name | `b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:26:48` |
| Reporter | `Tuxxin` |
| Tags | `exe, SalatStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b1995cab2b786288ad4e61197d3d362` |
| SHA-1 | `bf8c66f9140b0a4ad2929cb60857e27e017eaf8d` |
| SHA-256 | `b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e` |
| SHA3-384 | `2656cd0fb6f97578fd00b68c1c0da5c96f525249d7d5016f8ba1e74a14e5db62ff06fa0580369bc639bd64b2b95c7eda` |
| IMPHASH | `deb1a5ab953cecaf5d0a20aff262aece` |
| TLSH | `T11516336766301FE8F63F96B494928429D36B7CA14E540BCB4B20AE577F336410E7B293` |
| SSDEEP | `98304:TpAMyffR/oziptIrHGoCT0njzWB5dYYp0m9x:CMuhoNSQjzWBvGw` |
| ICON-DHASH | `4db292f2d88cb40b` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_064_b09d8041
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e"
    family = "SalatStealer"
    file_name = "b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:26:48"
  condition:
    hash.sha256(0, filesize) == "b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e"
}
```

### Sample 65: `b3e222b50d9cf0bc`

| Field | Value |
|---|---|
| SHA-256 | `b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927` |
| Family label | `unknown` |
| File name | `b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:25:50` |
| Reporter | `Tuxxin` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cf04df304dc855385d6fd41c9fe3c62b` |
| SHA-1 | `eb72bf327760e7c77d1ed70603d00cfba41817a5` |
| SHA-256 | `b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927` |
| SHA3-384 | `64021faf02a1c29b84a60f3835d49c8d5abf122e5e3270763e2588e4a4783560af73fde3c8f63368402fec1be202ec5a` |
| IMPHASH | `ffeac39e38cc46c20817e0cead66d134` |
| TLSH | `T126467B81ED8681B3E70159385D76722AEE791B190F1479FBB3DE6E0EF066BE80471231` |
| SSDEEP | `49152:yQ2/0fcHQ9wYBgy6QPaDHHH0vqSlwGWA/BXTUnTnVrjaku32fFgj/gCTiDevSsc+:lAw9wYBnPmHnJGRqnTndl+P6nFVfG` |
| ICON-DHASH | `d4b4b2b2b29aa4d4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_b3e222b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927"
    family = "unknown"
    file_name = "b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:25:50"
  condition:
    hash.sha256(0, filesize) == "b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927"
}
```

### Sample 66: `b7689a7236e89e42`

| Field | Value |
|---|---|
| SHA-256 | `b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7` |
| Family label | `ACRStealer` |
| File name | `b7689a7236e89e42.bin` |
| File type | `exe` |
| First seen | `2026-11-30 02:24:57` |
| Reporter | `Tuxxin` |
| Tags | `acrstealer, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2bf29fc0b39fc56ca015b3bb40702276` |
| SHA-1 | `ca236907be97e16d01a866b8079245dc5438a946` |
| SHA-256 | `b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7` |
| SHA3-384 | `f3bce7bc56a1570b099749c8431e2a608b9af5f679b15d3a30ec8fa434bbfba1d1616fdfd00671d75346cc0d53f16c89` |
| IMPHASH | `7456f96ad733f826d1bc36c486ce8cab` |
| TLSH | `T17CF6F129639B02DBC366823069787361FD6DCA64A208CD7AD7ADD5BD3DB0C2E14C53E1` |
| SSDEEP | `393216:1tmhLMBm2D65UchUuessL6FZZNiv1cP1xH:3aLMBRumchUue/siv1o1B` |
| ICON-DHASH | `49416523235d4125` |

#### Technical Assessment

- The sample is tracked as `ACRStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ACRStealer_066_b7689a72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7"
    family = "ACRStealer"
    file_name = "b7689a7236e89e42.bin"
    file_type = "exe"
    first_seen = "2026-11-30 02:24:57"
  condition:
    hash.sha256(0, filesize) == "b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7"
}
```

### Sample 67: `1b08554ecd227a29`

| Field | Value |
|---|---|
| SHA-256 | `1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a` |
| Family label | `Snowlight` |
| File name | `1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:19:31` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0ade5d6a11e7d88b3f331987b3f10e2` |
| SHA-1 | `55ca1bb1baf1b216caa1641d9e6fd901edeb69d6` |
| SHA-256 | `1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a` |
| SHA3-384 | `99fb11dc77e24b5c2fb763f080baf55c132cb0caf480cf0c64474a2137d568db7a9362968964b52f2dc5c52d3f873076` |
| TLSH | `T19DE15207E2D5CE72D8CD133846935749213AC86EAB83AF03650C5999EE43BDC7A63752` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFB146Twz7cSym4S2ofahbpZiQ:fsue7ckJsFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_067_1b08554e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a"
    family = "Snowlight"
    file_name = "1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:31"
  condition:
    hash.sha256(0, filesize) == "1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a"
}
```

### Sample 68: `2315c6413d95bcfe`

| Field | Value |
|---|---|
| SHA-256 | `2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228` |
| Family label | `unknown` |
| File name | `2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:19:26` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab32b9cbdf064116efd9bba4a7bed165` |
| SHA-1 | `3570e4313c371ed5b77e520508c1dffa1b672586` |
| SHA-256 | `2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228` |
| SHA3-384 | `4f8e372ab7b19aaaf9666b3a28a462adc6961c3c3a7189fd1e6ea6d0d617eb190e3da5de11321318d005b25ff59bd0ba` |
| TLSH | `T19FE13482BED6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsgLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvNg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_2315c641
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228"
    family = "unknown"
    file_name = "2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:26"
  condition:
    hash.sha256(0, filesize) == "2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228"
}
```

### Sample 69: `d62fe85757b76d01`

| Field | Value |
|---|---|
| SHA-256 | `d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3` |
| Family label | `Snowlight` |
| File name | `d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:19:21` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c60bb3c7abf5ba71d72e95823a620c25` |
| SHA-1 | `c1be7842bce5af71ca9629d2691530e496d42389` |
| SHA-256 | `d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3` |
| SHA3-384 | `7269c4e24fc1f55056969072b523fd0820073413b7d966385b653787cdb3a036d69131f508b68ddd9c196e9a1491bdc6` |
| TLSH | `T112124147A2D1CE7FC8E813384457122472BBD47ADFA29713050C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf58lTTej6TNJ9VuNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTwTTfTpVidfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_069_d62fe857
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3"
    family = "Snowlight"
    file_name = "d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:21"
  condition:
    hash.sha256(0, filesize) == "d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3"
}
```

### Sample 70: `e582f99fe7f77b34`

| Field | Value |
|---|---|
| SHA-256 | `e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47` |
| Family label | `Snowlight` |
| File name | `e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:19:16` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00ab92716602e4fd3a3e84327dc47f1d` |
| SHA-1 | `9cd10956b3067ca6604e77f1a79081c4f903dee4` |
| SHA-256 | `e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47` |
| SHA3-384 | `16b17ab5275935d622a9c4abb3215356f73a0c163ded15af84677ddeebe56c36a88ff7073ddd0e0f284c42de48e449fb` |
| TLSH | `T1E6E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3DJheuhiJ5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbzJhAnZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_070_e582f99f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47"
    family = "Snowlight"
    file_name = "e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:16"
  condition:
    hash.sha256(0, filesize) == "e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47"
}
```

### Sample 71: `395c5fb75af4d24c`

| Field | Value |
|---|---|
| SHA-256 | `395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced` |
| Family label | `Snowlight` |
| File name | `395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:16:53` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12c3223a0f0933600bbed004d41b0ba5` |
| SHA-1 | `d26c4878af3482d6aebd5d6c08521a565f737032` |
| SHA-256 | `395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced` |
| SHA3-384 | `cdefb143dfc2a076f8ab615cbb8f7e8f21c788dd790357681fa72cfef92fe499bd67c4644e1c04264dec60182043421f` |
| TLSH | `T1D3E17117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3PJheuhiC5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcb/JhA8Zz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_071_395c5fb7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced"
    family = "Snowlight"
    file_name = "395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:16:53"
  condition:
    hash.sha256(0, filesize) == "395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced"
}
```

### Sample 72: `fff666d3cd90032b`

| Field | Value |
|---|---|
| SHA-256 | `fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f` |
| Family label | `Snowlight` |
| File name | `fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:16:49` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6667fe53c97d50fbabf935249496635f` |
| SHA-1 | `8b4f1cf765e7d07f888577591e09bc8df1a856c5` |
| SHA-256 | `fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f` |
| SHA3-384 | `8f5e86e3f3f01dd7ddcb461466bb8e9f384b2a31b183ced3fc165b940d710fa54603c992136716679e0e26dde54c70f1` |
| TLSH | `T1D9123047A2D0CE3FC8D953384467122472B794BEDF629713064915B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6XH5ML09V1J9G8Ym6q+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHQZMWT1YmMhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_072_fff666d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f"
    family = "Snowlight"
    file_name = "fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:16:49"
  condition:
    hash.sha256(0, filesize) == "fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f"
}
```

### Sample 73: `3c37ebd3e7fc3208`

| Field | Value |
|---|---|
| SHA-256 | `3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc` |
| Family label | `unknown` |
| File name | `3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:16:44` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f73af7e0178d71309ec2fbf0fb2bc32b` |
| SHA-1 | `bbd01dd04b8ac223a23a3637f22fa9d979198d09` |
| SHA-256 | `3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc` |
| SHA3-384 | `22163d1a4f57f6c395f45d92c0ff7479f18e95f0715877e829c34826910d047ecfa3b7a7777777c96e1f40b90d1100ad` |
| TLSH | `T1F9E13382BED6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsrLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvOg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_3c37ebd3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc"
    family = "unknown"
    file_name = "3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:16:44"
  condition:
    hash.sha256(0, filesize) == "3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc"
}
```

### Sample 74: `c8b1ddb60fc552ae`

| Field | Value |
|---|---|
| SHA-256 | `c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c` |
| Family label | `Snowlight` |
| File name | `c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:15:51` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74b05a91ca273fea9ee287b1aee898e8` |
| SHA-1 | `0143554f120dd986ef1e9715f9d1fd2c52e20367` |
| SHA-256 | `c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c` |
| SHA3-384 | `2662104519e2cd11585d23abd3d6d76fb05ba53acd45db4df28e78a54d92205b48fcc4b359d037c934c32cb8ab5ed47f` |
| TLSH | `T163E15207E2D5CD72D8CD133846931649213AC86EAA83EF03650C59A9EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFS146pwz7cSym4S2ofahbpZiQ:fsue7c9JyFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_074_c8b1ddb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c"
    family = "Snowlight"
    file_name = "c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:15:51"
  condition:
    hash.sha256(0, filesize) == "c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c"
}
```

### Sample 75: `0e6a3d6644242f3f`

| Field | Value |
|---|---|
| SHA-256 | `0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e` |
| Family label | `Snowlight` |
| File name | `0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:15:46` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `25bf9d89392b681d38e4ce9297c42179` |
| SHA-1 | `75b152a157bb5b918fe9b194a907fdff43ea98cf` |
| SHA-256 | `0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e` |
| SHA3-384 | `5b1c6399b25aa875d1dd755e9081e0a8fda9784d8a6552d79320ef6994fbf89076a7689da7bcef56eea3cfbaa6f9e0a0` |
| TLSH | `T1C3123F47A2D0CE3FC8D953384467122472B794BEDF629713064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6KH5ML09V1J9G8Ym2+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHNZMWT1YmrhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_075_0e6a3d66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e"
    family = "Snowlight"
    file_name = "0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:15:46"
  condition:
    hash.sha256(0, filesize) == "0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e"
}
```

### Sample 76: `117e2903975ef2ec`

| Field | Value |
|---|---|
| SHA-256 | `117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19` |
| Family label | `Snowlight` |
| File name | `117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:11:44` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4fda2db1fe6897b50316b5c94abc9d11` |
| SHA-1 | `eb4cdc3cb09b3a911fc0607e349b2554763a7ec4` |
| SHA-256 | `117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19` |
| SHA3-384 | `05ae7f821d51fe5be4dd86c0cfbd7304a7a5e357ab3be5ae589e6a018617a459696283f5c2055f147293a28f6331bc9d` |
| TLSH | `T19CE16117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3eJheuhilx5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbOJhAZZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_076_117e2903
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19"
    family = "Snowlight"
    file_name = "117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:11:44"
  condition:
    hash.sha256(0, filesize) == "117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19"
}
```

### Sample 77: `a1f47d503db193ed`

| Field | Value |
|---|---|
| SHA-256 | `a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1` |
| Family label | `Snowlight` |
| File name | `a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:10:48` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2ac537e2bd2454ba2da623ec3538a85` |
| SHA-1 | `75f57b036a1f29ffde9f346b28ba1ececa056dd8` |
| SHA-256 | `a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1` |
| SHA3-384 | `7518ff67c72e4b597d6a2575ee6c82409975fc8b0902670d2a5fbc90b08e2b94a97992c09c776eba030e1035003950a2` |
| TLSH | `T1F4126147A2D1CE7FC8E813384467122472BBD47ADFA29713050C65B66E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5UlTTej6TNJ9VtNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WT4TTfTpVddfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_077_a1f47d50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1"
    family = "Snowlight"
    file_name = "a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:10:48"
  condition:
    hash.sha256(0, filesize) == "a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1"
}
```

### Sample 78: `f5fd9a322b276b0d`

| Field | Value |
|---|---|
| SHA-256 | `f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1` |
| Family label | `unknown` |
| File name | `f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:10:43` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aaed09dad90562f599c8c2159ffa6240` |
| SHA-1 | `b11b38d0e035f860a4a3be4fc25079f0272f136c` |
| SHA-256 | `f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1` |
| SHA3-384 | `c99477ec6e1be7d0e55da4a44dbb85ff5d0ca037236a577df6542728c57901d6f92302746e7503ba40094b269f55142b` |
| TLSH | `T13FE12382BAD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsdLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvog/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_f5fd9a32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1"
    family = "unknown"
    file_name = "f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:10:43"
  condition:
    hash.sha256(0, filesize) == "f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1"
}
```

### Sample 79: `6efe95ccb0bd800d`

| Field | Value |
|---|---|
| SHA-256 | `6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45` |
| Family label | `unknown` |
| File name | `6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:09:26` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37e91f7f446f5ae009c5bb3fcb83284f` |
| SHA-1 | `9a01a6384b72bd359f5b342edb4782fc62aba35d` |
| SHA-256 | `6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45` |
| SHA3-384 | `a198e05bf264735ab13eeaf38696d64b992d97455fdc3de4ea68b016ae2fe3173c4512bc81f6f446c59187a0ea8b8cbc` |
| TLSH | `T114E12382BAD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AEC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsgLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvNg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_6efe95cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45"
    family = "unknown"
    file_name = "6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:09:26"
  condition:
    hash.sha256(0, filesize) == "6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45"
}
```

### Sample 80: `3f78644c166a636b`

| Field | Value |
|---|---|
| SHA-256 | `3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b` |
| Family label | `Snowlight` |
| File name | `3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:09:22` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cf4dcf14c543bae289d33be883b0d681` |
| SHA-1 | `3801b857566c89ea5df37bf2ffb85d4f06123add` |
| SHA-256 | `3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b` |
| SHA3-384 | `4022630bcc5c97bfe1e6c69102369d31d8aa3dc51f54c1c3694badc38f74ce28c83b1d8ef36cdf4599dda83d773d0bd8` |
| TLSH | `T1CA125147A2D1CE7FC8E813384457122472BBD47ADFA29713050C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf5AlTTej6TNJ9VPNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WTcTTfTpVbdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_080_3f78644c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b"
    family = "Snowlight"
    file_name = "3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:09:22"
  condition:
    hash.sha256(0, filesize) == "3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b"
}
```

### Sample 81: `62cf8a6851bfabca`

| Field | Value |
|---|---|
| SHA-256 | `62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168` |
| Family label | `Snowlight` |
| File name | `62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:09:18` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8535c7277b4e378e4fa862cffbdfe6bb` |
| SHA-1 | `527920b18a5e74d2e70d6c80f59d3e781c6e027f` |
| SHA-256 | `62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168` |
| SHA3-384 | `0d180b9954107dc391b194acd629c17619d04d09bf244776c0daedf788f02084ad0ed0234a827b1c5acb89035bc1ef0e` |
| TLSH | `T1FBE17117E2E2CD32D8D4137E55930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3SJheuhir5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbiJhAdZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_081_62cf8a68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168"
    family = "Snowlight"
    file_name = "62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:09:18"
  condition:
    hash.sha256(0, filesize) == "62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168"
}
```

### Sample 82: `4173a6d31842e5aa`

| Field | Value |
|---|---|
| SHA-256 | `4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699` |
| Family label | `unknown` |
| File name | `4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:06:48` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5706f826564a5ec3f3c48efc81d7344` |
| SHA-1 | `ca8e70bab2afe636de432c42625564d1d8995cde` |
| SHA-256 | `4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699` |
| SHA3-384 | `995108949d486d6fd9245a95db9aa42db4edbdb1f7003117d11504a9687323c44812b8191247ceb71af218877b431e97` |
| TLSH | `T1B2E13382B9D6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AACAD76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsiLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvHg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_4173a6d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699"
    family = "unknown"
    file_name = "4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:06:48"
  condition:
    hash.sha256(0, filesize) == "4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699"
}
```

### Sample 83: `d332a719eb658487`

| Field | Value |
|---|---|
| SHA-256 | `d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798` |
| Family label | `Snowlight` |
| File name | `d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:06:42` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2c8f74a0a8932d5f28152388f32688f` |
| SHA-1 | `5178d2f7ace8d80f2bb6999a9ec82b08a6f15e4c` |
| SHA-256 | `d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798` |
| SHA3-384 | `32d0f732be162c66fd62f07418d856c9917f27150a144df7b3dd5a004701867eaa826c0d9af88fff14737913770e6405` |
| TLSH | `T1DAE18217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3jJheuhi/5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbzJhARZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_083_d332a719
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798"
    family = "Snowlight"
    file_name = "d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:06:42"
  condition:
    hash.sha256(0, filesize) == "d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798"
}
```

### Sample 84: `db3cbae94dc917b6`

| Field | Value |
|---|---|
| SHA-256 | `db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478` |
| Family label | `Snowlight` |
| File name | `db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478.elf` |
| File type | `elf` |
| First seen | `2026-11-30 02:05:41` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51a6cc729ecab7d0e0bdfacfcbfde833` |
| SHA-1 | `b02ca0678be17ba1fbbff43e55c2b0bdb156800e` |
| SHA-256 | `db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478` |
| SHA3-384 | `7d447f50fa6f1976c663df744b575f6d06247e7d650a44ef61cd76e0ff6beb60a607c63cec7f77b497f6067747e5841b` |
| TLSH | `T189125147A2D1CE7FC8E813384467122472BBD47ADFA29713050C65766E923DC1E6DF8A` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `96:GjOTpJ4WHbHf51lTTej6TNJ9VWNddfs2oYJYoBSf7meaamBFBp8hBdZvZ4:G6z4WT9TTfTpVqdfs2So8f2Tr8h3` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_084_db3cbae9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478"
    family = "Snowlight"
    file_name = "db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:05:41"
  condition:
    hash.sha256(0, filesize) == "db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478"
}
```

### Sample 85: `7e87f9f253df6894`

| Field | Value |
|---|---|
| SHA-256 | `7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739` |
| Family label | `unknown` |
| File name | `7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:04:28` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fada8853810b7ec32a418b9f9dea3b02` |
| SHA-1 | `ccf1134ab207f14385f0acd570c941520593e17b` |
| SHA-256 | `7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739` |
| SHA3-384 | `e25fc4dc0cda0884ab7d9ddb23fd66554c2779480157f7638fcb85f0725ab233effb46ef66f05d84e41d6e9e25ed2153` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C0D4231563D8C11AE6BF4BF9F4BA41889738FE4A6A75C39B0E8240711C56B508EF1F93` |
| SSDEEP | `12288:kLRy7gP4ZJJa4Jd0k7OT4S/iiugNRb+FB9GfdI5vOqu4Lnyz:kLRyN7Jdd7OT41bgbb+ZuI5vO0Lyz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_7e87f9f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739"
    family = "unknown"
    file_name = "7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:04:28"
  condition:
    hash.sha256(0, filesize) == "7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739"
}
```

### Sample 86: `a7adb772eca2b2ed`

| Field | Value |
|---|---|
| SHA-256 | `a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06` |
| Family label | `Andromeda` |
| File name | `a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06.exe` |
| File type | `exe` |
| First seen | `2026-11-30 02:04:20` |
| Reporter | `Tuxxin` |
| Tags | `Andromeda, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b6690e298b5a8bae9b87fd6f378b750` |
| SHA-1 | `e5979a0cba5cb61c94c18fe5a1ae0b6ecd86196a` |
| SHA-256 | `a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06` |
| SHA3-384 | `f2e5141d83a047622f4c2cc423997350cef6eb0bff8ceb66c0d2ac9de46591b9359419db547ecb5058643d270f7f8aeb` |
| IMPHASH | `3eaa732d4dae53340f9646bdd85dac41` |
| TLSH | `T114552262B1C2C073E4A71935CCFA9BA1F53DB8291776858B7B801A0E7E72D52C705793` |
| SSDEEP | `24576:zNBIiKsvgZ/egIxVIldCkjWgyK344LH/xmgaXbOc8oFBv/X8r2BzpjgUKTjS:8EYZ/e9xVwdxj+8H/xKbaofv/sr2BzpL` |
| ICON-DHASH | `f0f0b2e8acb4b204` |

#### Technical Assessment

- The sample is tracked as `Andromeda` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Andromeda_086_a7adb772
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06"
    family = "Andromeda"
    file_name = "a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:04:20"
  condition:
    hash.sha256(0, filesize) == "a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06"
}
```

### Sample 87: `af44f7f68c812529`

| Field | Value |
|---|---|
| SHA-256 | `af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 01:48:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17ac2cc96d6bc21f322a59a5e3415f1a` |
| SHA-1 | `fe0d706162f5ffb5fc9c6804625f29a51915a46e` |
| SHA-256 | `af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707` |
| SHA3-384 | `7c90b504075cdd6eb44d3d7d7ed4e929377c492911b0ef68e950507feb84a68dbdba7350b7acdca23aaeb080ee10fb3c` |
| TLSH | `T1EB556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSz:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_087_af44f7f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 01:48:04"
  condition:
    hash.sha256(0, filesize) == "af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707"
}
```

### Sample 88: `bdc756be5348b345`

| Field | Value |
|---|---|
| SHA-256 | `bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a` |
| Family label | `AMOS` |
| File name | `macho_bdc756be5348.bin` |
| File type | `macho` |
| First seen | `2026-11-30 01:32:54` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1492ee3482cacfc9554868bb5cb777b7` |
| SHA-1 | `936dd32ef91f2fcba30727542740ae1e8aeb8269` |
| SHA-256 | `bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a` |
| SHA3-384 | `011177a7fb51df757ff962700bfea17a9f225dc82ac8b1545fbaaa7583034c00fc48f39ee530dba9d4349b2fdff6321b` |
| TLSH | `T1B33623005FAAD216D5E500379CC98F154A7036E1DE89ECD24366A2AB8E3A3D3775F0B7` |
| SSDEEP | `49152:R/XMeV0Tw/cQcqLUDBBfmLkbYUAHyDIVq+X0P0Tmv3y5jhSzW5lxc+4UO69k4kas:9/pI` |

#### Technical Assessment

- The sample is tracked as `AMOS` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AMOS_088_bdc756be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a"
    family = "AMOS"
    file_name = "macho_bdc756be5348.bin"
    file_type = "macho"
    first_seen = "2026-11-30 01:32:54"
  condition:
    hash.sha256(0, filesize) == "bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a"
}
```

### Sample 89: `599593cc7e19578a`

| Field | Value |
|---|---|
| SHA-256 | `599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17` |
| Family label | `unknown` |
| File name | `npa.apk` |
| File type | `apk` |
| First seen | `2026-11-30 01:17:30` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `528927a3368e577fafdc87d84a52773a` |
| SHA-1 | `040e445b04b31d91859066c42292cded181a7cca` |
| SHA-256 | `599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17` |
| SHA3-384 | `243454e503c4fcf3407aa7cbb58baac34c0a6a622f0e2ddf0b02387985317bd49f49ab3a80214e8e6f10730ec05d79f1` |
| TLSH | `T172672357FB88697AF4F3933554326721D60B9C258B63A28B9900323C68F76D05F99ECC` |
| SSDEEP | `786432:RNkLfnBJLOeCQ1Ysbcs7CGAmDMCzsUQyweq3i9H:RNQfn7CQ1tnWNssUMeqY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_599593cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17"
    family = "unknown"
    file_name = "npa.apk"
    file_type = "apk"
    first_seen = "2026-11-30 01:17:30"
  condition:
    hash.sha256(0, filesize) == "599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17"
}
```

### Sample 90: `39a2c421b8c59957`

| Field | Value |
|---|---|
| SHA-256 | `39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c` |
| Family label | `RemcosRAT` |
| File name | `PO_Revised v2.vbs` |
| File type | `vbs` |
| First seen | `2026-11-30 01:12:33` |
| Reporter | `threatcat_ch` |
| Tags | `RemcosRAT, vbs` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `57d88d28130d43cf50f1cce5aa6f99a7` |
| SHA-1 | `c3c85d21d00debf64f9f28f992d7a89604098b84` |
| SHA-256 | `39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c` |
| SHA3-384 | `7ae13434c0a4b5a303e91a6aed5c1a1534df3a5b4e9df1a1520a1abbab3a244d5b9e1d3d39671166dd94667908589c77` |
| TLSH | `T18F433B20DC5A0A3A8C0B1AFDBE190D66C6ECC15548F6A0FCAE9D632D141517CE7BE379` |
| SSDEEP | `768:T1eGKybvb9OkFmNhSVInsehm177BopNir37qswgpcpPrfj86q3Y:gG3n9nFwSVYsem13BGir3zw2c1Xso` |

#### Technical Assessment

- The sample is tracked as `RemcosRAT` by MalwareBazaar metadata.
- The observed artifact type is `vbs`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemcosRAT_090_39a2c421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c"
    family = "RemcosRAT"
    file_name = "PO_Revised v2.vbs"
    file_type = "vbs"
    first_seen = "2026-11-30 01:12:33"
  condition:
    hash.sha256(0, filesize) == "39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c"
}
```

### Sample 91: `cb6f9a560320b9d1`

| Field | Value |
|---|---|
| SHA-256 | `cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e` |
| Family label | `AMOS` |
| File name | `macho_cb6f9a560320.bin` |
| File type | `macho` |
| First seen | `2026-11-30 01:12:03` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9fb26c58c910930c8bf225415eecf8f` |
| SHA-1 | `b7d370c64b1cda9a7d44bb59ef4643cb1d31c519` |
| SHA-256 | `cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e` |
| SHA3-384 | `3b3cca6c29f558f086c4d4a3cab0f018e1102776657e7d59c26617f1176ca445939c1027c4565b026944b1bbe8db7c1e` |
| TLSH | `T19646220086BF12F4D4452931B8551F9966A82E91A8CCBFF75323DBE27D37A03A1B3536` |
| SSDEEP | `49152:Ek7pYjFUIol8WkZarFAzhJaDOSWL+3Fvx839KoorkSEZ61d0z5JAzM:0oi` |

#### Technical Assessment

- The sample is tracked as `AMOS` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AMOS_091_cb6f9a56
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e"
    family = "AMOS"
    file_name = "macho_cb6f9a560320.bin"
    file_type = "macho"
    first_seen = "2026-11-30 01:12:03"
  condition:
    hash.sha256(0, filesize) == "cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e"
}
```

### Sample 92: `2b46e3a255c844d1`

| Field | Value |
|---|---|
| SHA-256 | `2b46e3a255c844d14ab9a611d62a350071c22a2c17aeaca10980ef3c257b6d6c` |
| Family label | `AMOS` |
| File name | `macho_2b46e3a255c8.bin` |
| File type | `macho` |
| First seen | `2026-11-30 01:11:08` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b633dfadc6bd684c899c1c69c2fa529` |
| SHA-1 | `03b44ca7886a6ebf57e44e7771d6ca1a6c220c2d` |
| SHA-256 | `2b46e3a255c844d14ab9a611d62a350071c22a2c17aeaca10980ef3c257b6d6c` |
| SHA3-384 | `a1ec699bb77f107ec52318fdbdb096c1d37e85ac3baf7474c9d3e26c499c140a90888a0b99cddd5ea653764a127a7d5a` |
| TLSH | `T163361201E67726F9D4FD6072BC552F686B9065C18A18BDFA1231C7F66876B033BA7830` |
| SSDEEP | `49152:OsyQdtEMfwJ/OOfPXjbzz5PWcWW/t35L+lQZUNPf5bvF8llD9cTzca3j41S/t2c0:Ost2SNPRvFslJcTzca3G` |

#### Technical Assessment

- The sample is tracked as `AMOS` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AMOS_092_2b46e3a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b46e3a255c844d14ab9a611d62a350071c22a2c17aeaca10980ef3c257b6d6c"
    family = "AMOS"
    file_name = "macho_2b46e3a255c8.bin"
    file_type = "macho"
    first_seen = "2026-11-30 01:11:08"
  condition:
    hash.sha256(0, filesize) == "2b46e3a255c844d14ab9a611d62a350071c22a2c17aeaca10980ef3c257b6d6c"
}
```

### Sample 93: `5e21ad52d9db604e`

| Field | Value |
|---|---|
| SHA-256 | `5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f` |
| Family label | `unknown` |
| File name | `5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f` |
| File type | `elf` |
| First seen | `2026-11-30 01:09:15` |
| Reporter | `spydisec` |
| Tags | `cowrie, elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `43c7a57b44b54394e9a92e83964d4b24` |
| SHA-1 | `a1913c63dad0260568dc681a4c6c2b6c256aaafe` |
| SHA-256 | `5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f` |
| SHA3-384 | `13cf12110173f9923b35116eed235fa9c092765d0da601dcb762327732802cb137b04b30e3a326a7e0b0b40b0be24bc2` |
| TLSH | `T1DB518DA7AEE03A3FC80DDC315195D68A03FD125D535AAFB61350D408BF0668605C3B9C` |
| SSDEEP | `48:Xj2kkVtf58o9wGz/2yX+ZdSJLDiteOr3AtNWKOTQ:XakkHz/r+HSdDioOr3GNWKOU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_5e21ad52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f"
    family = "unknown"
    file_name = "5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f"
    file_type = "elf"
    first_seen = "2026-11-30 01:09:15"
  condition:
    hash.sha256(0, filesize) == "5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f"
}
```

### Sample 94: `e798ac1241a06184`

| Field | Value |
|---|---|
| SHA-256 | `e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5` |
| Family label | `unknown` |
| File name | `p2s_deface.linux.x86_64` |
| File type | `elf` |
| First seen | `2026-11-30 01:05:02` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a42483ac63d3e693861ad5e3e818e89b` |
| SHA-1 | `fc645071f08e9bdf8484727cb479be11c396800a` |
| SHA-256 | `e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5` |
| SHA3-384 | `2ad9d75e53f288d8503e34c106732d493a44df884bd217a8f9bb258c264e5472e03e73e356a94751a92b79692807dfd6` |
| TLSH | `T163363B07FC9555E9D0AED6308A6292537A71BC485B3023D33FA0F7282F76BD06AB9354` |
| TELFHASH | `t1d832287549bd34b4b696da20b362b474563719a122f838f55023ec94ffc1e806ce6c3b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:xWCcyuj7N07ohdr97yCT6PbTVZwP683qCSos5Ev7c/TPLy2LO3Y31Vfs5XXUe:Ixx7yYdpGlVZKfMEv7kzCufs5XXN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_e798ac12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5"
    family = "unknown"
    file_name = "p2s_deface.linux.x86_64"
    file_type = "elf"
    first_seen = "2026-11-30 01:05:02"
  condition:
    hash.sha256(0, filesize) == "e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5"
}
```

### Sample 95: `ab9b899f94743c7f`

| Field | Value |
|---|---|
| SHA-256 | `ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30` |
| Family label | `Mirai` |
| File name | `ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30` |
| File type | `elf` |
| First seen | `2026-11-30 01:01:16` |
| Reporter | `rickedz` |
| Tags | `downloader, elf, mipsel, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4968d52fc8c9b1a24533e52a70c82f04` |
| SHA-1 | `bd54534c2f2d7890fd648954602a507ac5bf5637` |
| SHA-256 | `ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30` |
| SHA3-384 | `5b8e2f9a73009d288f779e057515295d86f3fd6f5930099070de0ec8bf8b4e1725b171b414b13c61cb9d1a1509cd510c` |
| TLSH | `T12641F01E6F801F37DD66CC36054B27513ACC842BB16A63966334E960BD3FA05A7D38A8` |
| SSDEEP | `48:kff2MpnuDW3l6df9HOScTLmPkOTlFSXZM:kffHpnuq8f9uS4LmrTGJM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_ab9b899f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30"
    family = "Mirai"
    file_name = "ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30"
    file_type = "elf"
    first_seen = "2026-11-30 01:01:16"
  condition:
    hash.sha256(0, filesize) == "ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30"
}
```

### Sample 96: `1be38513b281da39`

| Field | Value |
|---|---|
| SHA-256 | `1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b` |
| Family label | `Mirai` |
| File name | `1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b` |
| File type | `elf` |
| First seen | `2026-11-30 00:58:54` |
| Reporter | `rickedz` |
| Tags | `elf, genericrxlb, mipsel, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa2db3a528b03dd97ebbe3a5b2154390` |
| SHA-1 | `854ad9cd5f67c5fc7c903c36235d3ef9f87ebdc9` |
| SHA-256 | `1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b` |
| SHA3-384 | `93acb0ddc077fb5c86fde188e4b118cf5793e7bd7ad88dac36473978f15111d8b2091f3a35d203eee46a2b6f18580ee4` |
| TLSH | `T1E521E55A1F801F27DEB2CD32159A27452ACC442BB16A73946234ED50B93FE55D3D38F8` |
| SSDEEP | `24:uY23H/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UT6:kff2MpnuDW3l6df9HOScT6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_1be38513
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b"
    family = "Mirai"
    file_name = "1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b"
    file_type = "elf"
    first_seen = "2026-11-30 00:58:54"
  condition:
    hash.sha256(0, filesize) == "1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b"
}
```

### Sample 97: `dc2b0d7ec0ca49ff`

| Field | Value |
|---|---|
| SHA-256 | `dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7` |
| Family label | `Mirai` |
| File name | `dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7` |
| File type | `elf` |
| First seen | `2026-11-30 00:57:15` |
| Reporter | `rickedz` |
| Tags | `downloader, elf, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0b9dafd540d5187000413bb0e7157eb` |
| SHA-1 | `719ce70afdba4eef1046105e3e87ac7fe0e252f9` |
| SHA-256 | `dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7` |
| SHA3-384 | `113dd3a9a6dfd85beaccc596793b33d7ab0bde065869904325642f79902b3acc1cc719b869fad3daab9ef4cc7b25dc99` |
| TLSH | `T1D841BC8A5F715EF8F559D93887374B35279A920842D04249E1ACDA405EC430D89AEBE9` |
| SSDEEP | `24:3u4dsgph8AmsiRD8AmyT/z2HdllPDMqtWB4u37I8pa8+Ddz3N9l5zBkEp7ilAGnc:exgpEuQ2H7m1ErD/9LuEp8nn2TqxMqs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_dc2b0d7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7"
    family = "Mirai"
    file_name = "dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7"
    file_type = "elf"
    first_seen = "2026-11-30 00:57:15"
  condition:
    hash.sha256(0, filesize) == "dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7"
}
```

### Sample 98: `6c3e6b81a0fff18d`

| Field | Value |
|---|---|
| SHA-256 | `6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564` |
| Family label | `Mirai` |
| File name | `6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564` |
| File type | `elf` |
| First seen | `2026-11-30 00:57:08` |
| Reporter | `rickedz` |
| Tags | `arm, elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `be375061c4401316469d688de2bd4545` |
| SHA-1 | `c87efbf25202cb6500780d2d1ea86b230234cf4f` |
| SHA-256 | `6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564` |
| SHA3-384 | `e5721140d73a1d25fbb6084c6902361d86d9c4f727f5ee3706ce2dbc789173668c2cf08e6789c6a99e17ebbc632c7608` |
| TLSH | `T1C231DCA1A7D09DBDC4F451BE9E5B4310B3799F00E1C77223870C636A6C1AE3CAD2744A` |
| TELFHASH | `t1cb900262474fbb68b245018048c90104c5e4e51b0460986145491c404852a107510210` |
| SSDEEP | `24:uTcRKGpa7Urz/jlfDZXK1hZVev3gRGaJ9ixBBuLlC9gjSqjS:uARKGpa7UrLZKs+JCBuUZqjS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_6c3e6b81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564"
    family = "Mirai"
    file_name = "6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564"
    file_type = "elf"
    first_seen = "2026-11-30 00:57:08"
  condition:
    hash.sha256(0, filesize) == "6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564"
}
```

### Sample 99: `ff8b55497aca7928`

| Field | Value |
|---|---|
| SHA-256 | `ff8b55497aca7928ed49f007d604e22d6f7a12f9338b93b84d606d86f76a480d` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-11-30 00:48:46` |
| Reporter | `abuserobot66609` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `890c21f3f37007392c221d8e3f7b84bd` |
| SHA-1 | `fb607cfe9b0f7ae60c23ecd56b6d390557ecc056` |
| SHA-256 | `ff8b55497aca7928ed49f007d604e22d6f7a12f9338b93b84d606d86f76a480d` |
| SHA3-384 | `00a1b7b9410eaf954835586d3b2731a48b12b19d37b85dea70eabc47123e99b6a480d85baf1e85db91ae1dea3e3f9e69` |
| TLSH | `T12DD05EDD3D2565329B46EF9333A2490E8418E1C51CECC758D449DEF6350DE81F02AA46` |
| SSDEEP | `3:TKH4vABFGRRX/pbHUq+Y1gdLjKMRLjXUU6Xp+Y1gdLjKMRLjXUUuGF1TVW1gdLjZ:h1R9p7GP7LArpGP7LAGFTDP7LAbZWvN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_ff8b5549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff8b55497aca7928ed49f007d604e22d6f7a12f9338b93b84d606d86f76a480d"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-11-30 00:48:46"
  condition:
    hash.sha256(0, filesize) == "ff8b55497aca7928ed49f007d604e22d6f7a12f9338b93b84d606d86f76a480d"
}
```

### Sample 100: `faa10f5c0ff16bd1`

| Field | Value |
|---|---|
| SHA-256 | `faa10f5c0ff16bd1f59271c7cefb05604fb94687b4ee0c375c4286e208e8e000` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-11-30 00:45:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `954bad13fc6a0e7d3106ce2c626aceed` |
| SHA-1 | `7d55b813690d155f4d2518dfbc665e12b97328a0` |
| SHA-256 | `faa10f5c0ff16bd1f59271c7cefb05604fb94687b4ee0c375c4286e208e8e000` |
| SHA3-384 | `828b3822f849f70bd4e1d9f17ce596ed44135683fe513764b7d5fdee71b204652769bf215da83deede84396e941ac09d` |
| TLSH | `T153556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS2:SDjxB4m5n8XlaPWi+d+a4TjxQP4A` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_100_faa10f5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "faa10f5c0ff16bd1f59271c7cefb05604fb94687b4ee0c375c4286e208e8e000"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 00:45:04"
  condition:
    hash.sha256(0, filesize) == "faa10f5c0ff16bd1f59271c7cefb05604fb94687b4ee0c375c4286e208e8e000"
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
 * Generated: 2026-11-30T08:40:57.371573+00:00
 */

rule MalwareBazaar_unknown_001_40cab1ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40cab1add62fad730ae58ca483801b5b6117b95474422b2b050be5e34964402f"
    family = "unknown"
    file_name = "ALGHANDIXNewXOrderXInquiry.xlam"
    file_type = "xlsx"
    first_seen = "2026-11-30 08:27:34"
  condition:
    hash.sha256(0, filesize) == "40cab1add62fad730ae58ca483801b5b6117b95474422b2b050be5e34964402f"
}

rule MalwareBazaar_unknown_002_bb8454cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb8454cbbe13a2b7d0488ed81d812891e23e6277fba7ee0dbb3687407af55774"
    family = "unknown"
    file_name = "IMAGES-REQUESTFORQUOTAIONRO-C-2729928275.28277279212828228276RFQ730038262CLOSINGDATE04-12-2026.img..exe"
    file_type = "exe"
    first_seen = "2026-11-30 08:20:10"
  condition:
    hash.sha256(0, filesize) == "bb8454cbbe13a2b7d0488ed81d812891e23e6277fba7ee0dbb3687407af55774"
}

rule MalwareBazaar_unknown_003_ef89dcd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea"
    family = "unknown"
    file_name = "ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea.bin"
    file_type = "exe"
    first_seen = "2026-11-30 08:16:35"
  condition:
    hash.sha256(0, filesize) == "ef89dcd50ffc665ac26cd213aab527d678bef2e03cd833d7ec7b097db3e130ea"
}

rule MalwareBazaar_unknown_004_5a9c99e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18"
    family = "unknown"
    file_name = "5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18.bin"
    file_type = "exe"
    first_seen = "2026-11-30 08:15:37"
  condition:
    hash.sha256(0, filesize) == "5a9c99e4a160fe66e04427c36ce0d9233e9aba9fac1919a805f0d7016cf84b18"
}

rule MalwareBazaar_unknown_005_3404fc5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3404fc5c9197bf9de2e9c7e1ae87d29bbcdeffec9622af87c9508e85faf6f35c"
    family = "unknown"
    file_name = "run"
    file_type = "sh"
    first_seen = "2026-11-30 07:56:28"
  condition:
    hash.sha256(0, filesize) == "3404fc5c9197bf9de2e9c7e1ae87d29bbcdeffec9622af87c9508e85faf6f35c"
}

rule MalwareBazaar_Prometei_006_190b3cc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "190b3cc590009328b2136c058dfd4d5acbc3ffe8ec355984f592f738499fd0f4"
    family = "Prometei"
    file_name = "zsvc"
    file_type = "elf"
    first_seen = "2026-11-30 07:55:43"
  condition:
    hash.sha256(0, filesize) == "190b3cc590009328b2136c058dfd4d5acbc3ffe8ec355984f592f738499fd0f4"
}

rule MalwareBazaar_Prometei_007_5005b95e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5005b95e96edc230810bc2d3274594575d61d850f8149b3c0e2a9acaecd262a6"
    family = "Prometei"
    file_name = "zsvc"
    file_type = "elf"
    first_seen = "2026-11-30 07:55:21"
  condition:
    hash.sha256(0, filesize) == "5005b95e96edc230810bc2d3274594575d61d850f8149b3c0e2a9acaecd262a6"
}

rule MalwareBazaar_unknown_008_bddbb78a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bddbb78a6dbc381e73999fbc2c9112d4a74fa3d64c160115c657d1ad1d4494e5"
    family = "unknown"
    file_name = "0x14DFAB44A28671E"
    file_type = "js"
    first_seen = "2026-11-30 07:50:11"
  condition:
    hash.sha256(0, filesize) == "bddbb78a6dbc381e73999fbc2c9112d4a74fa3d64c160115c657d1ad1d4494e5"
}

rule MalwareBazaar_unknown_009_8d2cbe08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d2cbe08fc5717b6d92fdb0319fd94f8d44d07af9678ddcbe0ed08ffae05da0a"
    family = "unknown"
    file_name = "app.jar"
    file_type = "jar"
    first_seen = "2026-11-30 07:46:52"
  condition:
    hash.sha256(0, filesize) == "8d2cbe08fc5717b6d92fdb0319fd94f8d44d07af9678ddcbe0ed08ffae05da0a"
}

rule MalwareBazaar_unknown_010_f6ed84d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f6ed84d313ceb92fa9a883513fd89ad5d01a80201dffb3d5b70e2f26626da5ba"
    family = "unknown"
    file_name = "macho_f6ed84d313ce.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:44:13"
  condition:
    hash.sha256(0, filesize) == "f6ed84d313ceb92fa9a883513fd89ad5d01a80201dffb3d5b70e2f26626da5ba"
}

rule MalwareBazaar_unknown_011_ffd07729
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe"
    family = "unknown"
    file_name = "ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe.exe"
    file_type = "exe"
    first_seen = "2026-11-30 07:25:58"
  condition:
    hash.sha256(0, filesize) == "ffd07729f36cf31f363b003bcbfc1d77487b7d8209897b26558bd15c6da766fe"
}

rule MalwareBazaar_unknown_012_03ca01fd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03ca01fd295c210a75d527d02a81f088b8d5edd6d3694f382298045e75912127"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-11-30 07:23:25"
  condition:
    hash.sha256(0, filesize) == "03ca01fd295c210a75d527d02a81f088b8d5edd6d3694f382298045e75912127"
}

rule MalwareBazaar_unknown_013_a8a0364b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8a0364b903d4f9d6846438b1a2c6ecb6bd2eb3b81d06705bcf28456f6d6a435"
    family = "unknown"
    file_name = "日本年金機構.apk"
    file_type = "apk"
    first_seen = "2026-11-30 07:08:59"
  condition:
    hash.sha256(0, filesize) == "a8a0364b903d4f9d6846438b1a2c6ecb6bd2eb3b81d06705bcf28456f6d6a435"
}

rule MalwareBazaar_unknown_014_bdebb367
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdebb3677c1545e01df955e5139e616f74ff5ab6930c9dfb481e5b88a684ca25"
    family = "unknown"
    file_name = "macho_bdebb3677c15.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:07:39"
  condition:
    hash.sha256(0, filesize) == "bdebb3677c1545e01df955e5139e616f74ff5ab6930c9dfb481e5b88a684ca25"
}

rule MalwareBazaar_unknown_015_6cd1fa43
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6cd1fa437ccec6d96f5852b81e1f71099bc43f47742cb003001aee1f3502ed30"
    family = "unknown"
    file_name = "macho_6cd1fa437cce.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:06:46"
  condition:
    hash.sha256(0, filesize) == "6cd1fa437ccec6d96f5852b81e1f71099bc43f47742cb003001aee1f3502ed30"
}

rule MalwareBazaar_unknown_016_5124995a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5124995a6427fad6c7d21b8374e3eba24f5e93a0d1e9858bd7754337ac426e7d"
    family = "unknown"
    file_name = "macho_5124995a6427.bin"
    file_type = "macho"
    first_seen = "2026-11-30 07:06:11"
  condition:
    hash.sha256(0, filesize) == "5124995a6427fad6c7d21b8374e3eba24f5e93a0d1e9858bd7754337ac426e7d"
}

rule MalwareBazaar_RemcosRAT_017_f7949bbb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4"
    family = "RemcosRAT"
    file_name = "C6140D.exe"
    file_type = "exe"
    first_seen = "2026-11-30 06:50:50"
  condition:
    hash.sha256(0, filesize) == "f7949bbb3cfc02171c17eacb0b6d07a125567037a36adce4f175796670a9d7f4"
}

rule MalwareBazaar_XWorm_018_57f86505
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57f86505e11a849d3d83b8765955d7c96e9b05e7561117ab09ff6b0df07f07bb"
    family = "XWorm"
    file_name = "2025 & 2026 employee performance list.JS"
    file_type = "js"
    first_seen = "2026-11-30 06:49:10"
  condition:
    hash.sha256(0, filesize) == "57f86505e11a849d3d83b8765955d7c96e9b05e7561117ab09ff6b0df07f07bb"
}

rule MalwareBazaar_Prometei_019_2e2e2ebf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e2e2ebf65f77f59cac9624117d6990a70962f4e1f2b705cedc0cb1b3ff6221a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:38:05"
  condition:
    hash.sha256(0, filesize) == "2e2e2ebf65f77f59cac9624117d6990a70962f4e1f2b705cedc0cb1b3ff6221a"
}

rule MalwareBazaar_Prometei_020_b176d68b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b176d68b7eef4a76c33b11253fda84d047a8866ea769285133f893a4ec1561b9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:27"
  condition:
    hash.sha256(0, filesize) == "b176d68b7eef4a76c33b11253fda84d047a8866ea769285133f893a4ec1561b9"
}

rule MalwareBazaar_Mirai_021_3a782759
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a782759f27c20f230f73a094f0e81359f5df97ac6fed027f64f9ff69f08a150"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:23"
  condition:
    hash.sha256(0, filesize) == "3a782759f27c20f230f73a094f0e81359f5df97ac6fed027f64f9ff69f08a150"
}

rule MalwareBazaar_Mirai_022_d6aff05f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6aff05ff353c1b1ce6c4972f409bab29b9e7073f63875272580ef87d4041c26"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:21"
  condition:
    hash.sha256(0, filesize) == "d6aff05ff353c1b1ce6c4972f409bab29b9e7073f63875272580ef87d4041c26"
}

rule MalwareBazaar_Mirai_023_b5fb202a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b5fb202a6b53aa1cbfda95490a8494925c922f6cdaa00e36c1bac915f3527fc7"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:18"
  condition:
    hash.sha256(0, filesize) == "b5fb202a6b53aa1cbfda95490a8494925c922f6cdaa00e36c1bac915f3527fc7"
}

rule MalwareBazaar_Mirai_024_31d2fe78
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "31d2fe78b8662817cf60d4258b50a005c0e902dc09ab438175cfe1ed99de3ec4"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:16"
  condition:
    hash.sha256(0, filesize) == "31d2fe78b8662817cf60d4258b50a005c0e902dc09ab438175cfe1ed99de3ec4"
}

rule MalwareBazaar_Mirai_025_1f7df08f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1f7df08f35a7da52ed66040be1d0debc6f17a11f4d854281fe8c05a29e98182d"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:13"
  condition:
    hash.sha256(0, filesize) == "1f7df08f35a7da52ed66040be1d0debc6f17a11f4d854281fe8c05a29e98182d"
}

rule MalwareBazaar_Mirai_026_448e1d3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b"
    family = "Mirai"
    file_name = "aarch64"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:11"
  condition:
    hash.sha256(0, filesize) == "448e1d3b71e0b6549c8dd7bf522f10e58b0d98d4e28f46b4b52cd5141dff932b"
}

rule MalwareBazaar_Mirai_027_07d54622
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07d54622482b47f957054816c938ede22ad5dc461651544a644c009a7ad8d2c6"
    family = "Mirai"
    file_name = "armv7"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:08"
  condition:
    hash.sha256(0, filesize) == "07d54622482b47f957054816c938ede22ad5dc461651544a644c009a7ad8d2c6"
}

rule MalwareBazaar_unknown_028_36e35deb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36e35deb384549cc774aae605ed167c29463efc41f61d322378fba3e855a16ce"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:35:05"
  condition:
    hash.sha256(0, filesize) == "36e35deb384549cc774aae605ed167c29463efc41f61d322378fba3e855a16ce"
}

rule MalwareBazaar_Prometei_029_fb7d887b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb7d887b55de412c7c12d696dde91eb02aba47fc82fd34caae80e56540a276b2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:34:05"
  condition:
    hash.sha256(0, filesize) == "fb7d887b55de412c7c12d696dde91eb02aba47fc82fd34caae80e56540a276b2"
}

rule MalwareBazaar_CoinMiner_030_4c60bfd3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2"
    family = "CoinMiner"
    file_name = "agent-linux"
    file_type = "elf"
    first_seen = "2026-11-30 06:31:04"
  condition:
    hash.sha256(0, filesize) == "4c60bfd30850058f06a8b4e51b939bccc3824284da1c0b1d0037c373c18c7bd2"
}

rule MalwareBazaar_Prometei_031_905e3e33
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "905e3e33020e95d96251555a7b72d6fc213e998ac0596fe6f8ecffcc438a353d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:28:04"
  condition:
    hash.sha256(0, filesize) == "905e3e33020e95d96251555a7b72d6fc213e998ac0596fe6f8ecffcc438a353d"
}

rule MalwareBazaar_Prometei_032_bf3c6c14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf3c6c14241288a10945d3a6d6395ce395164f419581d96a4c84dac790839c15"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:25:04"
  condition:
    hash.sha256(0, filesize) == "bf3c6c14241288a10945d3a6d6395ce395164f419581d96a4c84dac790839c15"
}

rule MalwareBazaar_Prometei_033_efc4e760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efc4e760b89bfccefbc21a9ae89d025f8e51603a700c410aefbc4d52dc2b8de7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:23:04"
  condition:
    hash.sha256(0, filesize) == "efc4e760b89bfccefbc21a9ae89d025f8e51603a700c410aefbc4d52dc2b8de7"
}

rule MalwareBazaar_Mirai_034_4f60e990
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f60e990697e15010e3a60813b4ecce724a2a107659e3139bcd4e9ffdc1d695e"
    family = "Mirai"
    file_name = "most-arm"
    file_type = "elf"
    first_seen = "2026-11-30 06:18:04"
  condition:
    hash.sha256(0, filesize) == "4f60e990697e15010e3a60813b4ecce724a2a107659e3139bcd4e9ffdc1d695e"
}

rule MalwareBazaar_Prometei_035_49d296f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49d296f9b03958be34e1dbf34e88d23681e774b11f3d60dbe5ce1cc4c0b00791"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:08:04"
  condition:
    hash.sha256(0, filesize) == "49d296f9b03958be34e1dbf34e88d23681e774b11f3d60dbe5ce1cc4c0b00791"
}

rule MalwareBazaar_unknown_036_f64f6cda
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0"
    family = "unknown"
    file_name = "f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0"
    file_type = "sh"
    first_seen = "2026-11-30 06:02:02"
  condition:
    hash.sha256(0, filesize) == "f64f6cdaf3859d63043afdec139d3229473007dc6ad5cfbbced2bbe6659d8ff0"
}

rule MalwareBazaar_Mirai_037_81dde797
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe"
    family = "Mirai"
    file_name = "81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe"
    file_type = "elf"
    first_seen = "2026-11-30 06:01:59"
  condition:
    hash.sha256(0, filesize) == "81dde79777903ff685826b2a3bd93211b74857e5a5e1f306aad858658d4f64fe"
}

rule MalwareBazaar_Prometei_038_518ab34b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "518ab34b7e475340a1427447ec672ff25d19e7c5037a06b5801bbdecdc2bde67"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 06:00:05"
  condition:
    hash.sha256(0, filesize) == "518ab34b7e475340a1427447ec672ff25d19e7c5037a06b5801bbdecdc2bde67"
}

rule MalwareBazaar_unknown_039_705078ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3"
    family = "unknown"
    file_name = "GoXLR-Setup.exe"
    file_type = "exe"
    first_seen = "2026-11-30 05:58:20"
  condition:
    hash.sha256(0, filesize) == "705078aefabbab8f0047a5747a0765523c1b5ee8a29744b741b678b78cea27a3"
}

rule MalwareBazaar_Mirai_040_2b595085
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f"
    family = "Mirai"
    file_name = "2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f"
    file_type = "elf"
    first_seen = "2026-11-30 05:52:59"
  condition:
    hash.sha256(0, filesize) == "2b5950851cbfdee381725279cb0648965bf985055aeb75af64d3d86315575c6f"
}

rule MalwareBazaar_SalatStealer_041_bf159a15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf159a152ba0e9710e0994c61b7d04ba14d7b6031ed5306ee46d59731aa90534"
    family = "SalatStealer"
    file_name = "bf159a152ba0e971.bin"
    file_type = "bat"
    first_seen = "2026-11-30 05:23:49"
  condition:
    hash.sha256(0, filesize) == "bf159a152ba0e9710e0994c61b7d04ba14d7b6031ed5306ee46d59731aa90534"
}

rule MalwareBazaar_RemcosRAT_042_8767c589
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8767c5890582350ec460153baea251ff56dc3b579177c7f897ffb2b936d7f875"
    family = "RemcosRAT"
    file_name = "Illiteral.vbs"
    file_type = "vbs"
    first_seen = "2026-11-30 04:55:28"
  condition:
    hash.sha256(0, filesize) == "8767c5890582350ec460153baea251ff56dc3b579177c7f897ffb2b936d7f875"
}

rule MalwareBazaar_unknown_043_c857a957
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c857a95736794b28ffda64f24f824b81ace9bb6b17ef310155fbeae04127b10d"
    family = "unknown"
    file_name = "kyoukaikenpo.apk"
    file_type = "apk"
    first_seen = "2026-11-30 04:44:07"
  condition:
    hash.sha256(0, filesize) == "c857a95736794b28ffda64f24f824b81ace9bb6b17ef310155fbeae04127b10d"
}

rule MalwareBazaar_RemcosRAT_044_fbb170a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbb170a1d11711c3c898f0dccb5be976ab5c2fe87af566814238c7e7d1374cd7"
    family = "RemcosRAT"
    file_name = "INVOICE_002894.vbs"
    file_type = "vbs"
    first_seen = "2026-11-30 04:26:05"
  condition:
    hash.sha256(0, filesize) == "fbb170a1d11711c3c898f0dccb5be976ab5c2fe87af566814238c7e7d1374cd7"
}

rule MalwareBazaar_unknown_045_ef4033e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e"
    family = "unknown"
    file_name = "ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e"
    file_type = "elf"
    first_seen = "2026-11-30 04:08:34"
  condition:
    hash.sha256(0, filesize) == "ef4033e5aa5ae3a75d8b70f4f891dc24e60a113c843e9e8961b6d919577dde8e"
}

rule MalwareBazaar_unknown_046_f603db5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f603db5a10c3d477355b0949c68ca2c8cfc9fbeae8bd2fc334759bd43d810b6c"
    family = "unknown"
    file_name = "TEPCO.apk"
    file_type = "apk"
    first_seen = "2026-11-30 04:03:21"
  condition:
    hash.sha256(0, filesize) == "f603db5a10c3d477355b0949c68ca2c8cfc9fbeae8bd2fc334759bd43d810b6c"
}

rule MalwareBazaar_WARDENStealer_047_bd60e521
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641"
    family = "WARDENStealer"
    file_name = "bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641.exe"
    file_type = "exe"
    first_seen = "2026-11-30 03:54:19"
  condition:
    hash.sha256(0, filesize) == "bd60e52192ff48d78628990704ee25a971f31ed23c95079458f62f2c4c1f6641"
}

rule MalwareBazaar_unknown_048_27a93a49
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27a93a49e9cab8013f24ad899da720e41fdad682e41bd29e73af1d40bfe5c1f4"
    family = "unknown"
    file_name = "kworker_u8"
    file_type = "elf"
    first_seen = "2026-11-30 03:40:55"
  condition:
    hash.sha256(0, filesize) == "27a93a49e9cab8013f24ad899da720e41fdad682e41bd29e73af1d40bfe5c1f4"
}

rule MalwareBazaar_unknown_049_37366ea6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f"
    family = "unknown"
    file_name = "37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f"
    file_type = "elf"
    first_seen = "2026-11-30 03:39:05"
  condition:
    hash.sha256(0, filesize) == "37366ea65c09c15a13f5fec50205a5af044aadcbbc29995d6508df968aae2b9f"
}

rule MalwareBazaar_Mirai_050_eaa8897b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eaa8897b9977788a2caff004fb75e3ee0b90728a262a0b44e9a2a2b2dfb0252d"
    family = "Mirai"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-11-30 03:01:41"
  condition:
    hash.sha256(0, filesize) == "eaa8897b9977788a2caff004fb75e3ee0b90728a262a0b44e9a2a2b2dfb0252d"
}

rule MalwareBazaar_unknown_051_6a672c90
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85"
    family = "unknown"
    file_name = "6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85"
    file_type = "elf"
    first_seen = "2026-11-30 02:53:57"
  condition:
    hash.sha256(0, filesize) == "6a672c90dbc90b89782818609bf012d4cf8bb51c3d299f3f61fc3db5355e8b85"
}

rule MalwareBazaar_AsyncRAT_052_6c4306aa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c4306aaf3ee171c85047784ac5211085e8c7f71219c6410af4dc21e8dff9d72"
    family = "AsyncRAT"
    file_name = "Revised PI.pdf.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:47:32"
  condition:
    hash.sha256(0, filesize) == "6c4306aaf3ee171c85047784ac5211085e8c7f71219c6410af4dc21e8dff9d72"
}

rule MalwareBazaar_Snowlight_053_67fce842
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670"
    family = "Snowlight"
    file_name = "67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:41:08"
  condition:
    hash.sha256(0, filesize) == "67fce842503d561934d09ce85f7300a68e9676a66088e44352c221c2c4427670"
}

rule MalwareBazaar_Mirai_054_b28e83e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27"
    family = "Mirai"
    file_name = "b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:40:56"
  condition:
    hash.sha256(0, filesize) == "b28e83e5cb987f0f234fa60811ab78dff82e8f8312a794438e4112387b6c6a27"
}

rule MalwareBazaar_Babadeda_055_841a13bf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d"
    family = "Babadeda"
    file_name = "841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:39:22"
  condition:
    hash.sha256(0, filesize) == "841a13bf83cc45eaaa0d090f8f699e494e357f936b156d4ca66381d625c4fe8d"
}

rule MalwareBazaar_unknown_056_1d0f4d68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d0f4d6862ddede5ff9b302afe60b1168d167aca5022db86411af6ab734dec7b"
    family = "unknown"
    file_name = "StaCraft.jar"
    file_type = "jar"
    first_seen = "2026-11-30 02:36:35"
  condition:
    hash.sha256(0, filesize) == "1d0f4d6862ddede5ff9b302afe60b1168d167aca5022db86411af6ab734dec7b"
}

rule MalwareBazaar_unknown_057_639d8b7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291"
    family = "unknown"
    file_name = "639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:35:52"
  condition:
    hash.sha256(0, filesize) == "639d8b7d3c3cfac4030e30833a80c979ac1341d077a5cec6030bbeb736bea291"
}

rule MalwareBazaar_Mirai_058_37a873f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7"
    family = "Mirai"
    file_name = "37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:34:24"
  condition:
    hash.sha256(0, filesize) == "37a873f7d10027ee180809765160ae45088d8a2d737be7e95e9ea5e3a74ffbc7"
}

rule MalwareBazaar_unknown_059_0f71aaa1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac"
    family = "unknown"
    file_name = "0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:34:19"
  condition:
    hash.sha256(0, filesize) == "0f71aaa14f6cd58a911180356df63338a64ae48f2909025fd472ab7bb76b9cac"
}

rule MalwareBazaar_Snowlight_060_d9bffc81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6"
    family = "Snowlight"
    file_name = "d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:31:45"
  condition:
    hash.sha256(0, filesize) == "d9bffc817fd59dacec45bc6399e8cf32bdd024401c2e285b7218af7797b803f6"
}

rule MalwareBazaar_Gafgyt_061_0a90346e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a90346ee849b40903a82098f87682788bd3ff27b0c85dc5617a1d4b59e5a7c2"
    family = "Gafgyt"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-11-30 02:31:39"
  condition:
    hash.sha256(0, filesize) == "0a90346ee849b40903a82098f87682788bd3ff27b0c85dc5617a1d4b59e5a7c2"
}

rule MalwareBazaar_unknown_062_596bcf84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714"
    family = "unknown"
    file_name = "596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:30:48"
  condition:
    hash.sha256(0, filesize) == "596bcf846b3b05d9698252d0e0f29f5c4f2e82a90ff4fe7530b80784256c3714"
}

rule MalwareBazaar_Snowlight_063_508a9491
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf"
    family = "Snowlight"
    file_name = "508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:29:29"
  condition:
    hash.sha256(0, filesize) == "508a949100e10d9c4f718f99a6259ec105ddf6fa8b8fb4d8e31d7875f1ffd4cf"
}

rule MalwareBazaar_SalatStealer_064_b09d8041
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e"
    family = "SalatStealer"
    file_name = "b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:26:48"
  condition:
    hash.sha256(0, filesize) == "b09d8041429d0430bea296a5f1488dcb95f6b2cc9fe7d2e38d7255fc92ae912e"
}

rule MalwareBazaar_unknown_065_b3e222b5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927"
    family = "unknown"
    file_name = "b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:25:50"
  condition:
    hash.sha256(0, filesize) == "b3e222b50d9cf0bcb96ab4a8f22471e0b09c4feb29a6b3dda06d30448441f927"
}

rule MalwareBazaar_ACRStealer_066_b7689a72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7"
    family = "ACRStealer"
    file_name = "b7689a7236e89e42.bin"
    file_type = "exe"
    first_seen = "2026-11-30 02:24:57"
  condition:
    hash.sha256(0, filesize) == "b7689a7236e89e426a5abd86a2c15972a145854f6785ab6184d88012a52ba6d7"
}

rule MalwareBazaar_Snowlight_067_1b08554e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a"
    family = "Snowlight"
    file_name = "1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:31"
  condition:
    hash.sha256(0, filesize) == "1b08554ecd227a296c74bace3b2c69403cc0d3b5398c378775ef11e3e3eaf14a"
}

rule MalwareBazaar_unknown_068_2315c641
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228"
    family = "unknown"
    file_name = "2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:26"
  condition:
    hash.sha256(0, filesize) == "2315c6413d95bcfe084a7bfd6ddc7037f4cf0855b5431ff7c9be09427b068228"
}

rule MalwareBazaar_Snowlight_069_d62fe857
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3"
    family = "Snowlight"
    file_name = "d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:21"
  condition:
    hash.sha256(0, filesize) == "d62fe85757b76d012e7ad1d2db9903190ae64603999008d47829b4251c137cf3"
}

rule MalwareBazaar_Snowlight_070_e582f99f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47"
    family = "Snowlight"
    file_name = "e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:19:16"
  condition:
    hash.sha256(0, filesize) == "e582f99fe7f77b340ed7d0ad701e0c1585b0d843ff393a9e4514b0bd82176b47"
}

rule MalwareBazaar_Snowlight_071_395c5fb7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced"
    family = "Snowlight"
    file_name = "395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:16:53"
  condition:
    hash.sha256(0, filesize) == "395c5fb75af4d24ce64ea0c9cd61321282551e20de7d422d00d55ee1f7b5cced"
}

rule MalwareBazaar_Snowlight_072_fff666d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f"
    family = "Snowlight"
    file_name = "fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:16:49"
  condition:
    hash.sha256(0, filesize) == "fff666d3cd90032b6112ed3f32fd7d08a8de4807645e11e064baa9153a1ef91f"
}

rule MalwareBazaar_unknown_073_3c37ebd3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc"
    family = "unknown"
    file_name = "3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:16:44"
  condition:
    hash.sha256(0, filesize) == "3c37ebd3e7fc32080b9de06cb82c44545220bc2f4f78e41f5f0c2b8091d1fcdc"
}

rule MalwareBazaar_Snowlight_074_c8b1ddb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c"
    family = "Snowlight"
    file_name = "c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:15:51"
  condition:
    hash.sha256(0, filesize) == "c8b1ddb60fc552aef4d787c8888b52cabbf74a62fd4ea80810a7b19014aa1a3c"
}

rule MalwareBazaar_Snowlight_075_0e6a3d66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e"
    family = "Snowlight"
    file_name = "0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:15:46"
  condition:
    hash.sha256(0, filesize) == "0e6a3d6644242f3ffa8935f482dc5e67560f19b0b90fd9f33efc9447b496d95e"
}

rule MalwareBazaar_Snowlight_076_117e2903
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19"
    family = "Snowlight"
    file_name = "117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:11:44"
  condition:
    hash.sha256(0, filesize) == "117e2903975ef2ecd2cfbff0555a640fd23b3d3fb968e43ca3c59ae981457d19"
}

rule MalwareBazaar_Snowlight_077_a1f47d50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1"
    family = "Snowlight"
    file_name = "a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:10:48"
  condition:
    hash.sha256(0, filesize) == "a1f47d503db193ede9868ff64791356c29fcdbbd23c6a185c482b5b5a4cd99c1"
}

rule MalwareBazaar_unknown_078_f5fd9a32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1"
    family = "unknown"
    file_name = "f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:10:43"
  condition:
    hash.sha256(0, filesize) == "f5fd9a322b276b0d72f9cc0b169a898dd720ad0b16910ef17dcb4ef2e00f35c1"
}

rule MalwareBazaar_unknown_079_6efe95cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45"
    family = "unknown"
    file_name = "6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:09:26"
  condition:
    hash.sha256(0, filesize) == "6efe95ccb0bd800da11e50bee41d213d306f0bbaa4f2dd53ebe9596ed612aa45"
}

rule MalwareBazaar_Snowlight_080_3f78644c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b"
    family = "Snowlight"
    file_name = "3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:09:22"
  condition:
    hash.sha256(0, filesize) == "3f78644c166a636b57b14e26aaa6c07ea9e4ad90045f859c36b0f9b98b1d585b"
}

rule MalwareBazaar_Snowlight_081_62cf8a68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168"
    family = "Snowlight"
    file_name = "62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:09:18"
  condition:
    hash.sha256(0, filesize) == "62cf8a6851bfabcac8bcbcb1864cd6c31600a11b34c611fe77bc94f63843d168"
}

rule MalwareBazaar_unknown_082_4173a6d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699"
    family = "unknown"
    file_name = "4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:06:48"
  condition:
    hash.sha256(0, filesize) == "4173a6d31842e5aa432ab5f66dce0b9e91b2d4a2ceb5e98dccfe7a4912581699"
}

rule MalwareBazaar_Snowlight_083_d332a719
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798"
    family = "Snowlight"
    file_name = "d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:06:42"
  condition:
    hash.sha256(0, filesize) == "d332a719eb6584875ff61253f98c8ccf6695b1539b9d9e9fde1c58d7513ec798"
}

rule MalwareBazaar_Snowlight_084_db3cbae9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478"
    family = "Snowlight"
    file_name = "db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478.elf"
    file_type = "elf"
    first_seen = "2026-11-30 02:05:41"
  condition:
    hash.sha256(0, filesize) == "db3cbae94dc917b6052033a6bf9139cd9ce49b427128225a3355cfb16fdf1478"
}

rule MalwareBazaar_unknown_085_7e87f9f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739"
    family = "unknown"
    file_name = "7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:04:28"
  condition:
    hash.sha256(0, filesize) == "7e87f9f253df6894f7ac4642ffb4266640365b748bb523f3bd575eb3c1842739"
}

rule MalwareBazaar_Andromeda_086_a7adb772
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06"
    family = "Andromeda"
    file_name = "a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06.exe"
    file_type = "exe"
    first_seen = "2026-11-30 02:04:20"
  condition:
    hash.sha256(0, filesize) == "a7adb772eca2b2ed104869bee3360d0126520dfbc1d728bf09c82077c120cb06"
}

rule MalwareBazaar_Prometei_087_af44f7f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 01:48:04"
  condition:
    hash.sha256(0, filesize) == "af44f7f68c8125291e680ab8ad808dac8d5ade7eee24b84b65373c007be21707"
}

rule MalwareBazaar_AMOS_088_bdc756be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a"
    family = "AMOS"
    file_name = "macho_bdc756be5348.bin"
    file_type = "macho"
    first_seen = "2026-11-30 01:32:54"
  condition:
    hash.sha256(0, filesize) == "bdc756be5348b34547d85032ba8697a97b5e2369bf13b0f44c233d43d9563d5a"
}

rule MalwareBazaar_unknown_089_599593cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17"
    family = "unknown"
    file_name = "npa.apk"
    file_type = "apk"
    first_seen = "2026-11-30 01:17:30"
  condition:
    hash.sha256(0, filesize) == "599593cc7e19578a7ef601b5d3ed018e55441d7da444cfc1b7dafa140ec15c17"
}

rule MalwareBazaar_RemcosRAT_090_39a2c421
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c"
    family = "RemcosRAT"
    file_name = "PO_Revised v2.vbs"
    file_type = "vbs"
    first_seen = "2026-11-30 01:12:33"
  condition:
    hash.sha256(0, filesize) == "39a2c421b8c59957acd37fc6806380e1df4c6e50d8d4e2dba3e894248f88385c"
}

rule MalwareBazaar_AMOS_091_cb6f9a56
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e"
    family = "AMOS"
    file_name = "macho_cb6f9a560320.bin"
    file_type = "macho"
    first_seen = "2026-11-30 01:12:03"
  condition:
    hash.sha256(0, filesize) == "cb6f9a560320b9d1b4ab9dc3e81af9bcc1d456b8c426bf18e0e807d32506ac1e"
}

rule MalwareBazaar_AMOS_092_2b46e3a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b46e3a255c844d14ab9a611d62a350071c22a2c17aeaca10980ef3c257b6d6c"
    family = "AMOS"
    file_name = "macho_2b46e3a255c8.bin"
    file_type = "macho"
    first_seen = "2026-11-30 01:11:08"
  condition:
    hash.sha256(0, filesize) == "2b46e3a255c844d14ab9a611d62a350071c22a2c17aeaca10980ef3c257b6d6c"
}

rule MalwareBazaar_unknown_093_5e21ad52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f"
    family = "unknown"
    file_name = "5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f"
    file_type = "elf"
    first_seen = "2026-11-30 01:09:15"
  condition:
    hash.sha256(0, filesize) == "5e21ad52d9db604e599a0ed229501a36c48431449d713efec5bb12e738e9b00f"
}

rule MalwareBazaar_unknown_094_e798ac12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5"
    family = "unknown"
    file_name = "p2s_deface.linux.x86_64"
    file_type = "elf"
    first_seen = "2026-11-30 01:05:02"
  condition:
    hash.sha256(0, filesize) == "e798ac1241a06184df143b3a164fcc58969c8f782d2b93a5d3f2acd2c08b38f5"
}

rule MalwareBazaar_Mirai_095_ab9b899f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30"
    family = "Mirai"
    file_name = "ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30"
    file_type = "elf"
    first_seen = "2026-11-30 01:01:16"
  condition:
    hash.sha256(0, filesize) == "ab9b899f94743c7f93891ab428f163b99cc543280e4a42f58ee55e654ac23f30"
}

rule MalwareBazaar_Mirai_096_1be38513
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b"
    family = "Mirai"
    file_name = "1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b"
    file_type = "elf"
    first_seen = "2026-11-30 00:58:54"
  condition:
    hash.sha256(0, filesize) == "1be38513b281da39c87d170c96541fedf2fa0f087e81c4b775f78d13e972882b"
}

rule MalwareBazaar_Mirai_097_dc2b0d7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7"
    family = "Mirai"
    file_name = "dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7"
    file_type = "elf"
    first_seen = "2026-11-30 00:57:15"
  condition:
    hash.sha256(0, filesize) == "dc2b0d7ec0ca49ffa9b9863711d6ef2cc149e6ae850543f1f857dbab7d82caa7"
}

rule MalwareBazaar_Mirai_098_6c3e6b81
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564"
    family = "Mirai"
    file_name = "6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564"
    file_type = "elf"
    first_seen = "2026-11-30 00:57:08"
  condition:
    hash.sha256(0, filesize) == "6c3e6b81a0fff18deefa8f56bed54bfc16b4f6cc4338eb2b8370505e10bcb564"
}

rule MalwareBazaar_unknown_099_ff8b5549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff8b55497aca7928ed49f007d604e22d6f7a12f9338b93b84d606d86f76a480d"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-11-30 00:48:46"
  condition:
    hash.sha256(0, filesize) == "ff8b55497aca7928ed49f007d604e22d6f7a12f9338b93b84d606d86f76a480d"
}

rule MalwareBazaar_Prometei_100_faa10f5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "faa10f5c0ff16bd1f59271c7cefb05604fb94687b4ee0c375c4286e208e8e000"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-11-30 00:45:04"
  condition:
    hash.sha256(0, filesize) == "faa10f5c0ff16bd1f59271c7cefb05604fb94687b4ee0c375c4286e208e8e000"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
