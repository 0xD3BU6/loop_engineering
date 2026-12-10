# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-10

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 680 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 680 |
| Unique family labels | 9 |
| Unique file types | 4 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 42 |
| unknown | 32 |
| FunStealer | 16 |
| Prometei | 4 |
| QuasarRAT | 2 |
| CobaltStrike | 1 |
| AsyncRAT | 1 |
| RRCfgImplant | 1 |
| Hajime | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 74 |
| exe | 24 |
| xls | 1 |
| apk | 1 |

## Per-Sample Analysis

### Sample 1: `7fe5b11d6287209d`

| Field | Value |
|---|---|
| SHA-256 | `7fe5b11d6287209d27d9614ded48378635fba414e3d52169d0744edc0c0e9557` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-10 14:31:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2713c6e89b58e977a7ff571a8885e9f9` |
| SHA-1 | `f16fa47b2f04ff804a4792f1f0f975f9b9c26c21` |
| SHA-256 | `7fe5b11d6287209d27d9614ded48378635fba414e3d52169d0744edc0c0e9557` |
| SHA3-384 | `416b2e26dea61a69b2e8e8f9532cd815f64065938d9cfac62de3458de75cfa9a4050d3f437c018092d6e1948d1baf058` |
| TLSH | `T1FCF35BD6B400CD3EFC4AD37B85534A17B271A3647183172BB253B95BA93A2924C2FF85` |
| SSDEEP | `3072:MKrU2w3bMfKKfZYibDOrR73PdPsDCYPt1muDvIACyc9paB1l0igVqDDYTFr7:8/MfKKxYib4lPsDtP/IPycfaBP0o/CFn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_001_7fe5b11d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7fe5b11d6287209d27d9614ded48378635fba414e3d52169d0744edc0c0e9557"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-10 14:31:10"
  condition:
    hash.sha256(0, filesize) == "7fe5b11d6287209d27d9614ded48378635fba414e3d52169d0744edc0c0e9557"
}
```

### Sample 2: `4e1e46096d24eb6c`

| Field | Value |
|---|---|
| SHA-256 | `4e1e46096d24eb6ce4d01d45f500efb89f951f80013aa21e4f526e6b2e93e84e` |
| Family label | `QuasarRAT` |
| File name | `Payment.12102026.exe` |
| File type | `exe` |
| First seen | `2026-12-10 14:24:23` |
| Reporter | `lowmal3` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18a0925f77878c6e08a096dd1d123e86` |
| SHA-1 | `f24e700a73351e7f831fd6b1e569066cd1a6eac9` |
| SHA-256 | `4e1e46096d24eb6ce4d01d45f500efb89f951f80013aa21e4f526e6b2e93e84e` |
| SHA3-384 | `6b14fe489e9c1be707e045479653d945e6826dc780b1325ef911767881747aca609e241d6c5c45ca568d994e71cb2e3e` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10705E0DD311072EEC857C572CAA81C74EA507D6B470B5117A42B3DABBA3D88BDF144B2` |
| SSDEEP | `12288:9OJn+Ez2nxhjzmv9rf+X6gjZqKOaTfwQ+YYWzMZcb6WEbdS1Lvw7SmghlOnZtSEP:9OJn+oExdM9r0Zqmfw7YUa6bM1jw7ll` |
| ICON-DHASH | `78c0db4cea7aa0fc` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_002_4e1e4609
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e1e46096d24eb6ce4d01d45f500efb89f951f80013aa21e4f526e6b2e93e84e"
    family = "QuasarRAT"
    file_name = "Payment.12102026.exe"
    file_type = "exe"
    first_seen = "2026-12-10 14:24:23"
  condition:
    hash.sha256(0, filesize) == "4e1e46096d24eb6ce4d01d45f500efb89f951f80013aa21e4f526e6b2e93e84e"
}
```

### Sample 3: `7edadfa60cd01335`

| Field | Value |
|---|---|
| SHA-256 | `7edadfa60cd013356ca0204edd688ceef8ef983edc4648c44bbe076435b6cac3` |
| Family label | `unknown` |
| File name | `MACHINEXSPECIFICATIONS.xls` |
| File type | `xls` |
| First seen | `2026-12-10 14:24:01` |
| Reporter | `lowmal3` |
| Tags | `xls` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71e4fae04c673bfcfd3c2b948363c0ae` |
| SHA-1 | `d449db2bf1a9c431c024ccde23d615dfe30903c1` |
| SHA-256 | `7edadfa60cd013356ca0204edd688ceef8ef983edc4648c44bbe076435b6cac3` |
| SHA3-384 | `3958af0883dfff18c93f74d1b39def7f951a4bf6df848a88b49b79ff6f55bb0cdfe1357a19b2ce96c671c39ad5e76665` |
| TLSH | `T12104120B6554D89BC44C013AB319C9F45905BC076E377EAB6E90B2CC8D373EA8F95A4E` |
| SSDEEP | `3072:ZlI6lmSWndatJDqj+WI+Gj7ZYAwuehqnGI1UOlkEng6e4R8d8cYdFn/Mql055pTt:ZlI6lfWI+Gj7Z7wuewGI1UOyEn1nRMOY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `xls`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_7edadfa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7edadfa60cd013356ca0204edd688ceef8ef983edc4648c44bbe076435b6cac3"
    family = "unknown"
    file_name = "MACHINEXSPECIFICATIONS.xls"
    file_type = "xls"
    first_seen = "2026-12-10 14:24:01"
  condition:
    hash.sha256(0, filesize) == "7edadfa60cd013356ca0204edd688ceef8ef983edc4648c44bbe076435b6cac3"
}
```

### Sample 4: `6e1397e22cd13f25`

| Field | Value |
|---|---|
| SHA-256 | `6e1397e22cd13f25d41ea0ffe0207c6e91ef321fa64166aee6e054c84252afbd` |
| Family label | `unknown` |
| File name | `180000000.dll` |
| File type | `exe` |
| First seen | `2026-12-10 14:23:03` |
| Reporter | `James_inthe_box` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30cd783a4d7905ab34d99379ad53a689` |
| SHA-1 | `4fc4f4c17cc52d22042a7651db0259f8fa4d7f7f` |
| SHA-256 | `6e1397e22cd13f25d41ea0ffe0207c6e91ef321fa64166aee6e054c84252afbd` |
| SHA3-384 | `b363d172817950d9863d43c5511ac8da9bec704f7707aaf6c04e3221955d65da8cc2045fcbfebb49d81ed87b2b930e5b` |
| IMPHASH | `fa3fdf9decaf37f0057fe025ea8be863` |
| TLSH | `T132836B4A32A540B7E4574335C9A34D45E7B2F8420776938F16A882AE5F673E19E3E333` |
| SSDEEP | `1536:qtMuPmoJEXM+TTfQCpgIvsBXBUWd7FXhQ2SkTOzojX3SM1j2/BbtxFJdh15NRlpe:QMue6E8+TTfQCawsbNhVSiSM1j2/BbtY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_6e1397e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e1397e22cd13f25d41ea0ffe0207c6e91ef321fa64166aee6e054c84252afbd"
    family = "unknown"
    file_name = "180000000.dll"
    file_type = "exe"
    first_seen = "2026-12-10 14:23:03"
  condition:
    hash.sha256(0, filesize) == "6e1397e22cd13f25d41ea0ffe0207c6e91ef321fa64166aee6e054c84252afbd"
}
```

### Sample 5: `9c1ccea852a89176`

| Field | Value |
|---|---|
| SHA-256 | `9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19` |
| Family label | `Mirai` |
| File name | `9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19` |
| File type | `elf` |
| First seen | `2026-12-10 14:21:17` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, Mirai, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ffc4b6029ebf9b9eeba23ed717e9d6e8` |
| SHA-1 | `8c2e9380595543fdec7dc0630d409725739ec895` |
| SHA-256 | `9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19` |
| SHA3-384 | `16e4b878f9e3c64dadcb59662851736da4b11a56193faaea0760ad41146c573b96daee4da67e03d475664414710721e9` |
| TLSH | `T14841111A6FC01F37DD76CC32014B27112ACC902BB06963966334E960BD3FA01A7D38E8` |
| SSDEEP | `48:kff2MpnuDW3l6df9HOScTLmPkOTLFSXZM:kffHpnuq8f9uS4LmrT4JM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_9c1ccea8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19"
    family = "Mirai"
    file_name = "9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19"
    file_type = "elf"
    first_seen = "2026-12-10 14:21:17"
  condition:
    hash.sha256(0, filesize) == "9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19"
}
```

### Sample 6: `4b06099fe0d15306`

| Field | Value |
|---|---|
| SHA-256 | `4b06099fe0d153067e4ffed8ffd0df21dbbbcc439dbd6dd13fa87ab5fa87e784` |
| Family label | `Mirai` |
| File name | `zermpsl` |
| File type | `elf` |
| First seen | `2026-12-10 14:11:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18a87f24f41d018c5e4f6c537f15b8a1` |
| SHA-1 | `d44db90321ae541b6cec26168fea46051699b2d4` |
| SHA-256 | `4b06099fe0d153067e4ffed8ffd0df21dbbbcc439dbd6dd13fa87ab5fa87e784` |
| SHA3-384 | `ae6e6b62aa313ad6b9f6ad99d28ca7a0e845cf398e280a7493a35dac9139549f8aaea375f4033f312ab26b7f51bb1b70` |
| TLSH | `T1C714290ABF214FFBD86FCD3346F90B56248C654322A83B797A74C918F64A64B19D3874` |
| SSDEEP | `3072:OJjhENskA2PtzCr85jsd27rCaTsJ1/I74NLdq7V:OEsH2RCrYTKVIh7V` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_4b06099f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b06099fe0d153067e4ffed8ffd0df21dbbbcc439dbd6dd13fa87ab5fa87e784"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-10 14:11:09"
  condition:
    hash.sha256(0, filesize) == "4b06099fe0d153067e4ffed8ffd0df21dbbbcc439dbd6dd13fa87ab5fa87e784"
}
```

### Sample 7: `284b69d0ca709b4d`

| Field | Value |
|---|---|
| SHA-256 | `284b69d0ca709b4dde06d0fd2ab2714fa59da81a2681f4988710759fe1f3fd17` |
| Family label | `unknown` |
| File name | `installer_SamsungA15.apk` |
| File type | `apk` |
| First seen | `2026-12-10 13:54:02` |
| Reporter | `onessuno` |
| Tags | `apk, UltraMob` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88bf06ec9c3ee77751437b72c0eb2920` |
| SHA-1 | `9266ed048bcc289b804d02e0fd180a76b6d75737` |
| SHA-256 | `284b69d0ca709b4dde06d0fd2ab2714fa59da81a2681f4988710759fe1f3fd17` |
| SHA3-384 | `9c61b2d745dc31f64b566e2f56a67b982d77088cf99c672bdc8d8db3be997816ee7a6520038931e4af979a44fddaa05a` |
| TLSH | `T14BF60146FFA8DE2EC87740331E4A0235221A9D1ACA42D747A9EC376C78776E80EC57D5` |
| SSDEEP | `393216:bqzuDVrVVTIDYt2X9AVpQJuUmA2BVX9APilfS:bpprVVGYtS9y+u1Zx9Xl6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_284b69d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "284b69d0ca709b4dde06d0fd2ab2714fa59da81a2681f4988710759fe1f3fd17"
    family = "unknown"
    file_name = "installer_SamsungA15.apk"
    file_type = "apk"
    first_seen = "2026-12-10 13:54:02"
  condition:
    hash.sha256(0, filesize) == "284b69d0ca709b4dde06d0fd2ab2714fa59da81a2681f4988710759fe1f3fd17"
}
```

### Sample 8: `711e2948f273fc8b`

| Field | Value |
|---|---|
| SHA-256 | `711e2948f273fc8bfdd171c12abe0e51a4c76badfadb9098235b895efb25f353` |
| Family label | `unknown` |
| File name | `Реквизиты для оплаты.pdf.bin` |
| File type | `exe` |
| First seen | `2026-12-10 13:48:17` |
| Reporter | `KodaDr` |
| Tags | `exe, MYTHIC` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38f764607ed86cba141c29585b917a4b` |
| SHA-1 | `e0ff02a303abf34a5526e9fc7df65d6649e131f6` |
| SHA-256 | `711e2948f273fc8bfdd171c12abe0e51a4c76badfadb9098235b895efb25f353` |
| SHA3-384 | `44b176d69081b92144ef8f76b502dbcdc1c18672e2729099ef9e12cee72e864be31820484f6420f208d3dd664852acfe` |
| IMPHASH | `88016fcdef7f227c62171d0afad9aae4` |
| TLSH | `T15906023BB28B653DE47E1A367A72A220553B7A2165134C16D6F4C84CCF2A1B01E3F797` |
| SSDEEP | `49152:+om4Lir0c2D9xuMBUGMPBFbMDfFDlx1Ojru90uCmymZYYh+PfwLAgtJqaJMn4G:DmpgcqbRUGMPbMDfFD8jaSFUBhpuaJ3G` |
| ICON-DHASH | `ecd4d4d4d4f4d4d4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_711e2948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "711e2948f273fc8bfdd171c12abe0e51a4c76badfadb9098235b895efb25f353"
    family = "unknown"
    file_name = "Реквизиты для оплаты.pdf.bin"
    file_type = "exe"
    first_seen = "2026-12-10 13:48:17"
  condition:
    hash.sha256(0, filesize) == "711e2948f273fc8bfdd171c12abe0e51a4c76badfadb9098235b895efb25f353"
}
```

### Sample 9: `29f9ede7e5108426`

| Field | Value |
|---|---|
| SHA-256 | `29f9ede7e51084263a84844272ff96b25c6c5aeb12d0b74baa90240fc31952ad` |
| Family label | `unknown` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-10 13:48:09` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34c75554b6b77c823d06df55a13aa3b4` |
| SHA-1 | `7cf8b73ea50b54df5eade180a52046db7d79c780` |
| SHA-256 | `29f9ede7e51084263a84844272ff96b25c6c5aeb12d0b74baa90240fc31952ad` |
| SHA3-384 | `89870d8ea9cd1b82e14b9b17f4743ce4d83718e1d978ba5e9dac24f52e7b5f3e58ef9b37428819fe6d9be05d16eb1d5a` |
| TLSH | `T1BFF34A4A7750CF61D378D6300AF387536AAA26921BE1D505E26DDD007B623DC686FFE0` |
| TELFHASH | `t124313204d834ce2d65e707f8caec5654821dc956a8016f338f3cc79c85b25448616efe` |
| SSDEEP | `3072:8ww09YDSAkgyQdSPmE64bEpMquUKuJnHLQByKKjVOjlz:8wFYAghX99LQMLSB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_29f9ede7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29f9ede7e51084263a84844272ff96b25c6c5aeb12d0b74baa90240fc31952ad"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-10 13:48:09"
  condition:
    hash.sha256(0, filesize) == "29f9ede7e51084263a84844272ff96b25c6c5aeb12d0b74baa90240fc31952ad"
}
```

### Sample 10: `79fbf0d02c9516e5`

| Field | Value |
|---|---|
| SHA-256 | `79fbf0d02c9516e566dd506dbc9bfe26cc85df80b403b8a0bc0bcae6276daf2c` |
| Family label | `unknown` |
| File name | `Постановление об административном правонарушении №30 291 09 00869 2.pdf.bin` |
| File type | `exe` |
| First seen | `2026-12-10 13:48:09` |
| Reporter | `KodaDr` |
| Tags | `exe, MYTHIC` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba33183d3742e7ee2870fd2cff016710` |
| SHA-1 | `b90e82b12367939d96a471dd3f579168ceee0ea4` |
| SHA-256 | `79fbf0d02c9516e566dd506dbc9bfe26cc85df80b403b8a0bc0bcae6276daf2c` |
| SHA3-384 | `f6c11a981eb82846a6fa14dddfa3262a6b3a4e113370e8b8219c80b43822a176b393894a9879618dd89ffe0d59f0e68d` |
| IMPHASH | `d9a86cbc7dcef8f6f932f2e49b97b835` |
| TLSH | `T16195336EA7103DE0E8B61BB3ADAA22321315DF765F030F6D9383472D9E49255D73A306` |
| SSDEEP | `49152:JXo4c39uLyHnisQojybaHD7Mm0jD/YBHcl:JXvcN7HnisSbaHDQj7aHcl` |
| ICON-DHASH | `e454d4d4d4f4d4c4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_79fbf0d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79fbf0d02c9516e566dd506dbc9bfe26cc85df80b403b8a0bc0bcae6276daf2c"
    family = "unknown"
    file_name = "Постановление об административном правонарушении №30 291 09 00869 2.pdf.bin"
    file_type = "exe"
    first_seen = "2026-12-10 13:48:09"
  condition:
    hash.sha256(0, filesize) == "79fbf0d02c9516e566dd506dbc9bfe26cc85df80b403b8a0bc0bcae6276daf2c"
}
```

### Sample 11: `101eef2888f504a4`

| Field | Value |
|---|---|
| SHA-256 | `101eef2888f504a4d3303a80c36d7ccc82b02099151f76a7a33b56e0177f8bb1` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-10 13:40:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4777ba0be2fa7d29186a6b2c594e6ab4` |
| SHA-1 | `7d138df6fbb5b470a58a8f236fedb11edd747854` |
| SHA-256 | `101eef2888f504a4d3303a80c36d7ccc82b02099151f76a7a33b56e0177f8bb1` |
| SHA3-384 | `72c09d9d847f4fb23bff08e63e99c1f52b6e57089019ed0375fe9c129b884f007ee672d8f02b5d4bd4768e0ae3f1656c` |
| TLSH | `T16F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSP:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_011_101eef28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "101eef2888f504a4d3303a80c36d7ccc82b02099151f76a7a33b56e0177f8bb1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:40:12"
  condition:
    hash.sha256(0, filesize) == "101eef2888f504a4d3303a80c36d7ccc82b02099151f76a7a33b56e0177f8bb1"
}
```

### Sample 12: `1b7fdc8c367e436a`

| Field | Value |
|---|---|
| SHA-256 | `1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7` |
| Family label | `CobaltStrike` |
| File name | `python314.dll` |
| File type | `exe` |
| First seen | `2026-12-10 13:39:12` |
| Reporter | `SquiblydooBlog` |
| Tags | `CobaltStrike, exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `25ea58d5204fcd0092d0100cacef6d5d` |
| SHA-1 | `014188155e299b70a85a54c618b3522893337b62` |
| SHA-256 | `1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7` |
| SHA3-384 | `73be6c94626f330db9b8d8c0485a6bfe33a2ca1860e5ad7600d8dee9816c28842a75f8e186502de60308c0b14c470212` |
| IMPHASH | `afb1a4dfdaac067807d22f9708c25d51` |
| TLSH | `T16C25AD768A466335D812F6B55A14D032E286F1BC7A1F91B2F9CE606A33025FC8B74DD3` |
| SSDEEP | `24576:KIO70VhV5GRKu1ngB+vfpI/s2iqtqVlr73MA:K37khVU1a+vfpIUoqTl` |

#### Technical Assessment

- The sample is tracked as `CobaltStrike` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CobaltStrike_012_1b7fdc8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7"
    family = "CobaltStrike"
    file_name = "python314.dll"
    file_type = "exe"
    first_seen = "2026-12-10 13:39:12"
  condition:
    hash.sha256(0, filesize) == "1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7"
}
```

### Sample 13: `ad49016bd261dfaa`

| Field | Value |
|---|---|
| SHA-256 | `ad49016bd261dfaaac0cb3ef772510329d5dd103bdec3b597f6b5915c8889a7f` |
| Family label | `unknown` |
| File name | `14` |
| File type | `elf` |
| First seen | `2026-12-10 13:39:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df6e3de89affdf5808d1846c7bc00eae` |
| SHA-1 | `5168d3d5dda5d8c7f9c88395318d879c241eb1e7` |
| SHA-256 | `ad49016bd261dfaaac0cb3ef772510329d5dd103bdec3b597f6b5915c8889a7f` |
| SHA3-384 | `d4e8c32af442182a20eb601db32ccd9754bcde2bbf42f1ef588f9b5f4b62913e55ef254b95d0ad4dc4acbf5fc140adc2` |
| TLSH | `T118566C09FE14CB61C2A403B689F802896371AD02AFD75717A334F73CBCB66D4ED466A5` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:kUECRgVMDA9DWVNe+2MvVmJVTX3/+ZCpHwS8p1E2IRO4tEg5EX:jfRZDA9DWVwevVmJVTQonEX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_ad49016b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad49016bd261dfaaac0cb3ef772510329d5dd103bdec3b597f6b5915c8889a7f"
    family = "unknown"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-10 13:39:11"
  condition:
    hash.sha256(0, filesize) == "ad49016bd261dfaaac0cb3ef772510329d5dd103bdec3b597f6b5915c8889a7f"
}
```

### Sample 14: `2e403e5e658d68b6`

| Field | Value |
|---|---|
| SHA-256 | `2e403e5e658d68b6ba500bde3ce74ca592271dd67d54027e8309e2f7f690c42a` |
| Family label | `unknown` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-10 13:37:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `def0b7cc6fbbbf46e0f5a0ce56379771` |
| SHA-1 | `356d8e0fefd767ed24971f7dac293d1e77ee217c` |
| SHA-256 | `2e403e5e658d68b6ba500bde3ce74ca592271dd67d54027e8309e2f7f690c42a` |
| SHA3-384 | `47cec9eb6244c7f2b8b529d3fb6a4720886e9768408eb1b0431af5ff7a67c219a009152a5dfa81bb780c8f35fd2e1fdd` |
| TLSH | `T10D95333F527CF8C4E615D825A77772A3E55A2881C8DBCD5EA23345CC20A301A9FEADD4` |
| TELFHASH | `t1c2b011880e888b8fa28ffe03008c000bcf0ee008b88200a828c0023832038b028ca800` |
| SSDEEP | `49152:SmO2HBb7Sn2n9W4vpuMR6OmSMlPb03F9CYrHFau:ShGBb7Sn34hu869fI19pX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_2e403e5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e403e5e658d68b6ba500bde3ce74ca592271dd67d54027e8309e2f7f690c42a"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-10 13:37:11"
  condition:
    hash.sha256(0, filesize) == "2e403e5e658d68b6ba500bde3ce74ca592271dd67d54027e8309e2f7f690c42a"
}
```

### Sample 15: `d40ae04988da3bdf`

| Field | Value |
|---|---|
| SHA-256 | `d40ae04988da3bdf1c81967b79cafd7ef20f790ea0cf56024d7dc66442af3ee3` |
| Family label | `unknown` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-10 13:36:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `296b31b2b7563ea569b808d3d3ba30bb` |
| SHA-1 | `7779a67ebe97bcdf24d98fe91df1faaba37e6b92` |
| SHA-256 | `d40ae04988da3bdf1c81967b79cafd7ef20f790ea0cf56024d7dc66442af3ee3` |
| SHA3-384 | `d4908266951107feabae48e14318679cd829fd9f84fb0029f5d9d233c1a02aa42b0125088b80476b3de1dc36913519d9` |
| TLSH | `T1E7661897B9D24992C4E83637BCBE81C433631EB99B8652566D05FE383EBE1D90E34314` |
| TELFHASH | `t199e048599b0d338cebe055e0465c06699ed42afc13407f8d8d5e664b19535ca709741d` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:GDe6QXjQ8VW81jwgxl0OPVBq07A/yJnszXmmJxyGbWdDe8NiimSOtmEq2TlEg5E3:Se7s8MOJTq0Zo3bWd8E3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_d40ae049
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d40ae04988da3bdf1c81967b79cafd7ef20f790ea0cf56024d7dc66442af3ee3"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-10 13:36:21"
  condition:
    hash.sha256(0, filesize) == "d40ae04988da3bdf1c81967b79cafd7ef20f790ea0cf56024d7dc66442af3ee3"
}
```

### Sample 16: `ea806d512f7fc9ff`

| Field | Value |
|---|---|
| SHA-256 | `ea806d512f7fc9ff7b9c2a4dd6774107846cfab0ae6593f19765b9cb47f04507` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-10 13:36:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e75551f96fb2b1cb47edbd25c6f4742` |
| SHA-1 | `d1f5fcf991f74d7863531f8c8f1b76024e07b713` |
| SHA-256 | `ea806d512f7fc9ff7b9c2a4dd6774107846cfab0ae6593f19765b9cb47f04507` |
| SHA3-384 | `464ac1fc12b7349cc546a4f08083541163475a6fd9dc671f02408fcf5fbcd627c06744fa75c58ed3d3dc61d8d2b8bd02` |
| TLSH | `T12EF32A8ABD919B22D5C122BBFE2E528D332317B8D3DE72169E145F24778B41B0E3B541` |
| TELFHASH | `t19ec012004d5410cd6591695cd9f4f2149581f6bb420655fb06914cf54ca5ddbb050747` |
| SSDEEP | `3072:SkBUlH2b42SywlCNRWefOMI1ABGEKGbeGHLzSCv/XZJCFiw8yalEozuMvqdZeFgb:SkBUpl2SywlCNRDfOMIyBtGkzdnZciw/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_ea806d51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea806d512f7fc9ff7b9c2a4dd6774107846cfab0ae6593f19765b9cb47f04507"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-10 13:36:12"
  condition:
    hash.sha256(0, filesize) == "ea806d512f7fc9ff7b9c2a4dd6774107846cfab0ae6593f19765b9cb47f04507"
}
```

### Sample 17: `17f7e01adbd792cf`

| Field | Value |
|---|---|
| SHA-256 | `17f7e01adbd792cf5ae26f1511428351b2ba33fe2d2da2138be7876de7590277` |
| Family label | `QuasarRAT` |
| File name | `Payment.12102026.exe` |
| File type | `exe` |
| First seen | `2026-12-10 13:35:41` |
| Reporter | `threatcat_ch` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f422494d7e463370238b69b2dc1951e` |
| SHA-1 | `a4fe41ab37f36b88731ec5d6bdd6bb01c78a53bf` |
| SHA-256 | `17f7e01adbd792cf5ae26f1511428351b2ba33fe2d2da2138be7876de7590277` |
| SHA3-384 | `65201bda9bdb998b9a7914d89158d02fa38830ec623b39d0e8cdfca928d6c726974f7ab2f59b6b7d09bee25e5b40e1cd` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T14C05E0ED725472EEC857D0728E985C78A6503DBA831B520390273DAFB93C887DF594B2` |
| SSDEEP | `12288:Ey4SIU5aY5UXfs54ogyq8Iacvgr4YUE7tt7ECcOnPNR9QqT7Ts2D6p4seU6:EyNjgMUXfs5kigq4bEht7NcOnv9Qs` |
| ICON-DHASH | `78c0db4cea7aa0fc` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_017_17f7e01a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17f7e01adbd792cf5ae26f1511428351b2ba33fe2d2da2138be7876de7590277"
    family = "QuasarRAT"
    file_name = "Payment.12102026.exe"
    file_type = "exe"
    first_seen = "2026-12-10 13:35:41"
  condition:
    hash.sha256(0, filesize) == "17f7e01adbd792cf5ae26f1511428351b2ba33fe2d2da2138be7876de7590277"
}
```

### Sample 18: `e51785d30cf6096e`

| Field | Value |
|---|---|
| SHA-256 | `e51785d30cf6096e2057efb4cfe2008d6cae1667d94e53b8711206357000beba` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-10 13:35:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1f155b7ba0d72777a5cb761444561d6` |
| SHA-1 | `05f0639388c0fa7ab24bf97e271b83645583a564` |
| SHA-256 | `e51785d30cf6096e2057efb4cfe2008d6cae1667d94e53b8711206357000beba` |
| SHA3-384 | `4912799886b65826b2a2772baa27a2f516732801ef1fead51d17a6d4b66701e77c41ff52091f5118f31842007bce0f12` |
| TLSH | `T15EE37B93E287D0F6E41A06715567F7370634FB3B0065CA87EBB89E37AC16601970AB6C` |
| TELFHASH | `t1f55139b22eae23e973c4da02c30a2b21dd6ac17b2990249505b367d431f3e126336c79` |
| SSDEEP | `3072:fco14oBk9GjzxULamKgDoSyUCKmJ4K5r+Mh57D+8o/gWKwC:ioBkyvZgDoSyUigMhEYnwC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_e51785d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e51785d30cf6096e2057efb4cfe2008d6cae1667d94e53b8711206357000beba"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-10 13:35:18"
  condition:
    hash.sha256(0, filesize) == "e51785d30cf6096e2057efb4cfe2008d6cae1667d94e53b8711206357000beba"
}
```

### Sample 19: `cd2f896e87345567`

| Field | Value |
|---|---|
| SHA-256 | `cd2f896e87345567d49ba752c7f038af32842595382c9ad326385a3f85cae042` |
| Family label | `unknown` |
| File name | `4` |
| File type | `elf` |
| First seen | `2026-12-10 13:35:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0c30bf677281fa25d5aaadc652144c9` |
| SHA-1 | `983320a79656bcd5612f0a9635f7a1eb76f12a40` |
| SHA-256 | `cd2f896e87345567d49ba752c7f038af32842595382c9ad326385a3f85cae042` |
| SHA3-384 | `02a11e3e2353f8f1a4f821b29a36551c8195a5486512652263111e8e1766439941d8be870df6f364378d7fd73c22aea7` |
| TLSH | `T1C4853325B73FF530CAE80F5C2CB859FD3274B36852921A86E159729C213B91ABD211E7` |
| SSDEEP | `49152:cVBufZmSPn7cIWCQVy6idtVsDls0c0728VX8+Z:cVBusSP7cJzcdkZs0c0iyFZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_cd2f896e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd2f896e87345567d49ba752c7f038af32842595382c9ad326385a3f85cae042"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-10 13:35:15"
  condition:
    hash.sha256(0, filesize) == "cd2f896e87345567d49ba752c7f038af32842595382c9ad326385a3f85cae042"
}
```

### Sample 20: `2b9c717fb708793e`

| Field | Value |
|---|---|
| SHA-256 | `2b9c717fb708793e5d09ed4836b6c67127531dcd78c39b30ad94c14c4a93c018` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-10 13:35:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00b5a39c0e9bc6df80c2c70961fe1af1` |
| SHA-1 | `4f74e4bd2d13fa2e29cc2bd908f6769210ebc5ae` |
| SHA-256 | `2b9c717fb708793e5d09ed4836b6c67127531dcd78c39b30ad94c14c4a93c018` |
| SHA3-384 | `3b68d2d9b186bff3034cdb1f26e240e6f6b30345c3edca87f4ad6391a4796262c213baf7c15c8f350bfa0a53c232e7a4` |
| TLSH | `T11104188ABD819F12D5D122BBFE6F518D336317BCE2EA71029E145B2463CA91B0F3B541` |
| TELFHASH | `t14501d3709e08953837c184c542ebf636b02075dd7bc43971c2685b581d435d5b02ee4f` |
| SSDEEP | `3072:gMEJqDY2mLZpfhR2GYPiAAfyVZxtaeGA8Wf66m777y/XeAxRZTefaLcVuRvJ1FT0:gMIeY2mLZpfh4GYPiPf0LRzfZm777se1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_2b9c717f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b9c717fb708793e5d09ed4836b6c67127531dcd78c39b30ad94c14c4a93c018"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:35:13"
  condition:
    hash.sha256(0, filesize) == "2b9c717fb708793e5d09ed4836b6c67127531dcd78c39b30ad94c14c4a93c018"
}
```

### Sample 21: `5505145a0413574f`

| Field | Value |
|---|---|
| SHA-256 | `5505145a0413574f9a5a5416f1e64ac30294976358a705a630780781efeb6bad` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-10 13:34:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3ebae5e8c84b9f215105305cf7ceb4d` |
| SHA-1 | `6142041c47a6bba5a54d6713bc9b1ba643dd6511` |
| SHA-256 | `5505145a0413574f9a5a5416f1e64ac30294976358a705a630780781efeb6bad` |
| SHA3-384 | `d94b011403d20ac63174a02b173ca93c9579b533b717e4a718c607c34b37a368789d25165ae103236576f8f06224ba88` |
| TLSH | `T16D04198ABD819F12D5C122BFFE6F518D332317B8E2EA71129E145B2467CA91B0F3B541` |
| TELFHASH | `t17dc012202a4c56786a548a1005f26ff2e120c5bdd51929fa52944f385591cc52001b0a` |
| SSDEEP | `3072:hH1w/Q5CV5DUld3wtOaRgJWXysKxnCeGoM+SsJ777I/X9NNmoBOffmajEs1NrCH9:hH1OQ5CV5DUld3WOaRgcXl8Pq+TJ777Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_5505145a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5505145a0413574f9a5a5416f1e64ac30294976358a705a630780781efeb6bad"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:34:13"
  condition:
    hash.sha256(0, filesize) == "5505145a0413574f9a5a5416f1e64ac30294976358a705a630780781efeb6bad"
}
```

### Sample 22: `a4f4163d32044b14`

| Field | Value |
|---|---|
| SHA-256 | `a4f4163d32044b14d56d6bf56d55b8b5ab08acef6ca57229279ddd26c5e0d4ee` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-10 13:34:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35986718b35fecd87bfa86dead4c1da7` |
| SHA-1 | `578066c344126963f7e4aa67448ffc9a72917982` |
| SHA-256 | `a4f4163d32044b14d56d6bf56d55b8b5ab08acef6ca57229279ddd26c5e0d4ee` |
| SHA3-384 | `9b0555d4180e92a5a9b66ba19cf745c1c2365741c452b9a0f3022768659247062ce6e025fef7d76d2f12c234bb8c5886` |
| TLSH | `T1F1F32A89BD918A23C5D5257BFB2F528D372313B8D3EA32039E246F65378A45B0E3B541` |
| TELFHASH | `t196d01235854486e85696d515e4ff6b557650c669e71c01d64254cc6485038b7b242a07` |
| SSDEEP | `3072:1qjhtDbhMv2t0aKHXo10TCjDJyU6/54IiV6deCyYULEvyBf6KV/X7X:1qjhhbh6VXHg0TCj0J54XV6deCpULEaJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_022_a4f4163d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4f4163d32044b14d56d6bf56d55b8b5ab08acef6ca57229279ddd26c5e0d4ee"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:34:11"
  condition:
    hash.sha256(0, filesize) == "a4f4163d32044b14d56d6bf56d55b8b5ab08acef6ca57229279ddd26c5e0d4ee"
}
```

### Sample 23: `54dbf6d54383112a`

| Field | Value |
|---|---|
| SHA-256 | `54dbf6d54383112a599d3d28a44ebe38d680ced92509518a65062eb11ee0cb60` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-10 13:31:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `73ccf3f301e9511f98de6ed7e3f80ea3` |
| SHA-1 | `222d690be5b65d201e91902b3316f4421727eb94` |
| SHA-256 | `54dbf6d54383112a599d3d28a44ebe38d680ced92509518a65062eb11ee0cb60` |
| SHA3-384 | `7e73c6111334cc1ed36b6edaefb80c7d2e65075bd0b6e2d01ab26773b8063b5653f88aace113e0bda6ca279b18d658d6` |
| TLSH | `T158F37D01B7190943E1A70CB43A3F3BF1D7FF96E061F4A649391EAB4A42B1E36154A9CD` |
| SSDEEP | `3072:wDGuIG1rLJpiamXA7VRJbfEZI5IXjsHC5BmT8gk6tPMVK+Qu0ev:wDGF6Pi/XAJRJELsHC3mT8gk6tP82u0g` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_54dbf6d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54dbf6d54383112a599d3d28a44ebe38d680ced92509518a65062eb11ee0cb60"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-10 13:31:16"
  condition:
    hash.sha256(0, filesize) == "54dbf6d54383112a599d3d28a44ebe38d680ced92509518a65062eb11ee0cb60"
}
```

### Sample 24: `1953f5884a4e19d3`

| Field | Value |
|---|---|
| SHA-256 | `1953f5884a4e19d3aece525c6737c43974d91a0cd97789773ad8e54ba6b0f962` |
| Family label | `unknown` |
| File name | `2` |
| File type | `elf` |
| First seen | `2026-12-10 13:31:14` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1dd9567d32ab41e502e691776417c8df` |
| SHA-1 | `6a215895afab7b7787571e6045caca435a3c540f` |
| SHA-256 | `1953f5884a4e19d3aece525c6737c43974d91a0cd97789773ad8e54ba6b0f962` |
| SHA3-384 | `6b955ba9d4440aedb9f0f9c46adb6c9ef5cdb95216e478f7f6d92586c29411b96b290db6d6076db87b0b9596dc61f98b` |
| TLSH | `T195A533E7CC9B6A44A027F8976A1D12D73DCDB2C435D903AAB7B21C36767E4C2587102E` |
| SSDEEP | `49152:O1+xpa1xVe9uMNTolIJRG8Uo9QzNN1gLpVff:O8X2xONzRSo9QzLkf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_1953f588
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1953f5884a4e19d3aece525c6737c43974d91a0cd97789773ad8e54ba6b0f962"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-10 13:31:14"
  condition:
    hash.sha256(0, filesize) == "1953f5884a4e19d3aece525c6737c43974d91a0cd97789773ad8e54ba6b0f962"
}
```

### Sample 25: `adf6103d9e286cc4`

| Field | Value |
|---|---|
| SHA-256 | `adf6103d9e286cc4faff1aaf1c45684c8977a29f5a5ae1efc4f6dab3c0f7c015` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-10 13:30:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2905ccff0868fe3d5262bfee453ded86` |
| SHA-1 | `ae6ff08994c4a509b65d28a402858e5c9b4f8e54` |
| SHA-256 | `adf6103d9e286cc4faff1aaf1c45684c8977a29f5a5ae1efc4f6dab3c0f7c015` |
| SHA3-384 | `e847fa8b682567ca56a3f11b023b5d02863c1b5b2979ba3d62767204eee53e27bfbfbf6096d5de913d57151e5736c088` |
| TLSH | `T18AF32989BD918A23C5C5167BFB6F428C372313B8D3EA32039E245F6577CA46B0E3A545` |
| TELFHASH | `t1ffd0223500e086e46292902198ff2f545850c5a6e70820da4094cc1080234f1a301f17` |
| SSDEEP | `3072:IsUnTGh6/qAJu+N+tfTCjdJyU6/V2dmk6hYNSYdYeHPi16/EqVM:IsUnih6SItKfTCjuJV20k6hYNJdYevi5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_adf6103d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "adf6103d9e286cc4faff1aaf1c45684c8977a29f5a5ae1efc4f6dab3c0f7c015"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-10 13:30:23"
  condition:
    hash.sha256(0, filesize) == "adf6103d9e286cc4faff1aaf1c45684c8977a29f5a5ae1efc4f6dab3c0f7c015"
}
```

### Sample 26: `5eb633fa80b9c4b2`

| Field | Value |
|---|---|
| SHA-256 | `5eb633fa80b9c4b26ea5b402483dd8e7e05a033734f64951ad417eab11f130f3` |
| Family label | `unknown` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-10 13:30:20` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4f65f42c9c6bb1975149581d39ecfdd1` |
| SHA-1 | `b9a9c65ae41ea8f049147b87962b156ad1c29187` |
| SHA-256 | `5eb633fa80b9c4b26ea5b402483dd8e7e05a033734f64951ad417eab11f130f3` |
| SHA3-384 | `2b3a9a2d6ba032fadd869d1346d6be8fcf1e2bcb3dc493be31d528d391ce2e41f6092250ab70709a671196a3081a84e3` |
| TLSH | `T1CD76E908AD843BAAC46C4B7494EEC95622B06D104AF1473661A4FFE9FC776797F0788C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:yU/C8k6zbuHElXOKbMurY3EUnTWflZQKHtsTajJCezN6x6PFEg5EM:dXXOIY3xnTSf37EM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_5eb633fa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5eb633fa80b9c4b26ea5b402483dd8e7e05a033734f64951ad417eab11f130f3"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-10 13:30:20"
  condition:
    hash.sha256(0, filesize) == "5eb633fa80b9c4b26ea5b402483dd8e7e05a033734f64951ad417eab11f130f3"
}
```

### Sample 27: `5d9102f8b2e7d380`

| Field | Value |
|---|---|
| SHA-256 | `5d9102f8b2e7d38025bb0d0f7cbaaa7fc3cc06a886c07e162b0e3b782a992d98` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-10 13:29:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d36c3664669a100dbc473b786c4924ff` |
| SHA-1 | `ddbc553aa3c080955c883af5c41423e32f530c6d` |
| SHA-256 | `5d9102f8b2e7d38025bb0d0f7cbaaa7fc3cc06a886c07e162b0e3b782a992d98` |
| SHA3-384 | `b250027e1c3c8028c54316e413e46448417d9390703ab21fe97e220c607502978ab6414ebba363e326621102e4f2db0f` |
| TLSH | `T10FF37CD7B402CD3EFC0EC27B85935A05B6B0A76470821727B217BD57A93A1994C2FE87` |
| SSDEEP | `3072:q0X9Fbui2fBgYwYibyriG3+I8d/PwwJP5Cn/WAJViRNPjx7yF9qwdQB5W9JrLfcj:5ui2fBgPYib0c/PXP56WAJkNyFcQQbWU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_5d9102f8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d9102f8b2e7d38025bb0d0f7cbaaa7fc3cc06a886c07e162b0e3b782a992d98"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-10 13:29:13"
  condition:
    hash.sha256(0, filesize) == "5d9102f8b2e7d38025bb0d0f7cbaaa7fc3cc06a886c07e162b0e3b782a992d98"
}
```

### Sample 28: `8c7988330cd6571f`

| Field | Value |
|---|---|
| SHA-256 | `8c7988330cd6571f32079f01532075c3af50fca1ecd09ff4a117a7dc48a15585` |
| Family label | `unknown` |
| File name | `l10` |
| File type | `elf` |
| First seen | `2026-12-10 13:29:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a4459cc1c4d35addac8eb474887cffcb` |
| SHA-1 | `e10a25c2f3b3b3e9b84eb1485d9839cf604d6f48` |
| SHA-256 | `8c7988330cd6571f32079f01532075c3af50fca1ecd09ff4a117a7dc48a15585` |
| SHA3-384 | `5055be444a2b363625ef3fa060cb181acc16a5e89929fccde42d5c2ffab75a69bdc26ceed98b80356675041789a80ea3` |
| TLSH | `T187761B55ADC22B66C1DC037845ED22A662543E498BA1072323B4E7ED3F7773C9F5AC88` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:5lnIx/HSdSRDdbibIER6v3PBLKBYrD5Dcsg5I88JYk5plbDRPEg5EpiN:5hIBydIZbibIER6v3PBLF3P7EsN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_8c798833
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c7988330cd6571f32079f01532075c3af50fca1ecd09ff4a117a7dc48a15585"
    family = "unknown"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-10 13:29:11"
  condition:
    hash.sha256(0, filesize) == "8c7988330cd6571f32079f01532075c3af50fca1ecd09ff4a117a7dc48a15585"
}
```

### Sample 29: `28c08bfdfd086e4c`

| Field | Value |
|---|---|
| SHA-256 | `28c08bfdfd086e4ccaa0861f19e354a17fca84e4d4efc986420a5dc17357ad7c` |
| Family label | `AsyncRAT` |
| File name | `28c08bfdfd086e4c.bin` |
| File type | `exe` |
| First seen | `2026-12-10 13:28:21` |
| Reporter | `Tuxxin` |
| Tags | `asyncrat, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5be78e0d1dfef4caa4130f6c2e7ac8f3` |
| SHA-1 | `e619234fc15859969d0c9b492bc25b2ccb336075` |
| SHA-256 | `28c08bfdfd086e4ccaa0861f19e354a17fca84e4d4efc986420a5dc17357ad7c` |
| SHA3-384 | `2534c3a7102efb68ecd8539982f16597654ac3b7bdd1d2f35e3d467a6558f96106e73dd9a85be51124fbdaa3222a5c98` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T11B232A0037E8812BF1BE4F78A9F26145867AF2632603D6491CC451DB5B13FC69A43AEE` |
| SSDEEP | `768:VuQSNTvEEaBrWUXFd5mo2qmiO0eUNEARViZPI6zjb0g/3iVUMQWC3JgReHF7BDZg:VuQSNT8572xlUe+iW63bb/S4WC5gozdg` |

#### Technical Assessment

- The sample is tracked as `AsyncRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AsyncRAT_029_28c08bfd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28c08bfdfd086e4ccaa0861f19e354a17fca84e4d4efc986420a5dc17357ad7c"
    family = "AsyncRAT"
    file_name = "28c08bfdfd086e4c.bin"
    file_type = "exe"
    first_seen = "2026-12-10 13:28:21"
  condition:
    hash.sha256(0, filesize) == "28c08bfdfd086e4ccaa0861f19e354a17fca84e4d4efc986420a5dc17357ad7c"
}
```

### Sample 30: `6aeaf58c3a85a70d`

| Field | Value |
|---|---|
| SHA-256 | `6aeaf58c3a85a70d5fe164154b9b1af7397261236dd6a64168ec825e9ba97552` |
| Family label | `Mirai` |
| File name | `nklx86` |
| File type | `elf` |
| First seen | `2026-12-10 13:28:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8f3aec21a56f22039a6effcc1ebc4ace` |
| SHA-1 | `fa49e675bdc883d5ba6e6aec431adfe2d96d4fbc` |
| SHA-256 | `6aeaf58c3a85a70d5fe164154b9b1af7397261236dd6a64168ec825e9ba97552` |
| SHA3-384 | `199a0d6ffae4dbb0fce28596eab8358094afdaf39b0201ba40f1a83f00d47478b476027db7806e3d72a14d7412a3c4cc` |
| TLSH | `T164E37DD6F287E0F6E92A05710427F7374630E67A4026C987F7B49E3AAC52A41970B77C` |
| TELFHASH | `t1924146b71e665aec33e09906c71a2701ee29d13b796031b9057257e422f5d126272cb8` |
| SSDEEP | `3072:3r4zaLR0deXgrv0y//BmCgw7Sm0q8yKxHVa4ho8kgSu0:3Z0deARRgw7Sm0q7kd2pu0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_6aeaf58c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6aeaf58c3a85a70d5fe164154b9b1af7397261236dd6a64168ec825e9ba97552"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:28:12"
  condition:
    hash.sha256(0, filesize) == "6aeaf58c3a85a70d5fe164154b9b1af7397261236dd6a64168ec825e9ba97552"
}
```

### Sample 31: `410f18c03c9e16e9`

| Field | Value |
|---|---|
| SHA-256 | `410f18c03c9e16e988707e75a18d8654b871016bb39851c4fb92cbd61dae2ecd` |
| Family label | `Mirai` |
| File name | `zermips` |
| File type | `elf` |
| First seen | `2026-12-10 13:27:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e0f306f9d5d225bda85e4495276ed45` |
| SHA-1 | `c2457b2286a6a1c18a9d522ded40973986a80bcc` |
| SHA-256 | `410f18c03c9e16e988707e75a18d8654b871016bb39851c4fb92cbd61dae2ecd` |
| SHA3-384 | `05ca250a4b4bbd27e5d143a6794dd3566907d839589f517a80dc67ca2434200bd49cafde78479d090fe7042ee73a9f74` |
| TLSH | `T18714F90E6E619F7DF768863547B78B21E79923D723E1C581E2ACE5041E2034E642FF68` |
| TELFHASH | `t1d531b04c4a7413e0a7351c995aeeff73e16030df6b222d378e20ada9abbd9815d00c1c` |
| SSDEEP | `3072:pgRICPwiIK6Zmzwa9cTlszLCuO0tliZur6Gu/Q:pCdP16ZRaGTEWuOQ4ZyHu/Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_410f18c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "410f18c03c9e16e988707e75a18d8654b871016bb39851c4fb92cbd61dae2ecd"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-10 13:27:16"
  condition:
    hash.sha256(0, filesize) == "410f18c03c9e16e988707e75a18d8654b871016bb39851c4fb92cbd61dae2ecd"
}
```

### Sample 32: `b16b9c8a20383d30`

| Field | Value |
|---|---|
| SHA-256 | `b16b9c8a20383d30f3cc487f58b97fdf7d95eeefd24a9f2de47047a3c55084b5` |
| Family label | `unknown` |
| File name | `9` |
| File type | `elf` |
| First seen | `2026-12-10 13:27:14` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95adeed97832e798dd9bf98e4a0a3b7e` |
| SHA-1 | `903e30e2ab4eae0e14e1c7071059272ccf07ba35` |
| SHA-256 | `b16b9c8a20383d30f3cc487f58b97fdf7d95eeefd24a9f2de47047a3c55084b5` |
| SHA3-384 | `03341f46c1926e35dc22f18ef2ab7a87132463fab474245f11ec02abd3f01558266e0a372fc8eb5c603bbdee5ad8bfc0` |
| TLSH | `T1A5760652BF88EE5FE29431358AA6C33863D57D0181B064328766F71D1FBE2A4C91BDD8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:rDsD7eZe+YyFlOiD6UxYvMdRbl5rHHEt5Ex:W+NBvXrnEjEx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_b16b9c8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b16b9c8a20383d30f3cc487f58b97fdf7d95eeefd24a9f2de47047a3c55084b5"
    family = "unknown"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-10 13:27:14"
  condition:
    hash.sha256(0, filesize) == "b16b9c8a20383d30f3cc487f58b97fdf7d95eeefd24a9f2de47047a3c55084b5"
}
```

### Sample 33: `1181a9820ad38f8b`

| Field | Value |
|---|---|
| SHA-256 | `1181a9820ad38f8b247ffbd2c9a5d6bd22f14dc5eb638c6b27891f4912756084` |
| Family label | `Mirai` |
| File name | `nklarm5` |
| File type | `elf` |
| First seen | `2026-12-10 13:26:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc0da5129a19b477c670a46266bc5972` |
| SHA-1 | `afe37838ec144debeccca5e4b88c17cdcd512f1e` |
| SHA-256 | `1181a9820ad38f8b247ffbd2c9a5d6bd22f14dc5eb638c6b27891f4912756084` |
| SHA3-384 | `4699f990b3fb87e2e5bd1696c90eecbb1e901792899ccc45922d2bc19249477c7bacc3623f88734df8cdb94c8ae9afb0` |
| TLSH | `T143F33A85BD918A22C5C5157BFB6F828C372323B8C3EA32079D256F6577CA46B0E3B541` |
| TELFHASH | `t1f9d012548d08d3f863158584c9f66b52b1a0d71f270594eb4788cc399902eeba011d4f` |
| SSDEEP | `3072:Cy+oF0t2VWLd5fGMl6rSd8cG1m49pQxlIDQdWfYYAW+yXszHG1jWFs:d+oc2VgXeMl6rSd8HTpQ4DQdWff5+yc0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_1181a982
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1181a9820ad38f8b247ffbd2c9a5d6bd22f14dc5eb638c6b27891f4912756084"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:26:21"
  condition:
    hash.sha256(0, filesize) == "1181a9820ad38f8b247ffbd2c9a5d6bd22f14dc5eb638c6b27891f4912756084"
}
```

### Sample 34: `12386d7fdcea93e8`

| Field | Value |
|---|---|
| SHA-256 | `12386d7fdcea93e86eaa8104afdd0e4e62b207ac69bde06f30e159ec674a9896` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-10 13:26:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d9ad4508f264cc2754f1d98552295ef9` |
| SHA-1 | `f70dd4f849f961f90dfa0dcf29e41587d898c7f2` |
| SHA-256 | `12386d7fdcea93e86eaa8104afdd0e4e62b207ac69bde06f30e159ec674a9896` |
| SHA3-384 | `097f9bd10b43c786287251ff5b67b5cff2f29cbb175a16b1a3683fcb0f33167ff6d891ffe8e37b6026d64ce7dee841f6` |
| TLSH | `T17DF32A85BD919A22C5C5157BFB6F428D372323B8D3EA3207DD24AF25378A46B0E3B541` |
| TELFHASH | `t15b71f1259e4c06bdb2e2c2e8d9fe512796b1339967113517cb69fa3e6e839c17024c07` |
| SSDEEP | `3072:UZGSsIXFohmKWa3J7ZSmd/7yLRsu1m4/NbqXbPdmbD0nYK/8tMrsE45WkD:UZG1IXFhq1ZSmd/7yLRHJNb6PdmbD0YN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_12386d7f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12386d7fdcea93e86eaa8104afdd0e4e62b207ac69bde06f30e159ec674a9896"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:26:17"
  condition:
    hash.sha256(0, filesize) == "12386d7fdcea93e86eaa8104afdd0e4e62b207ac69bde06f30e159ec674a9896"
}
```

### Sample 35: `0fc560adeab6ae06`

| Field | Value |
|---|---|
| SHA-256 | `0fc560adeab6ae06edb3dd0be26107f7a988c669e39473f4fec4e9358b1edec4` |
| Family label | `RRCfgImplant` |
| File name | `download.exe` |
| File type | `exe` |
| First seen | `2026-12-10 13:25:16` |
| Reporter | `James_inthe_box` |
| Tags | `exe, RRCfgImplant` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `491b9a2ee9456e15d2cd4a8a95490524` |
| SHA-1 | `0b395736974696174721a0993acb0afc019e2b7a` |
| SHA-256 | `0fc560adeab6ae06edb3dd0be26107f7a988c669e39473f4fec4e9358b1edec4` |
| SHA3-384 | `d0c1a203baaca3c1d993d077fdc25c77fe68269e6b0ac75ef332ca57af9a3e1c521d6f4e4562d4812794c05ed2608416` |
| IMPHASH | `45e385d2e01d4439c34c0cb8052d1bd7` |
| TLSH | `T167346B07B2BC50E5E263D23589A14665B772BC5147349BEB13E083769FA33D0AF39B24` |
| SSDEEP | `3072:hoq60Ce2/u4edItrZCMIlhHF1eWkx3OLS10C0VIQgrbVHLepDLuIHS4PPF7ONDG7:hX+I3VKp1bPN6buyAeT8a` |
| ICON-DHASH | `b2f4cce4d0ec71b2` |

#### Technical Assessment

- The sample is tracked as `RRCfgImplant` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RRCfgImplant_035_0fc560ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fc560adeab6ae06edb3dd0be26107f7a988c669e39473f4fec4e9358b1edec4"
    family = "RRCfgImplant"
    file_name = "download.exe"
    file_type = "exe"
    first_seen = "2026-12-10 13:25:16"
  condition:
    hash.sha256(0, filesize) == "0fc560adeab6ae06edb3dd0be26107f7a988c669e39473f4fec4e9358b1edec4"
}
```

### Sample 36: `9b984cb30380380b`

| Field | Value |
|---|---|
| SHA-256 | `9b984cb30380380b58fa11683c809ae8b64d736a90e11f15bbb8361460dd9dd0` |
| Family label | `Mirai` |
| File name | `splsh4` |
| File type | `elf` |
| First seen | `2026-12-10 13:25:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `adac81c5e1071adeb5e1517c6b94827d` |
| SHA-1 | `9cc281b85bdf9c904e19574b71478555673e5f4f` |
| SHA-256 | `9b984cb30380380b58fa11683c809ae8b64d736a90e11f15bbb8361460dd9dd0` |
| SHA3-384 | `c496b773647920461869d7fa0dc9e29b62d130d9f46cd4b72d7d549d76a63547f29190f650a3beadd2f0fb52348bb3d9` |
| TLSH | `T14FE3BF73D5A45E95D1285A70B4B1DF784F23B3A482432EB7B9ADCF291183E88F1453B8` |
| SSDEEP | `3072:1BsZuXUpcpg0g6VwBMdWQQNBAdcDjTWRGySB6wede7b:XsQkpWgKc+cCdcD+8xLede7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_9b984cb3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b984cb30380380b58fa11683c809ae8b64d736a90e11f15bbb8361460dd9dd0"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:25:14"
  condition:
    hash.sha256(0, filesize) == "9b984cb30380380b58fa11683c809ae8b64d736a90e11f15bbb8361460dd9dd0"
}
```

### Sample 37: `06dcbb0a60d23c83`

| Field | Value |
|---|---|
| SHA-256 | `06dcbb0a60d23c8371ce7ccdb3eb9505993fe21691af2a60ad16d605eba0510d` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-10 13:25:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b6902aa492b9908720f35e0d7e67cbb5` |
| SHA-1 | `3dd67798dd32b4022dfa27693b3fd5bd4de6f87c` |
| SHA-256 | `06dcbb0a60d23c8371ce7ccdb3eb9505993fe21691af2a60ad16d605eba0510d` |
| SHA3-384 | `3768deb97a8daa1cbb522239faec8978cdf1906c28aef4bf1739353b3ed34fcfb72b3672892d8258811dda6c34a12108` |
| TLSH | `T13BE3BF63D9B45E84C1185574B4F1DE784F2372A0814B1DF6BAAECE6E10C3E89F2497B8` |
| SSDEEP | `3072:mVtoHIeccW08zLIVk+SqhZl2VdU//U6FuAb0Pxys2:mooezWnU+k3edUU6oz5ys` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_06dcbb0a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06dcbb0a60d23c8371ce7ccdb3eb9505993fe21691af2a60ad16d605eba0510d"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:25:11"
  condition:
    hash.sha256(0, filesize) == "06dcbb0a60d23c8371ce7ccdb3eb9505993fe21691af2a60ad16d605eba0510d"
}
```

### Sample 38: `5bbdf62bbf91da0e`

| Field | Value |
|---|---|
| SHA-256 | `5bbdf62bbf91da0e61d1f3c3ae85847c4d71843df95eaecdd1705bcef5c01382` |
| Family label | `unknown` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-10 13:24:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0f885adc76237985a5f1edcd8154b77` |
| SHA-1 | `57644fb5229174eb95f3114d03a43631d49bbc9f` |
| SHA-256 | `5bbdf62bbf91da0e61d1f3c3ae85847c4d71843df95eaecdd1705bcef5c01382` |
| SHA3-384 | `6b2ed6d944a42b45012bccea2a2a216f9c1bd337d2a572d4029c5cc2f0d9be3d3a0edeb6e7e23a41e7223b74215fb644` |
| TLSH | `T12D566B56BC1C7422D6C976742F664398323DBC489F81C7236614BB7CAEF27588F236A1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:7nFZ8GLTmAov6e2/mDo3KXxP2uCXZhtUoiKhhMLxD89E35EB:7FZ8GLCD6h8o3KXx0phtVUtEB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_5bbdf62b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bbdf62bbf91da0e61d1f3c3ae85847c4d71843df95eaecdd1705bcef5c01382"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-10 13:24:24"
  condition:
    hash.sha256(0, filesize) == "5bbdf62bbf91da0e61d1f3c3ae85847c4d71843df95eaecdd1705bcef5c01382"
}
```

### Sample 39: `c96e2f0171bd5ab7`

| Field | Value |
|---|---|
| SHA-256 | `c96e2f0171bd5ab7ab90a8a36626949c43820f1e7e45807a5e10c787b345bb23` |
| Family label | `Mirai` |
| File name | `zerppc` |
| File type | `elf` |
| First seen | `2026-12-10 13:24:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f42643e142765043f40b3bccdf390fed` |
| SHA-1 | `0b212a6ea07f2254bd37208a12efc4a0fc7739b0` |
| SHA-256 | `c96e2f0171bd5ab7ab90a8a36626949c43820f1e7e45807a5e10c787b345bb23` |
| SHA3-384 | `6d2d210c68b91edcbe410f5901e81a2d42793ad6797a640fecbefbd175573c7b1f31d90ca20646cf323dc570b1690874` |
| TLSH | `T10EF38D45B7080A53E1971DB43A3F3BE0C7FE96D050F0A689391EBB4A52B5E37054AACD` |
| SSDEEP | `3072:Ez2VtzHikNOdAw/nTwIZGZBLeFjuaEwqdf5i5U/dGrdpb:EzuHRQdJ/KBLepwwqdf56U/0r3b` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_039_c96e2f01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c96e2f0171bd5ab7ab90a8a36626949c43820f1e7e45807a5e10c787b345bb23"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-10 13:24:15"
  condition:
    hash.sha256(0, filesize) == "c96e2f0171bd5ab7ab90a8a36626949c43820f1e7e45807a5e10c787b345bb23"
}
```

### Sample 40: `d37df9377ef430c2`

| Field | Value |
|---|---|
| SHA-256 | `d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-10 13:24:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1148d83091f6eb0d404d5fede1f62fb` |
| SHA-1 | `08550a5978fab63d053ff0c9692f0e5e3689c0ee` |
| SHA-256 | `d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70` |
| SHA3-384 | `2281b51a54ef0d50e9b77c5712c2dce1d8c5aad9aca5dcb00293d0fe06cb06232aa9c30300cdf720195248d414f1f295` |
| TLSH | `T18CE38ED6F287D0B3E52502B2042BF73B4675A67E0126DA8BE7B4DE36EC51D01970A72C` |
| TELFHASH | `t1f04159b72eb66eec73d09806831a2601df2ae13b795034ba067217d433f5d1162a6cfd` |
| SSDEEP | `3072:/oE2wrzaQQcyJbs2bh2/C8m+grXSm095ycWE+cuiAs8o+Sql:/29Q1ye/lgrXSm0qO7HF7ql` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_d37df937
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:24:12"
  condition:
    hash.sha256(0, filesize) == "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"
}
```

### Sample 41: `592c797e3c4ed982`

| Field | Value |
|---|---|
| SHA-256 | `592c797e3c4ed982c9826dd6d71ce568d6a4331a968e2133e99694c37497c4e9` |
| Family label | `Mirai` |
| File name | `splarm7` |
| File type | `elf` |
| First seen | `2026-12-10 13:23:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d651adce8c499e0672e4e731404c85c6` |
| SHA-1 | `8b427531709f65112627e32a0598ddf18df0f44e` |
| SHA-256 | `592c797e3c4ed982c9826dd6d71ce568d6a4331a968e2133e99694c37497c4e9` |
| SHA3-384 | `41d1583045bedf4ad022297803fc066cdaa1b37cb85492754c782a1292889ae18bb7574bfe52a2f6c53bed0c85d65e61` |
| TLSH | `T1CF04199ABD819F12D5C122BFFE6F518D332317B8E2EA71129E145B2463CA91B0F3B541` |
| TELFHASH | `t113c012106e0559b8a004487013f32ff2f062847e202915b281d44da88c53cc16042e46` |
| SSDEEP | `3072:bUJg6E4cCqZ345dj5K5OaRgpWXysKxnieGIV+T85777I/XcNATEyOffmajEs1Nre:4J7E4cCqZ345dj5EOaRg8Xl8vD+w5772` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_592c797e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "592c797e3c4ed982c9826dd6d71ce568d6a4331a968e2133e99694c37497c4e9"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:19"
  condition:
    hash.sha256(0, filesize) == "592c797e3c4ed982c9826dd6d71ce568d6a4331a968e2133e99694c37497c4e9"
}
```

### Sample 42: `ed530fe2ceb15596`

| Field | Value |
|---|---|
| SHA-256 | `ed530fe2ceb15596ced0009e06cb785d3774f5c2700954512a0d4d842f9ec306` |
| Family label | `Mirai` |
| File name | `arm6` |
| File type | `elf` |
| First seen | `2026-12-10 13:23:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fe8786c2142154c4e6497e8f848a5f41` |
| SHA-1 | `7ed393ddddeedf1a94ff090babb091380d6b91d4` |
| SHA-256 | `ed530fe2ceb15596ced0009e06cb785d3774f5c2700954512a0d4d842f9ec306` |
| SHA3-384 | `87dbef19abb600d2dea836ca019f5ee62f141be1bb212ad2f5802e77d796c249268d0be349a019deb782b8b4de52ecad` |
| TLSH | `T1A7043A8ABD919B12D5C122BBFE2E528D332317BCD3DA72169E145F24778B41B0E3B941` |
| TELFHASH | `t19fc022300c4254686370a28482fcf3348910f0bd034059e312900cb45d0788aa130a0b` |
| SSDEEP | `3072:ydPt55jnU1a9b6ft13xfmMW6QtDa/eGfwHI6JU/XqVU7WjTYaoqzRmGD8bvNLF5Q:yd155jnU1a9bIt13FmV6i5rHI2+qVZjd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_042_ed530fe2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed530fe2ceb15596ced0009e06cb785d3774f5c2700954512a0d4d842f9ec306"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:16"
  condition:
    hash.sha256(0, filesize) == "ed530fe2ceb15596ced0009e06cb785d3774f5c2700954512a0d4d842f9ec306"
}
```

### Sample 43: `5b52a215249a815e`

| Field | Value |
|---|---|
| SHA-256 | `5b52a215249a815e84497ba171247d7fcde707622c5f1e75920241f4c0473b3b` |
| Family label | `unknown` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2026-12-10 13:23:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `86a21566b38a7ff6772b1ecb3da108e5` |
| SHA-1 | `e92cfeb4f773725f90d2afcbcfe7f2ec64b35555` |
| SHA-256 | `5b52a215249a815e84497ba171247d7fcde707622c5f1e75920241f4c0473b3b` |
| SHA3-384 | `28eea83f417835ed4885fb8dc93f8b1c67e9bd02c021f795c98cbbfb742ad427c581f8f8e9e285a9fdd81000730f08ea` |
| TLSH | `T15C85337A9FB75946F0DE31FEE30A134CCCE5390A4AC4681C97ECCEADF6956841081E99` |
| SSDEEP | `24576:jgLixsVdyWV5ebkdQIuoXWj8BPRv+2brG2V7C8j9a+C/gZ7/FUStXM2ZDQywI+:sLixsDy06j8XRS2VnJC/gZ7FU8zk/I+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_5b52a215
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b52a215249a815e84497ba171247d7fcde707622c5f1e75920241f4c0473b3b"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:14"
  condition:
    hash.sha256(0, filesize) == "5b52a215249a815e84497ba171247d7fcde707622c5f1e75920241f4c0473b3b"
}
```

### Sample 44: `47fb32f9568d5379`

| Field | Value |
|---|---|
| SHA-256 | `47fb32f9568d5379c4be1caa775fc7c749ba01ded9081c15cb50dcf97b0377eb` |
| Family label | `unknown` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-10 13:23:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fed6274a308deb4e7f01f72a4094b3a0` |
| SHA-1 | `d8c0f02c6a834c7dcb4e2f588824ff3c1d8aa5da` |
| SHA-256 | `47fb32f9568d5379c4be1caa775fc7c749ba01ded9081c15cb50dcf97b0377eb` |
| SHA3-384 | `8111be0da7188c4d43d16fe7c0098d233bac53927e69091d809ecc34fd1a7134edf49774b5a7ac57c64ba60a2f2a4c7f` |
| TLSH | `T10666F7C1ED91D24AC63D6D31EFD6EFD8E2262E315DC85A8AD9C8F73E1CB214480B55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:ExHsaoy1jLN5kPjEsZABUCPayIroNZ30EcmJvgDK7NTXGxpRVLHHDt5ES:ExHsaoy1jx5ujEy4PsKJwThnDjES` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_47fb32f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47fb32f9568d5379c4be1caa775fc7c749ba01ded9081c15cb50dcf97b0377eb"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:11"
  condition:
    hash.sha256(0, filesize) == "47fb32f9568d5379c4be1caa775fc7c749ba01ded9081c15cb50dcf97b0377eb"
}
```

### Sample 45: `c5f49e8b39930a51`

| Field | Value |
|---|---|
| SHA-256 | `c5f49e8b39930a515d3818190bcb7e9398ed8b984d20e805bee616af999aeb06` |
| Family label | `unknown` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-10 13:20:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c6bfb6250562f53fa76ae7f5277d8e8` |
| SHA-1 | `0ec5eb3c20c762c74be6dcf8102eb3c2db06241b` |
| SHA-256 | `c5f49e8b39930a515d3818190bcb7e9398ed8b984d20e805bee616af999aeb06` |
| SHA3-384 | `2d9f7932e674fae345a72b898c3ede8eeb6ef1deaefb22f8193fc7c8ac365a16b912be4d4c76b5de4cb798e64615d57b` |
| TLSH | `T10A568D95BC1E7472D6CD76342F7242887238BC489F81C7272A14BB7DA9F27588F23661` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:n1YrK0ETnpmssi/5Yowlecz77AJBtCtU5rqVDmes3p8mMaGZTB/GE35EV:nGrK0EzpCiaowlecz77YBt6vREV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_c5f49e8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5f49e8b39930a515d3818190bcb7e9398ed8b984d20e805bee616af999aeb06"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:34"
  condition:
    hash.sha256(0, filesize) == "c5f49e8b39930a515d3818190bcb7e9398ed8b984d20e805bee616af999aeb06"
}
```

### Sample 46: `c0539569d1b13ae7`

| Field | Value |
|---|---|
| SHA-256 | `c0539569d1b13ae76a00799487482879c73b9f43d36d7d07876310359f52c0d6` |
| Family label | `Mirai` |
| File name | `armv7l` |
| File type | `elf` |
| First seen | `2026-12-10 13:20:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `010ad379cb794e1cdcb0b4758890908b` |
| SHA-1 | `20e9bebfd5c41f74da0149012b2acc27e4f56b18` |
| SHA-256 | `c0539569d1b13ae76a00799487482879c73b9f43d36d7d07876310359f52c0d6` |
| SHA3-384 | `6806f9f41db868e6599d09817e0cc571a39a0258b7cc8735e5863c73d2577467b3e7b68ba880a6452d9709ecf2c34b27` |
| TLSH | `T1DB445B07E6818E27C4D21BB5BAAF42463332A7A5D3DB3206DD245FB4378679F0973A41` |
| TELFHASH | `t11141fb72abb0d612a761cc148dfd97a2102dcb131285fe37ef21888c641904ee97ac9f` |
| SSDEEP | `6144:OJcz+bZW4FLRjaE6XnQdZTltwZXrGiKSDz7M/9MmmKlx5ykT6:OJczaI4FLRjaE6XnQdZQsgI/CmmKv5yp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_c0539569
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0539569d1b13ae76a00799487482879c73b9f43d36d7d07876310359f52c0d6"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:18"
  condition:
    hash.sha256(0, filesize) == "c0539569d1b13ae76a00799487482879c73b9f43d36d7d07876310359f52c0d6"
}
```

### Sample 47: `9ac114f11cfb5039`

| Field | Value |
|---|---|
| SHA-256 | `9ac114f11cfb5039c7ab2e6fb1c6558621f28d1c97c548fcfe82a49684cdb057` |
| Family label | `unknown` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-10 13:20:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0547720bec74c571905fe49236793a4d` |
| SHA-1 | `69f6422f0c901cb6289d6d6505247b0d8c3aa47b` |
| SHA-256 | `9ac114f11cfb5039c7ab2e6fb1c6558621f28d1c97c548fcfe82a49684cdb057` |
| SHA3-384 | `acbd688b00fa01aa69cfabf022c7f4df626e45c5bd7eda566ed1c149038021f311602030057689cc5b69af18cba4e00f` |
| TLSH | `T17D85333AD7ED1A2BE98E54743F156CC753F785A283845A732C24CBE7E3D40B68C98186` |
| SSDEEP | `49152:6rkPpt67saykqUzSICfERalh4N/Fosjl6mW:kkPptMsanqdfE4h4N/FoJj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_9ac114f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ac114f11cfb5039c7ab2e6fb1c6558621f28d1c97c548fcfe82a49684cdb057"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:16"
  condition:
    hash.sha256(0, filesize) == "9ac114f11cfb5039c7ab2e6fb1c6558621f28d1c97c548fcfe82a49684cdb057"
}
```

### Sample 48: `acf322ddf191c60e`

| Field | Value |
|---|---|
| SHA-256 | `acf322ddf191c60ec8241ab15d5ad9f9e3c7e8185695c9f13773eb7856f2ee64` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-10 13:20:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9cc9d8dbd817c7ca710e8ef147c721b1` |
| SHA-1 | `f979a217c3b9c66b2822ac999a4d2ff4e7c9c44c` |
| SHA-256 | `acf322ddf191c60ec8241ab15d5ad9f9e3c7e8185695c9f13773eb7856f2ee64` |
| SHA3-384 | `f5bfafeb245a50f3d64855f001e79f1f7327a796e1237ab025d391ac1359403c3eec904f1adff64d5dba31ce50d9edac` |
| TLSH | `T13BF32985BD918A22C5C5267BFA6F428D372313B8D3EA3107CE14AF65778B46B0E3B541` |
| TELFHASH | `t1bb5164505e4c4bfdb3d242a5ceea610bd576359a571128034e6dda2fda83cc27029c1b` |
| SSDEEP | `3072:1sjv1zVrlcVC5VOdYSd86G1m49zdH1WQ0RJoYrWetoS1sEQWITMb:1sjNzVp15VuYSd8lTzdVWQ0RJPyetj13` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_acf322dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "acf322ddf191c60ec8241ab15d5ad9f9e3c7e8185695c9f13773eb7856f2ee64"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:13"
  condition:
    hash.sha256(0, filesize) == "acf322ddf191c60ec8241ab15d5ad9f9e3c7e8185695c9f13773eb7856f2ee64"
}
```

### Sample 49: `efb440f3d1b7f340`

| Field | Value |
|---|---|
| SHA-256 | `efb440f3d1b7f340710e102de4389bf2e7d2f045cc149421176b2a41b38b3e02` |
| Family label | `Mirai` |
| File name | `splmpsl` |
| File type | `elf` |
| First seen | `2026-12-10 13:19:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8d9e850e2b4082adabcc496674a402b` |
| SHA-1 | `e236ca77968357d9fb3ddce56d913cbb8c71fb94` |
| SHA-256 | `efb440f3d1b7f340710e102de4389bf2e7d2f045cc149421176b2a41b38b3e02` |
| SHA3-384 | `37040836f4989308632fae1e6dada5c78dd72de9d772d7d684a82b373ad73cad882dbe71c13e196d22f5f4db2555c2ab` |
| TLSH | `T17A24180ABF214FFBD86FDD3746ED1B46248C554332A83B753A34C918F68A24B5AD3864` |
| SSDEEP | `3072:Xh4HUXyUsJGVUAZPtb4D6LdAI1qWai/HmsLv2qQh3oZwmkEO1GXcji:AUXNwGSKR4D6p1XnDzs3oZw1kXcj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_efb440f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efb440f3d1b7f340710e102de4389bf2e7d2f045cc149421176b2a41b38b3e02"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-10 13:19:12"
  condition:
    hash.sha256(0, filesize) == "efb440f3d1b7f340710e102de4389bf2e7d2f045cc149421176b2a41b38b3e02"
}
```

### Sample 50: `0e0828ebb44b06a1`

| Field | Value |
|---|---|
| SHA-256 | `0e0828ebb44b06a17da0e1f06e7cc7b77fd913ef4cfce93d9bad37b16e0192e8` |
| Family label | `Mirai` |
| File name | `armv7l` |
| File type | `elf` |
| First seen | `2026-12-10 13:19:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33bd19c25bd2fbf5d34cbc09b4614cbb` |
| SHA-1 | `b20059ee7377faab6a908a723c1b551b76428200` |
| SHA-256 | `0e0828ebb44b06a17da0e1f06e7cc7b77fd913ef4cfce93d9bad37b16e0192e8` |
| SHA3-384 | `595328665861cad8445fa2cfd9413452b42a5921b515eb6e7c7385c873bb0f8ceb3db652f37e1abdb28e54a08ec4d5d1` |
| TLSH | `T107542AAB76B6A990CAD444B9F15582FC334382E983FA7509DE11FE70BB4D0096D3D683` |
| SSDEEP | `6144:8ZK+155g9s2QBK15zucrGXJSs3H7AFnK2W+H3IdId:anguhBaNLVK2WbE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_0e0828eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e0828ebb44b06a17da0e1f06e7cc7b77fd913ef4cfce93d9bad37b16e0192e8"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-12-10 13:19:09"
  condition:
    hash.sha256(0, filesize) == "0e0828ebb44b06a17da0e1f06e7cc7b77fd913ef4cfce93d9bad37b16e0192e8"
}
```

### Sample 51: `2455c4be8503692e`

| Field | Value |
|---|---|
| SHA-256 | `2455c4be8503692e54c6a8767e45be3da9ed4f747a11c4ef95de40e08a2dd3a4` |
| Family label | `unknown` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-10 13:17:52` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d24b3901c132de4f655fe4184a3fdcbd` |
| SHA-1 | `10e9268b7db1a4004183b7b84300026d14fb21c4` |
| SHA-256 | `2455c4be8503692e54c6a8767e45be3da9ed4f747a11c4ef95de40e08a2dd3a4` |
| SHA3-384 | `659cef198d84f889cce3cee29157bc3f3a39aa2219c529643c71c70beb16e3440beeda3674fd169843b1b661af4d08cd` |
| TLSH | `T1D8661897B9D24942C4E43637BCBE81C433634EBA9B8B52566D05FE383ABE1D90E35314` |
| TELFHASH | `t107e0d8a19b5d338c67d184949a4d166999ec3ab817002f4cdf5e170b4a764cf34ca42b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:EbeWQCuRk9P7OrYBAncikTcbbLZC/WGSjex+94hj0DPlEg5EZ:EbeGuSUYBAnRBNex+Aj0DfEZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_2455c4be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2455c4be8503692e54c6a8767e45be3da9ed4f747a11c4ef95de40e08a2dd3a4"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-10 13:17:52"
  condition:
    hash.sha256(0, filesize) == "2455c4be8503692e54c6a8767e45be3da9ed4f747a11c4ef95de40e08a2dd3a4"
}
```

### Sample 52: `f78bc76fb828714b`

| Field | Value |
|---|---|
| SHA-256 | `f78bc76fb828714bd87a73b1b97820a875a9ea80b7db0dd863355eeb82d16294` |
| Family label | `Mirai` |
| File name | `nklarm7` |
| File type | `elf` |
| First seen | `2026-12-10 13:17:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1676563ce2ea07260baecefd4d9329bd` |
| SHA-1 | `671d4ebb87b9ea58ac5a1927458ff8394312e062` |
| SHA-256 | `f78bc76fb828714bd87a73b1b97820a875a9ea80b7db0dd863355eeb82d16294` |
| SHA3-384 | `743e8c21efdfb6fded35fc05e62d19906dd0d908d60e4b7fa49c80a4c2070b943096194bd7e7faf8d2e1cb63efa10da7` |
| TLSH | `T1FD04288ABD819F12D5D121BBFE6F518D336317BCE2EA71029E149B2463CA91B0F3B541` |
| TELFHASH | `t11fc08cf0094ea9a8b5a05ec680f3bf77f622d5af9f842ef942c08d4cc063d063460a47` |
| SSDEEP | `3072:vxD7BjUcnmN8yj84AKQTd/AnAC0x1FeGiWYd12p777r/XWSAY1TefaXIVuRvN1FJ:vxXFUcnm2yj3AKQTdonJ+q6Yqp7777W6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_f78bc76f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f78bc76fb828714bd87a73b1b97820a875a9ea80b7db0dd863355eeb82d16294"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:17:13"
  condition:
    hash.sha256(0, filesize) == "f78bc76fb828714bd87a73b1b97820a875a9ea80b7db0dd863355eeb82d16294"
}
```

### Sample 53: `079ebaead59bc8d2`

| Field | Value |
|---|---|
| SHA-256 | `079ebaead59bc8d2ea6f29d7b52cb755f66978bc895a4a45cdf439cef57235cc` |
| Family label | `unknown` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-10 13:16:48` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb053e5cac3fae607b63fb4e19af665f` |
| SHA-1 | `406534d0aeb0e8346440ff0afb9e5ccba1c14d8e` |
| SHA-256 | `079ebaead59bc8d2ea6f29d7b52cb755f66978bc895a4a45cdf439cef57235cc` |
| SHA3-384 | `4b00962a016bedeb7b6a70edde723c5adac670f9afe85bedfd57bf71b53c580fe59b05e513ad651f2f983136e27f1ff4` |
| TLSH | `T14C661897B9C24942C4E43677BCBE81C433631EBA9B8652566D05FE383EBE1D90E38714` |
| TELFHASH | `t161d05e598f4d27ccebd054e0445c02294ac47efc1350bf899e9e268a0a165cb309b454` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:caa7jSjAzv8KlcIpSNoHrZH+u6rxwfzn5w2bedTkrlEg5Ej:NaFl5AerJbedw7Ej` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_079ebaea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "079ebaead59bc8d2ea6f29d7b52cb755f66978bc895a4a45cdf439cef57235cc"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-10 13:16:48"
  condition:
    hash.sha256(0, filesize) == "079ebaead59bc8d2ea6f29d7b52cb755f66978bc895a4a45cdf439cef57235cc"
}
```

### Sample 54: `7985c203cf203f26`

| Field | Value |
|---|---|
| SHA-256 | `7985c203cf203f26fad0dd7a0560fa5005d9f7284abaf7df58d68764e94cb511` |
| Family label | `Mirai` |
| File name | `nklspc` |
| File type | `elf` |
| First seen | `2026-12-10 13:16:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a01fde7bc8a9099db9fd8af58e1160c4` |
| SHA-1 | `ed4665099107399dad4824ecbbd2845728e1e897` |
| SHA-256 | `7985c203cf203f26fad0dd7a0560fa5005d9f7284abaf7df58d68764e94cb511` |
| SHA3-384 | `9b3d800f24cdd594c282505a7a7133dc803886c80be31d83fe9146ad456350fd6663bfe8024834b5049517dd6b4816a8` |
| TLSH | `T133F36C327D7A1D1FC4C464BA51F74321F1F2178A24B8CA1D7EB10E8DEF2965032676AA` |
| SSDEEP | `3072:eBrg2k9Zwh3JPPa4zll6RI42C/mxOzW1T:eBNh3JPRl6RtmxkW1T` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_7985c203
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7985c203cf203f26fad0dd7a0560fa5005d9f7284abaf7df58d68764e94cb511"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-10 13:16:20"
  condition:
    hash.sha256(0, filesize) == "7985c203cf203f26fad0dd7a0560fa5005d9f7284abaf7df58d68764e94cb511"
}
```

### Sample 55: `a8e8f64d16075a11`

| Field | Value |
|---|---|
| SHA-256 | `a8e8f64d16075a11f10fb23daeb33c2b3df433ed1fa9738c111221e663694faf` |
| Family label | `unknown` |
| File name | `8` |
| File type | `elf` |
| First seen | `2026-12-10 13:16:17` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37f42a6d50846791fe72076c8b74c676` |
| SHA-1 | `b97cec0c67a91971e045801f8c63016ce43d25e6` |
| SHA-256 | `a8e8f64d16075a11f10fb23daeb33c2b3df433ed1fa9738c111221e663694faf` |
| SHA3-384 | `281f93b56d1832b09cf221fed60ce7af1fc15e6cae70358668e8bdedeec9ee67224632a29c53e13eada79403bcc990d2` |
| TLSH | `T16076F918ADC42BE6C46C4B7484EAC95622B46E104AF1463625A1FFEDBC772397F47C8C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:nwOvlxsJVmyy0G6TAEsbmgkChtKog8JeVsbt2CNAFEg5E4:GG6MXkCqKkE4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_a8e8f64d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8e8f64d16075a11f10fb23daeb33c2b3df433ed1fa9738c111221e663694faf"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-10 13:16:17"
  condition:
    hash.sha256(0, filesize) == "a8e8f64d16075a11f10fb23daeb33c2b3df433ed1fa9738c111221e663694faf"
}
```

### Sample 56: `ca911046d4876332`

| Field | Value |
|---|---|
| SHA-256 | `ca911046d48763329ca7a805b8c6fa9cce233e9d11d74909d6e63d6ffc82f086` |
| Family label | `unknown` |
| File name | `13` |
| File type | `elf` |
| First seen | `2026-12-10 13:15:28` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f1d2349e2f0a0c5ae56c71511b70ff42` |
| SHA-1 | `b24b7b49f408c82246556616dc5fbeab3fa2dc61` |
| SHA-256 | `ca911046d48763329ca7a805b8c6fa9cce233e9d11d74909d6e63d6ffc82f086` |
| SHA3-384 | `df1702ba17f67933a87c0df60fcbbb70ae79e5b176c41ab8de8ab37e89168743e0ea8e520f39e3ded034e06acd19ae89` |
| TLSH | `T1D166F7C1AD91D28AC63D6D31EFE6EFD8D2273E315C885A4AC9D8F73E1CB214484B55A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:nUoRBWXbJd6bL4HoGe0ifKwT7f61AMH0veJo30EcmjvgMHKNYyx7HHDt5EF:nUoRBWXbJMb8HZno/6yMH0hHMx7nDjEF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_ca911046
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca911046d48763329ca7a805b8c6fa9cce233e9d11d74909d6e63d6ffc82f086"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:28"
  condition:
    hash.sha256(0, filesize) == "ca911046d48763329ca7a805b8c6fa9cce233e9d11d74909d6e63d6ffc82f086"
}
```

### Sample 57: `fac5c029be0d066b`

| Field | Value |
|---|---|
| SHA-256 | `fac5c029be0d066b1d03b6b146b3d46c83a3836563c5f774152ad38e97c83f1c` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-10 13:15:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bb6f275ec1d5041539be9a530609276f` |
| SHA-1 | `0ff7ff58be966e15721925c2706bad86d4093770` |
| SHA-256 | `fac5c029be0d066b1d03b6b146b3d46c83a3836563c5f774152ad38e97c83f1c` |
| SHA3-384 | `26a4809ec25033606ac705a6ae80fe874404be02a0b4f373a762db8c971ae833114664d7e4d6dd9ad47c8c65c5c24a40` |
| TLSH | `T18EE38CD2E283D0F1E95A067114A7F7774A74F77A0125DA83F7B8AE37AC12601930A76C` |
| TELFHASH | `t164517fb21fad27e833d4da02d31a6b31ed6ac23b26903556567323d432f7d11a326c79` |
| SSDEEP | `3072:ZXTlarVPp657b/KdxU2nmKgzoSyVayKeEkXln02oCv+bKNQ:Wp65exZgzoSyERBkGs/NQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_fac5c029
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fac5c029be0d066b1d03b6b146b3d46c83a3836563c5f774152ad38e97c83f1c"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:24"
  condition:
    hash.sha256(0, filesize) == "fac5c029be0d066b1d03b6b146b3d46c83a3836563c5f774152ad38e97c83f1c"
}
```

### Sample 58: `166c827286ec9ff5`

| Field | Value |
|---|---|
| SHA-256 | `166c827286ec9ff5c360ba3093e36d94e1bbce2d9ab8133a2e9bbf5c3058c0b8` |
| Family label | `unknown` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-10 13:15:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3557fab29871bbcad7610863e773169d` |
| SHA-1 | `bf4d8f0bf7c51094180e6313e244886fc25de978` |
| SHA-256 | `166c827286ec9ff5c360ba3093e36d94e1bbce2d9ab8133a2e9bbf5c3058c0b8` |
| SHA3-384 | `17c76949afb22f06ced4c4fd758d985ce5b5e3be828b51233895fe7aab3447deda5bb5e9c150495f0ac47a0a212c3b36` |
| TLSH | `T1B18533E6328918D799B541E22F7E7091AD0B04A5DC1E678D954F2FDC3DF068301ABB36` |
| SSDEEP | `49152:ksApGJ3IJgzEsdz42IFemfViAYYfHl25dp4Rb/SnG7G:CpGyuKFHfViUcdp4YgG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_166c8272
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "166c827286ec9ff5c360ba3093e36d94e1bbce2d9ab8133a2e9bbf5c3058c0b8"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:22"
  condition:
    hash.sha256(0, filesize) == "166c827286ec9ff5c360ba3093e36d94e1bbce2d9ab8133a2e9bbf5c3058c0b8"
}
```

### Sample 59: `eea42b5a2ff8b4b7`

| Field | Value |
|---|---|
| SHA-256 | `eea42b5a2ff8b4b7d0fe7706ec53081ae80e1c8940dc8796fa3e7be2dcca12a5` |
| Family label | `Mirai` |
| File name | `nklsh4` |
| File type | `elf` |
| First seen | `2026-12-10 13:15:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `92da40fba0b6a8248e498188bd7599c0` |
| SHA-1 | `2abaac5bd60954fe31252ffe8f1c50285e73523f` |
| SHA-256 | `eea42b5a2ff8b4b7d0fe7706ec53081ae80e1c8940dc8796fa3e7be2dcca12a5` |
| SHA3-384 | `68f257029f3e2b550ca25b22e69fcef8482a329902cac8a12c25b53ea74e44cf91939d0fb5093824e2d86ce90e19d7df` |
| TLSH | `T1D1E3A073D9A41D44C1295674B8B1DF782F13739081472EBE6AADD76A50C3EC8F2853B8` |
| SSDEEP | `3072:WOI6vLncI00L/fFUb22Qla2d58rCGwButcFZJiqW:Wb6zn308NiEBd5DRUsjiq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_eea42b5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eea42b5a2ff8b4b7d0fe7706ec53081ae80e1c8940dc8796fa3e7be2dcca12a5"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:19"
  condition:
    hash.sha256(0, filesize) == "eea42b5a2ff8b4b7d0fe7706ec53081ae80e1c8940dc8796fa3e7be2dcca12a5"
}
```

### Sample 60: `8165025d9f6b1362`

| Field | Value |
|---|---|
| SHA-256 | `8165025d9f6b13629f37d634b14bd65427dd1a4f7b886ee76900901e37aabd44` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-10 13:15:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79fc4f557ec137bf8014c4635673a4a8` |
| SHA-1 | `9fcfec0bd3e14f934f91a12267a259673825af7e` |
| SHA-256 | `8165025d9f6b13629f37d634b14bd65427dd1a4f7b886ee76900901e37aabd44` |
| SHA3-384 | `a54ec354c64dfefa8bd599dab9b93c856985db33d023dd8de27d8cf626a9ba8d67c4cd8832d9e72ad30510cff4e0611d` |
| TLSH | `T15B24F80E7E619F3DF668C7354BB78B21979923D613E1C681E1ACE5001E2434E646FFA8` |
| TELFHASH | `t15c31c318497413e0a7715c5d1aedfb77a26130df2b252d27ce21a9aaab7cd819e10c0d` |
| SSDEEP | `3072:h3UANV4zwrKYLm6qVTzlszYx8Wnexj1rjz5KUJKHvyF:h3viwrBSJzEE8DfXzYUkHvu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_8165025d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8165025d9f6b13629f37d634b14bd65427dd1a4f7b886ee76900901e37aabd44"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:16"
  condition:
    hash.sha256(0, filesize) == "8165025d9f6b13629f37d634b14bd65427dd1a4f7b886ee76900901e37aabd44"
}
```

### Sample 61: `4e3853358b48b8f9`

| Field | Value |
|---|---|
| SHA-256 | `4e3853358b48b8f96209fe92298c69ba69932fc8baaaa69739e7c37a33af5369` |
| Family label | `unknown` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-10 13:15:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62b239c3b69eb9dbbea14c7c5e4178ac` |
| SHA-1 | `130757001b13abd836124e6f1be8065353c11ab1` |
| SHA-256 | `4e3853358b48b8f96209fe92298c69ba69932fc8baaaa69739e7c37a33af5369` |
| SHA3-384 | `8bad1a1409dd4476f4172a9a99d97b0abd36507529f393e2f5ab072515b88289e29a2737833b49a658d964ad6a8ac5fa` |
| TLSH | `T19F853383327EEC67C6703B398FB59019929A8329D2316F395B65EC131E99D4143B7A0F` |
| SSDEEP | `49152:feKx5qNK5Uuu1m6rIc1Nv42g8iYvGneXezEL:fe+mK/6m5GNvO8LOn2yEL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_4e385335
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e3853358b48b8f96209fe92298c69ba69932fc8baaaa69739e7c37a33af5369"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:14"
  condition:
    hash.sha256(0, filesize) == "4e3853358b48b8f96209fe92298c69ba69932fc8baaaa69739e7c37a33af5369"
}
```

### Sample 62: `ce8a02ab34ea3965`

| Field | Value |
|---|---|
| SHA-256 | `ce8a02ab34ea3965b23e0bf7d6e08d42553a4e2654dc64520e360dd5988f7793` |
| Family label | `unknown` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-10 13:14:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `76f77036c74139252d1dbe3a88d0fe52` |
| SHA-1 | `3590f5fc3b6fb67b739744c8f0a936e3a01ce909` |
| SHA-256 | `ce8a02ab34ea3965b23e0bf7d6e08d42553a4e2654dc64520e360dd5988f7793` |
| SHA3-384 | `e4ec37927e9b5be719939a8ed497f46c52d2f7950cdce68b41bce38c958c77171b8ad80b1d82db41d956ccccabe4c7b3` |
| TLSH | `T17A663A52FA082F95C924493385E34EA127726D546B319B83E704F2BFACB73460F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:EDAehNiHJCqWx2QaYT77ethkp6ka9N3lA9nHRW0w1zNSkE35Ei:yAehNiH0qWxsYT77ethkagcJNIEi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_ce8a02ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce8a02ab34ea3965b23e0bf7d6e08d42553a4e2654dc64520e360dd5988f7793"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-10 13:14:43"
  condition:
    hash.sha256(0, filesize) == "ce8a02ab34ea3965b23e0bf7d6e08d42553a4e2654dc64520e360dd5988f7793"
}
```

### Sample 63: `99581d5462cd9864`

| Field | Value |
|---|---|
| SHA-256 | `99581d5462cd9864d113db69e18dac916f949d2fd4652b32a38e7d4e50139a98` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-10 13:14:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f42f1a266f52c3bcafc0fc2e2a23eaf5` |
| SHA-1 | `70835dd7fec03d5697f5e701560f8e364d6e3e36` |
| SHA-256 | `99581d5462cd9864d113db69e18dac916f949d2fd4652b32a38e7d4e50139a98` |
| SHA3-384 | `de352d25183a9bfe313b9e1bd5dd294ce755b6d8de006ba660d533cdd91f786b1790bd4b53d302d68c45ae6a50b2e634` |
| TLSH | `T145046D327D7A1D1BC4C4647B61F74331F1B2278A24A8CA1D7EB10E8DEF1965032677AA` |
| SSDEEP | `3072:JaSEVXlZRdfdElMdJPlylBBAuNwUH1xT79:JaGedJPgldyUvT79` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_99581d54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99581d5462cd9864d113db69e18dac916f949d2fd4652b32a38e7d4e50139a98"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-10 13:14:11"
  condition:
    hash.sha256(0, filesize) == "99581d5462cd9864d113db69e18dac916f949d2fd4652b32a38e7d4e50139a98"
}
```

### Sample 64: `32acdf0ebd250234`

| Field | Value |
|---|---|
| SHA-256 | `32acdf0ebd250234c944129ad0c43a38d540986ebae7ea8d239c0b30f01aafdc` |
| Family label | `Mirai` |
| File name | `nabmpsl` |
| File type | `elf` |
| First seen | `2026-12-10 13:13:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e5d297e55e0782473a09aaa18c218996` |
| SHA-1 | `01abac9de7ff51950aeb6fd91c5131031b8be7f1` |
| SHA-256 | `32acdf0ebd250234c944129ad0c43a38d540986ebae7ea8d239c0b30f01aafdc` |
| SHA3-384 | `746eb45e0c965225874684d95be794b568a688b27f7ae06526ea5acb2f66c1f393a9e6ba64c4c3e09ffa8a9de92643e8` |
| TLSH | `T1D824180ABF214FFBD86FDD3746ED1B46248C554332A83B753A34C918F68A24B5AD3864` |
| SSDEEP | `3072:Xh4HUXycoJGVUAZPtb4D6LdAINqWai/HmsLv2qQh3oZwmkEO1GXcjY:AUXxkGSKR4D6pNXnDzs3oZw1kXcj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_32acdf0e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32acdf0ebd250234c944129ad0c43a38d540986ebae7ea8d239c0b30f01aafdc"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-10 13:13:15"
  condition:
    hash.sha256(0, filesize) == "32acdf0ebd250234c944129ad0c43a38d540986ebae7ea8d239c0b30f01aafdc"
}
```

### Sample 65: `ab258e0d8104540e`

| Field | Value |
|---|---|
| SHA-256 | `ab258e0d8104540ea5dd864cde18a0a28c048ee17316758ceb3f4ddac3aeca65` |
| Family label | `unknown` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-10 13:13:12` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b74a5d73ca12c3c2154d438873845258` |
| SHA-1 | `101b8eef847728178a9905b82cffd1415060deec` |
| SHA-256 | `ab258e0d8104540ea5dd864cde18a0a28c048ee17316758ceb3f4ddac3aeca65` |
| SHA3-384 | `8ab5d97a3b990110ccb292af8c1fdf94f64b9d5c6002ae5b357e83da12585f7280aac0c641091686e6d6511ee1a38331` |
| TLSH | `T1DF7617137B69EB1FC62421345DB2CA9427691C9641D79527B386F308E9F20BC8A6FCF1` |
| TELFHASH | `t1b69002110485540c696408745d3cf20166e0981390380419bf541d95011c419221c469` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:/FopBe+hzhlLhUu59t6zngBoy6J78CBFboglej8RY0//VbHHEt5EJ:K6TJ7bu0RnEjEJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_ab258e0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab258e0d8104540ea5dd864cde18a0a28c048ee17316758ceb3f4ddac3aeca65"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-10 13:13:12"
  condition:
    hash.sha256(0, filesize) == "ab258e0d8104540ea5dd864cde18a0a28c048ee17316758ceb3f4ddac3aeca65"
}
```

### Sample 66: `b70471532d17219b`

| Field | Value |
|---|---|
| SHA-256 | `b70471532d17219bd11453031cc1a589aab2cebb729c97dbd4567ab5851815f4` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-10 13:12:44` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `56f4e6bca9afac48515343ff0be9bcf0` |
| SHA-1 | `c123d7c7aed53596d9d3a986c7a349b6bcfb1763` |
| SHA-256 | `b70471532d17219bd11453031cc1a589aab2cebb729c97dbd4567ab5851815f4` |
| SHA3-384 | `5996848772c1b9a64b3386102a0cb786470976caa669d8e5ad6cd448f18323836fabf495b1b4a45901ad6b9a4f1070c1` |
| TLSH | `T179664B42FA082FE5C920893386F34E5127667D546B318B53A704F2BEADB73460F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:+YeMAatwz3QouKzrg9UfqNFjgSZ1A1UinHRCCT1zrhE35E6:PeMAatwrQoBzrg9Ufqi0fE6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_b7047153
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b70471532d17219bd11453031cc1a589aab2cebb729c97dbd4567ab5851815f4"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-10 13:12:44"
  condition:
    hash.sha256(0, filesize) == "b70471532d17219bd11453031cc1a589aab2cebb729c97dbd4567ab5851815f4"
}
```

### Sample 67: `9ba5be65bf6ab812`

| Field | Value |
|---|---|
| SHA-256 | `9ba5be65bf6ab8123bbd42f3a204fe71291f35d4306f2d5e9c34f75c1a6c3fd6` |
| Family label | `unknown` |
| File name | `l12` |
| File type | `elf` |
| First seen | `2026-12-10 13:12:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `954ac1cfe851c10911abcc5d4904d68f` |
| SHA-1 | `d1ce237ac062251606814f7e3c07ff7c90dbce3f` |
| SHA-256 | `9ba5be65bf6ab8123bbd42f3a204fe71291f35d4306f2d5e9c34f75c1a6c3fd6` |
| SHA3-384 | `d7593b3ba0b64bdb71a454d407f721033a44273a73adef2b06e166fdec9b5415a5c54c853159bcc45f6452cfd3b6cdea` |
| TLSH | `T17C953325688135A9F1185F8A938710CFDFCDDEBA8249FC28E38DD873120584EB5DB95B` |
| SSDEEP | `49152:S7MnQFQ+3dl7bJJpxzyteaQRNYApGngp8auWUB7pmxnwM:YU+b7HratAsg+7YwM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_9ba5be65
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ba5be65bf6ab8123bbd42f3a204fe71291f35d4306f2d5e9c34f75c1a6c3fd6"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-10 13:12:11"
  condition:
    hash.sha256(0, filesize) == "9ba5be65bf6ab8123bbd42f3a204fe71291f35d4306f2d5e9c34f75c1a6c3fd6"
}
```

### Sample 68: `ba280814fbcb4d33`

| Field | Value |
|---|---|
| SHA-256 | `ba280814fbcb4d33d22179caeac1a350bc0a9e947e198df183843510e5c878e5` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2026-12-10 13:11:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2e839a084a4bdfefbbd885315dcdac47` |
| SHA-1 | `b444999e6d028e07e14be8f6cc7edfd1acc4234c` |
| SHA-256 | `ba280814fbcb4d33d22179caeac1a350bc0a9e947e198df183843510e5c878e5` |
| SHA3-384 | `a02db41bf391c13eb89336e4f04143ef073d30bd3f36ad1957d8c6de0e5b24ba11d09a82dbd39b6eba279d43ff5601f4` |
| TLSH | `T1B3E38DD2E283D0F1E95A067114A7F7774A74F77A0125DA83F7B8AE37AC12601930A76C` |
| TELFHASH | `t164517fb21fad27e833d4da02d31a6b31ed6ac23b26903556567323d432f7d11a326c79` |
| SSDEEP | `3072:ZXTlarVPpy57b/KdxU2nmKgzoSyVa9KeOkXln02oCv+bKNQ:Wpy5exZgzoSyE8rkGs/NQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_ba280814
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba280814fbcb4d33d22179caeac1a350bc0a9e947e198df183843510e5c878e5"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:11:12"
  condition:
    hash.sha256(0, filesize) == "ba280814fbcb4d33d22179caeac1a350bc0a9e947e198df183843510e5c878e5"
}
```

### Sample 69: `cd89ff35b9e90edd`

| Field | Value |
|---|---|
| SHA-256 | `cd89ff35b9e90eddd816554e1310af3040ce71323896894f6075024adc4ae904` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-10 13:10:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64d45b9effc7f1ae95c14fcf08077736` |
| SHA-1 | `41fe696da7f91e7fd644f285b2fb6d3ca670c319` |
| SHA-256 | `cd89ff35b9e90eddd816554e1310af3040ce71323896894f6075024adc4ae904` |
| SHA3-384 | `45c4a0c2fb0a9d5da6d999b157d1f37aef09fe58a9944f1e46d237e8ebb2b9cfc998ff01cad8ee5208ff6811d5f30395` |
| TLSH | `T15F95335D4C0391B2CB7AF676557C80B0DE9B5EB2E1E878B9D2C58DC2690D2CE533E0A1` |
| SSDEEP | `24576:WmnDa48PYbL3IQ2xHYOivvH+K8jF8By3VjCEOLSFn1m5HQsxtXpVHhNJcjB8:WmDahAKfiH+K8B8A3lBsgn1sHQQnBNA8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_cd89ff35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd89ff35b9e90eddd816554e1310af3040ce71323896894f6075024adc4ae904"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-10 13:10:18"
  condition:
    hash.sha256(0, filesize) == "cd89ff35b9e90eddd816554e1310af3040ce71323896894f6075024adc4ae904"
}
```

### Sample 70: `ac3824ca16e07bca`

| Field | Value |
|---|---|
| SHA-256 | `ac3824ca16e07bca2e68496aca8c79fd6050e6d4908b9ae7e7edc98e65f159e1` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-12-10 13:10:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `52ee5b75a824b3b8028e133ea95d6be1` |
| SHA-1 | `251aafde4456e360aaa9bcbc8210ec26d356dda1` |
| SHA-256 | `ac3824ca16e07bca2e68496aca8c79fd6050e6d4908b9ae7e7edc98e65f159e1` |
| SHA3-384 | `7d035e0a3cd7932d3eb1d2f93bd56e52c8463716f613a5985a02a911b4af7679b467bbd81c30c25f51e4f1f1e9c21de9` |
| TLSH | `T1AB541A06BBA10FFBD8ABDC330AE9170128CC581722A67F76B674D419F54A60F56E3C64` |
| SSDEEP | `3072:vwN43tKcD1PCAE8mZk20gfBaezMKtGRBfhMNqrGibh:O0TEzZsoBaeIKGfXrGibh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_ac3824ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac3824ca16e07bca2e68496aca8c79fd6050e6d4908b9ae7e7edc98e65f159e1"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-10 13:10:16"
  condition:
    hash.sha256(0, filesize) == "ac3824ca16e07bca2e68496aca8c79fd6050e6d4908b9ae7e7edc98e65f159e1"
}
```

### Sample 71: `ebc282384cd3990f`

| Field | Value |
|---|---|
| SHA-256 | `ebc282384cd3990f8f618327849620dc530d3ea1ea457ffb9ce017ffd1fad0b9` |
| Family label | `Mirai` |
| File name | `nklmips` |
| File type | `elf` |
| First seen | `2026-12-10 13:10:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `354b7105c07bc8e33204d8ee8422b2a2` |
| SHA-1 | `fc5688e3c242266c061de04a902c0f1d7f21f07a` |
| SHA-256 | `ebc282384cd3990f8f618327849620dc530d3ea1ea457ffb9ce017ffd1fad0b9` |
| SHA3-384 | `76c740338d43ec27942c419c3ea98aa707be1313cb7dc1c5b0291576e6116b187e4658df6a8cb1f28690245eedc698e4` |
| TLSH | `T1EC14E80E6E619F7DF768863547B78B21D79923D323E1C581E2ACE5045E2034E642FFA8` |
| TELFHASH | `t16031c14c0a7413e0a7351c995aeeff73e16030df6b222d378e20ada9abbd9815d00c0c` |
| SSDEEP | `3072:FHoHNmzCgqhNxwQsekZblszjEVG278UNSCZ+r4GufG:FH0RhNxEzbEIVGjQFZCFufG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_ebc28238
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebc282384cd3990f8f618327849620dc530d3ea1ea457ffb9ce017ffd1fad0b9"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-10 13:10:13"
  condition:
    hash.sha256(0, filesize) == "ebc282384cd3990f8f618327849620dc530d3ea1ea457ffb9ce017ffd1fad0b9"
}
```

### Sample 72: `46475cbd82351410`

| Field | Value |
|---|---|
| SHA-256 | `46475cbd8235141015ed76fff8546fd40815d7f0965eb17175ae24485a23b96c` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-10 13:09:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea35dfcb47a247cc336a8a3b51651c09` |
| SHA-1 | `e256c00bc21f396f3e00d1d48a8c5b287961ac2d` |
| SHA-256 | `46475cbd8235141015ed76fff8546fd40815d7f0965eb17175ae24485a23b96c` |
| SHA3-384 | `fc36eb7b1163c4cc7987080816a8e7c569f06961bdcc248c4b33c0e5a05f036cc973d9431f9cfcca841f732dba0be7c6` |
| TLSH | `T1B1F32A85BD918A23C5D515BBFB2F528D372313B8D3EA32039E246F64378A46B4E3B541` |
| TELFHASH | `t1c55114658e8c45bcb7e6d1e8c8ef822a9ae5327db71934425a299e3a88434d1712480b` |
| SSDEEP | `3072:6xvKNFjV/+A8SvwLXNwHTCjHJyU6/MowCZ69ur7YEjk73h26Kz7Dpf:6xvKPjVmSILqHTCjYJMo/Z69urkEjkby` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_46475cbd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46475cbd8235141015ed76fff8546fd40815d7f0965eb17175ae24485a23b96c"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:09:16"
  condition:
    hash.sha256(0, filesize) == "46475cbd8235141015ed76fff8546fd40815d7f0965eb17175ae24485a23b96c"
}
```

### Sample 73: `49857bfbaa1fcde1`

| Field | Value |
|---|---|
| SHA-256 | `49857bfbaa1fcde1793123161444aa74e0bc982691dcdc8b43d734ba9fe0d86d` |
| Family label | `Hajime` |
| File name | `.i` |
| File type | `elf` |
| First seen | `2026-12-10 13:09:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `595fbff3eae4b8fb2793ab30b7aaecb0` |
| SHA-1 | `dbdbcb699af82845d243333ffab1a22e2648f13a` |
| SHA-256 | `49857bfbaa1fcde1793123161444aa74e0bc982691dcdc8b43d734ba9fe0d86d` |
| SHA3-384 | `ff041d1f7e1f78301c48411f8c119376b9a093d2f8755874b35116c834ac30319ff60d3cd697deb90d517629ec8121b8` |
| TLSH | `T1CE530202339A297196714AF1E7FDBB88E64E3D588FF16C256C127D68F93235D5CC8908` |
| SSDEEP | `1536:yYI0ARqw1qAEW67UIWi7M8gmfmJo0WgswnD6Efyq8Pxn:yYI0ARqw1qAEv7UIFM8oJorFquyju` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_073_49857bfb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49857bfbaa1fcde1793123161444aa74e0bc982691dcdc8b43d734ba9fe0d86d"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-10 13:09:14"
  condition:
    hash.sha256(0, filesize) == "49857bfbaa1fcde1793123161444aa74e0bc982691dcdc8b43d734ba9fe0d86d"
}
```

### Sample 74: `aec5feb85ae1e405`

| Field | Value |
|---|---|
| SHA-256 | `aec5feb85ae1e405c3d5aedb048a21cab5c2214af226974eb13828c1e181f70c` |
| Family label | `Mirai` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-10 13:09:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c678ed291ec0964ae87b65aa8245836` |
| SHA-1 | `caf85252bc118349a02f0ab381b1d95e14389e4b` |
| SHA-256 | `aec5feb85ae1e405c3d5aedb048a21cab5c2214af226974eb13828c1e181f70c` |
| SHA3-384 | `0e7140aaf7c240cdeaf7e3f056ce5bb886954a97ad0b63ecec6b41248c81bb6f4d128cbf7f9caa061328c5d7929d4a45` |
| TLSH | `T1D8041A8ABD819F12D5C522BFFE6F518D331317B8E2EA31129E245B2467CA91B0F3B541` |
| TELFHASH | `t1da5163503e580afcb7d5c76842fe70268be832dd6b24246346b85b6dae834c1b437c07` |
| SSDEEP | `3072:1U0yop/y8S2Q+lJVhoxzHLEWGAXPxvVeGwfT1Co777D/XvU0zaffmaXEs1Nr+HtT:1U3op/y8S2Q+lLhoxzHRG05gtT4o777z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_aec5feb8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aec5feb85ae1e405c3d5aedb048a21cab5c2214af226974eb13828c1e181f70c"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-10 13:09:12"
  condition:
    hash.sha256(0, filesize) == "aec5feb85ae1e405c3d5aedb048a21cab5c2214af226974eb13828c1e181f70c"
}
```

### Sample 75: `e3d056bb66757fb3`

| Field | Value |
|---|---|
| SHA-256 | `e3d056bb66757fb3e636c275d7052d4e1f73ad8b678a8b3252b48ac8cbb1542f` |
| Family label | `Mirai` |
| File name | `nklm68k` |
| File type | `elf` |
| First seen | `2026-12-10 13:08:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `77418d7c4cb53cf2e2999042cd95383f` |
| SHA-1 | `2348e8e01cc95b309d74bfcc453b61472be6cbda` |
| SHA-256 | `e3d056bb66757fb3e636c275d7052d4e1f73ad8b678a8b3252b48ac8cbb1542f` |
| SHA3-384 | `c00c8282e207d940c13862b4fcc57e10be2ca7aaa6c2b585e4064adb81c8ac3f5f5b8bf154bb634ed2d9dead611669c8` |
| TLSH | `T1CEF37CDBB501CE3EFC0ED27B81534A0AB2B5A7543092172BB217B957F9361954C2EF82` |
| SSDEEP | `3072:UYHYkyKAfIC/NYiD9BVtpMLdxi+vuwJLP5pmv6x6onP5mDLyIsanRqbWpYg08GCw:bcKAfICFYiDeZxXBP5sv6xpQ3yI5nRGz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_e3d056bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3d056bb66757fb3e636c275d7052d4e1f73ad8b678a8b3252b48ac8cbb1542f"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-10 13:08:17"
  condition:
    hash.sha256(0, filesize) == "e3d056bb66757fb3e636c275d7052d4e1f73ad8b678a8b3252b48ac8cbb1542f"
}
```

### Sample 76: `0a9b81c36330052a`

| Field | Value |
|---|---|
| SHA-256 | `0a9b81c36330052a9741a254a50c3d30acac4e792e58ad0ba0dc08120dad9d3f` |
| Family label | `unknown` |
| File name | `l11` |
| File type | `elf` |
| First seen | `2026-12-10 13:08:15` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3ad94a38b09796ea6a4d8958992c59da` |
| SHA-1 | `5469a171c663e264e6461102a4a2f7524aad82d8` |
| SHA-256 | `0a9b81c36330052a9741a254a50c3d30acac4e792e58ad0ba0dc08120dad9d3f` |
| SHA3-384 | `4174249905614588800d7348d702070f3134d7dc4260e4873e0bb5fac0ac8a1f91251355d6687340d16194308dea51ee` |
| TLSH | `T162666C81FB48A126DA4B0A324CA30F70B3616D46C1E4C9AF8709F76F45B16F6694FED4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:Yw/CQ0qGkXfkox9JUruKQITuzkq5dSJdS84zj3n5cCZGu/0sKCHHEt5EE:6qG4fkoxPDKQITuzkzD8B9F1KCnEjEE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_0a9b81c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a9b81c36330052a9741a254a50c3d30acac4e792e58ad0ba0dc08120dad9d3f"
    family = "unknown"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-10 13:08:15"
  condition:
    hash.sha256(0, filesize) == "0a9b81c36330052a9741a254a50c3d30acac4e792e58ad0ba0dc08120dad9d3f"
}
```

### Sample 77: `5bcbc03c8cda487e`

| Field | Value |
|---|---|
| SHA-256 | `5bcbc03c8cda487edffe9b1f29db4ad948a23ad71ab619784f1568b86f3fc1c2` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-10 13:08:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `973598c517b71e8caf1f5fffd6c5fe43` |
| SHA-1 | `6735e9a66130b48d871f1705ff7104b72d5d2b1b` |
| SHA-256 | `5bcbc03c8cda487edffe9b1f29db4ad948a23ad71ab619784f1568b86f3fc1c2` |
| SHA3-384 | `94c6e25bb1d5232177ab0b8760b1328588a048c0dca2348239c0d3d71869dfa95a9ae40f67e0db0992cf434565974ced` |
| TLSH | `T14E043A8ABD919B22D5C122BBFE2E528D332317B8D3DE32169E145F24778B41B0E3B541` |
| TELFHASH | `t1924123204c4d487cf7f081eccaafe52759223165771529a74f287aafad838d0743181f` |
| SSDEEP | `3072:IdP3oOTwt0TjexdEcb9suWMsDVGVeGrKHqW0w/XJW+lSjTYaoOzR+E8bvNLF5J+:IdPoOTwt0TjejEcb9szMkZ5HqbiJcjcg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_5bcbc03c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bcbc03c8cda487edffe9b1f29db4ad948a23ad71ab619784f1568b86f3fc1c2"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-10 13:08:12"
  condition:
    hash.sha256(0, filesize) == "5bcbc03c8cda487edffe9b1f29db4ad948a23ad71ab619784f1568b86f3fc1c2"
}
```

### Sample 78: `91785a661e057396`

| Field | Value |
|---|---|
| SHA-256 | `91785a661e057396b8c456cb7b9dc10d2692c354937f0508e1422af5fee1901e` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-10 13:07:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `53ba5d5fd900589b6740eccdf0361d40` |
| SHA-1 | `c80fb3b4cc968306538ad80e95c1371728afda66` |
| SHA-256 | `91785a661e057396b8c456cb7b9dc10d2692c354937f0508e1422af5fee1901e` |
| SHA3-384 | `a71ff514117ad9dca950b2274e0e0769acdf96f7aef4493661d25e5a7f82831ffa05695e2115939818ca7648e12f8901` |
| TLSH | `T193F32A89BD918A22C5C5167BFA6F428D372313B8D3EA3107CE259F2577CA46B0E3B541` |
| TELFHASH | `t106d0226844ccc6f0735109c0c4f55f90e482cbe26749b89e86ccdc0804620a7a032e13` |
| SSDEEP | `3072:+DlYV2gYNNeqQB0l7nxG1m4fvlZCUDxureYfRVBq9cozWEPm:+DlS2gsS0l7nmJvlkUDxurtpVBup6EP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_91785a66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91785a661e057396b8c456cb7b9dc10d2692c354937f0508e1422af5fee1901e"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-10 13:07:13"
  condition:
    hash.sha256(0, filesize) == "91785a661e057396b8c456cb7b9dc10d2692c354937f0508e1422af5fee1901e"
}
```

### Sample 79: `00db41c931035557`

| Field | Value |
|---|---|
| SHA-256 | `00db41c931035557d967b4d9b695245db44c04ad10d314536a4afd06822758d1` |
| Family label | `Mirai` |
| File name | `jklspc` |
| File type | `elf` |
| First seen | `2026-12-10 13:07:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3a48ee66ac917bec0b10f9404d260563` |
| SHA-1 | `c9726aad3b621fd71b76c99f323b5f6b99af9904` |
| SHA-256 | `00db41c931035557d967b4d9b695245db44c04ad10d314536a4afd06822758d1` |
| SHA3-384 | `db578e34dc7b895e10e008d966dc740eef1d8cfdc3cb7c6d3e6c8f0c25000bdaf1c41b468ce3dc3b9dc01e3b49ef9657` |
| TLSH | `T15F046D36BD7A1D1BC4C464BB61F74331F1B2274E24A8C91D7DB10E8CEF1965032A76AA` |
| SSDEEP | `3072:8SOHBoIt/RHTgR/9DOlAJPlrlX8MaNwbo4RdmJ:8SOhmyAJP5lUyb1dmJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_00db41c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00db41c931035557d967b4d9b695245db44c04ad10d314536a4afd06822758d1"
    family = "Mirai"
    file_name = "jklspc"
    file_type = "elf"
    first_seen = "2026-12-10 13:07:11"
  condition:
    hash.sha256(0, filesize) == "00db41c931035557d967b4d9b695245db44c04ad10d314536a4afd06822758d1"
}
```

### Sample 80: `fbe25dc1f634a906`

| Field | Value |
|---|---|
| SHA-256 | `fbe25dc1f634a9068c2e0bd19073b2bdc5da9e472ab892f58bc702f275e1a9ed` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-10 13:06:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a34596310259252d8cb41521b56f3401` |
| SHA-1 | `2a480f202759ddc75939ff804ac1efdbef6393ae` |
| SHA-256 | `fbe25dc1f634a9068c2e0bd19073b2bdc5da9e472ab892f58bc702f275e1a9ed` |
| SHA3-384 | `390ef0cc7ecc6ab6d2d8ca516280f687434177746a339f60bee795c52b108be2c8b54cb1fcd846b34f064b1077f60bc3` |
| TLSH | `T1A8556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSd:SDjxB4m5n8XlaPWi+d+a4TjxQP43` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_080_fbe25dc1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbe25dc1f634a9068c2e0bd19073b2bdc5da9e472ab892f58bc702f275e1a9ed"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:06:11"
  condition:
    hash.sha256(0, filesize) == "fbe25dc1f634a9068c2e0bd19073b2bdc5da9e472ab892f58bc702f275e1a9ed"
}
```

### Sample 81: `e611faa7cab543c7`

| Field | Value |
|---|---|
| SHA-256 | `e611faa7cab543c7770caa6632183fff24610d7815c103cde33b56c029aadbf8` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-10 13:05:23` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7da83b2a52d9ba23ee4df949dd15a58d` |
| SHA-1 | `28b01b9135656fcf4faa031f86a4d273514d1758` |
| SHA-256 | `e611faa7cab543c7770caa6632183fff24610d7815c103cde33b56c029aadbf8` |
| SHA3-384 | `21f051d4118e13b12f78dade119589c14acfb75c0ef5d0977e118150470c2743dacca242d6a1ca7cd0e1e3ec093b1370` |
| TLSH | `T1DA556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSj:SDjxB4m5n8XlaPWi+d+a4TjxQP4J` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_081_e611faa7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e611faa7cab543c7770caa6632183fff24610d7815c103cde33b56c029aadbf8"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:23"
  condition:
    hash.sha256(0, filesize) == "e611faa7cab543c7770caa6632183fff24610d7815c103cde33b56c029aadbf8"
}
```

### Sample 82: `1c4c4106533ca363`

| Field | Value |
|---|---|
| SHA-256 | `1c4c4106533ca363c7164135b3491d2ed0f9fa1f0551bbe31a05c10b68587181` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-10 13:05:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd533a823ef2580011d55a21a22d0c5e` |
| SHA-1 | `3f2461877cfb3fa396c141fb60c4029e01ee22fe` |
| SHA-256 | `1c4c4106533ca363c7164135b3491d2ed0f9fa1f0551bbe31a05c10b68587181` |
| SHA3-384 | `f8ffb563b802ae1f7b90114757b47d4d835bb9b9c3b470cc4d34812548430a11e6475a60c38c568c6fda74991b81fd46` |
| TLSH | `T123556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSP:SDjxB4m5n8XlaPWi+d+a4TjxQP45` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_082_1c4c4106
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c4c4106533ca363c7164135b3491d2ed0f9fa1f0551bbe31a05c10b68587181"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:20"
  condition:
    hash.sha256(0, filesize) == "1c4c4106533ca363c7164135b3491d2ed0f9fa1f0551bbe31a05c10b68587181"
}
```

### Sample 83: `f81c950054e9a3fc`

| Field | Value |
|---|---|
| SHA-256 | `f81c950054e9a3fcc415e537dc43534b4fdf6fc261072d02259b20ab38a2f22f` |
| Family label | `Mirai` |
| File name | `jklsh4` |
| File type | `elf` |
| First seen | `2026-12-10 13:05:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9337f51f4ff7a70a7d3351cfc25d94bf` |
| SHA-1 | `9fb46eab9cb86c71fdca5a55e1dd168103837c69` |
| SHA-256 | `f81c950054e9a3fcc415e537dc43534b4fdf6fc261072d02259b20ab38a2f22f` |
| SHA3-384 | `9261bbc5ad6975994863234ce849b032215719a53974d6b83c2e3d3f46a967046822ec3fbb1e6fcec686d076efcc0907` |
| TLSH | `T16FE3BF63D9B45E84C1185574B4F1DE784F2372A0814B1DFABAAECE6E10C3E89F1497B8` |
| SSDEEP | `3072:mVtoHmjccW08zLIVk+SqhZl2wdU//U6FuAb0PxysF:moGjzWnU+k3TdUU6oz5ys` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_f81c9500
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f81c950054e9a3fcc415e537dc43534b4fdf6fc261072d02259b20ab38a2f22f"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:17"
  condition:
    hash.sha256(0, filesize) == "f81c950054e9a3fcc415e537dc43534b4fdf6fc261072d02259b20ab38a2f22f"
}
```

### Sample 84: `1275d9916df4c2b5`

| Field | Value |
|---|---|
| SHA-256 | `1275d9916df4c2b58f4bbeb564d875e61294bcfccab4b071fb4ff1af46412f53` |
| Family label | `unknown` |
| File name | `l14` |
| File type | `elf` |
| First seen | `2026-12-10 13:05:15` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58c2a537bcc4d2eaf2a2d864eec75745` |
| SHA-1 | `9928ba44428075f9b2d9487a06f01aea6f65d636` |
| SHA-256 | `1275d9916df4c2b58f4bbeb564d875e61294bcfccab4b071fb4ff1af46412f53` |
| SHA3-384 | `24698db9415aec6c84394d7ddc162eebb546935b525ebce2a0d99acbb31e6e0af8d3971b748207059576a5366d41dffe` |
| TLSH | `T1D6566B09FD14CB61C2A403BA89F802891370AD076FCB4B17A239F77CBCB66D4DE56695` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:scwQDOisnXv0nFZ40jE3BuI24VFTZrZLkqwS8p1EqblREg5EN:VDAv0nFZ4OEJ24be1EN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_1275d991
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1275d9916df4c2b58f4bbeb564d875e61294bcfccab4b071fb4ff1af46412f53"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:15"
  condition:
    hash.sha256(0, filesize) == "1275d9916df4c2b58f4bbeb564d875e61294bcfccab4b071fb4ff1af46412f53"
}
```

### Sample 85: `184dc0573af11533`

| Field | Value |
|---|---|
| SHA-256 | `184dc0573af11533f9594d5f575b3cddac4e6489e915b5e2e825d5a3f3ab3a7b` |
| Family label | `FunStealer` |
| File name | `Binary.ZYuAJQCh` |
| File type | `exe` |
| First seen | `2026-12-10 13:05:06` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7eaf82b362f80eca14aba0a936279861` |
| SHA-1 | `e5a19e873bfb46ee0be843654c851767bd64c5ac` |
| SHA-256 | `184dc0573af11533f9594d5f575b3cddac4e6489e915b5e2e825d5a3f3ab3a7b` |
| SHA3-384 | `4222023fe6d4976b86fe8437015b55128ad8970b055f656c55860ad5e0eaf6b87890eccd3785e49e781c7d8bc65c2a29` |
| IMPHASH | `d42f3eacbd3db874095269bfd99c621e` |
| TLSH | `T1C9563306FE5105F9F0A799B8C5131706EF377A2907252ADF43A80BB96F63AC01C79722` |
| SSDEEP | `49152:8Da64vvqdhMitIALhR1gNoMUN7Hpfj5Vdb8JOZEurSuvWbqbhty9LwS:op47kGoMYFgm5SuvW2h49L` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_085_184dc057
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "184dc0573af11533f9594d5f575b3cddac4e6489e915b5e2e825d5a3f3ab3a7b"
    family = "FunStealer"
    file_name = "Binary.ZYuAJQCh"
    file_type = "exe"
    first_seen = "2026-12-10 13:05:06"
  condition:
    hash.sha256(0, filesize) == "184dc0573af11533f9594d5f575b3cddac4e6489e915b5e2e825d5a3f3ab3a7b"
}
```

### Sample 86: `7e280568b9d0537b`

| Field | Value |
|---|---|
| SHA-256 | `7e280568b9d0537bbf54949eae7aa301629e1ec0470fbcea4bc2f8e15589fa20` |
| Family label | `FunStealer` |
| File name | `Binary.ZOVArpHE` |
| File type | `exe` |
| First seen | `2026-12-10 13:05:00` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `31876dabe0170d8b738227ea69a4be38` |
| SHA-1 | `c6a7179363a94b203d6b4fa1f122fe134594db2b` |
| SHA-256 | `7e280568b9d0537bbf54949eae7aa301629e1ec0470fbcea4bc2f8e15589fa20` |
| SHA3-384 | `96313538fd93659877f98b6c41a5d2647f4cc46425609d8012fae75dba6c30f35b7c78a5eedc8a6b861f1a127b0f3f67` |
| IMPHASH | `c66730864517716de0cfbd24c1141e9b` |
| TLSH | `T172563336A1A822F5F173853E9141169AEBB174A143711FDFA3A00764EF231C4AE3AF75` |
| SSDEEP | `49152:q8pNc4iK2bcOzrr8+X+wa4iAoLUESk6uqRs2zhlwZCp/tC/XxoteD:He5K2Igrr8+OwJjkSJlQLxF` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_086_7e280568
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e280568b9d0537bbf54949eae7aa301629e1ec0470fbcea4bc2f8e15589fa20"
    family = "FunStealer"
    file_name = "Binary.ZOVArpHE"
    file_type = "exe"
    first_seen = "2026-12-10 13:05:00"
  condition:
    hash.sha256(0, filesize) == "7e280568b9d0537bbf54949eae7aa301629e1ec0470fbcea4bc2f8e15589fa20"
}
```

### Sample 87: `2750e8f12e8f3cc1`

| Field | Value |
|---|---|
| SHA-256 | `2750e8f12e8f3cc1e2b2236d79f327ad85595283ed5c0db9428fbbc5742e4bad` |
| Family label | `FunStealer` |
| File name | `Binary.zHgKE05D` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:58` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `30d823f4e4bd6a69280c5faa0fddc1d2` |
| SHA-1 | `f0b18cdebc698e90cc775acd766a4dfcf9308538` |
| SHA-256 | `2750e8f12e8f3cc1e2b2236d79f327ad85595283ed5c0db9428fbbc5742e4bad` |
| SHA3-384 | `3eeed5f78fd477d22694c42e3bdd76ebf25ab062e0370fc068d5ee87e2c08418313690dde80065a1820263b23686e359` |
| IMPHASH | `32f769b910ba845662c385c093a679e3` |
| TLSH | `T1ED463396B6D046D5E1B2E2348A674766F3B27C40033026EF92E047B5AF73A821D7DF16` |
| SSDEEP | `49152:Tu29jj0o8hY9uIkU/xl2b+b9hHqXfyqplyRMKtzmK+njCU8lr1d/nb2amEeKWv:ivDy247qXJplySImK+nGU0/q8F` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_087_2750e8f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2750e8f12e8f3cc1e2b2236d79f327ad85595283ed5c0db9428fbbc5742e4bad"
    family = "FunStealer"
    file_name = "Binary.zHgKE05D"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:58"
  condition:
    hash.sha256(0, filesize) == "2750e8f12e8f3cc1e2b2236d79f327ad85595283ed5c0db9428fbbc5742e4bad"
}
```

### Sample 88: `2a434785d82d639f`

| Field | Value |
|---|---|
| SHA-256 | `2a434785d82d639fbac0ead8dd6e0a8045e2899b11f4d9444a828538ff1c88bf` |
| Family label | `FunStealer` |
| File name | `Binary.Zh7dDpCm` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:55` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d369b98424f1a829f3ed038cbccf1828` |
| SHA-1 | `c17df0922bf7e62848be3d7d7e3c6681df4716bd` |
| SHA-256 | `2a434785d82d639fbac0ead8dd6e0a8045e2899b11f4d9444a828538ff1c88bf` |
| SHA3-384 | `3e91540f1ca7bd21f7e46fdaeb28601f886410661f746fa9315ee9df7987df7958fef66f64a4dcac77ca92b89e506fb5` |
| IMPHASH | `ee38f8df940edc6e3ae028b5011a56a0` |
| TLSH | `T1B846338667A000EAD2AB42B99D716342F3B634754B20ABF747518320AF535E19D7FB33` |
| SSDEEP | `49152:evRUurtN+jvdUhd5Do1pwtNtVkF1+o20SvcvvsvM07UU5o6iy:fdUZED8TOIa3b/UI` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_088_2a434785
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a434785d82d639fbac0ead8dd6e0a8045e2899b11f4d9444a828538ff1c88bf"
    family = "FunStealer"
    file_name = "Binary.Zh7dDpCm"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:55"
  condition:
    hash.sha256(0, filesize) == "2a434785d82d639fbac0ead8dd6e0a8045e2899b11f4d9444a828538ff1c88bf"
}
```

### Sample 89: `017fdb99fcba21b1`

| Field | Value |
|---|---|
| SHA-256 | `017fdb99fcba21b14220a2c375b0339abea6081401fae346753a11ceb861d6a1` |
| Family label | `FunStealer` |
| File name | `Binary.zByazpvE` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:52` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6c1008cd6444901d1d04c165a04bf90a` |
| SHA-1 | `0319499e9664f16220afa0b4ec678e6cddb91a51` |
| SHA-256 | `017fdb99fcba21b14220a2c375b0339abea6081401fae346753a11ceb861d6a1` |
| SHA3-384 | `3516e15bcaf6335b761d4ca1d502a97d324bbe900c858f30961fe517328043ac04cd4173401fd8452fa04fa224fcb83c` |
| IMPHASH | `e27e93329ae589dfe1e53557aa104916` |
| TLSH | `T1FE462392B6A112DEE06AD435CEA31702EB7B7C3953241BEF0BC551B4AF676D08E39710` |
| SSDEEP | `49152:iCHg3ZGVjt4/uA8+DkMveIynH2DLLm0Q+hahv/z9rgKW0HUPQsO4Ny:1V56uB+Y+eHnHq20QJ/z9M700hO4Ny` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_089_017fdb99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "017fdb99fcba21b14220a2c375b0339abea6081401fae346753a11ceb861d6a1"
    family = "FunStealer"
    file_name = "Binary.zByazpvE"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:52"
  condition:
    hash.sha256(0, filesize) == "017fdb99fcba21b14220a2c375b0339abea6081401fae346753a11ceb861d6a1"
}
```

### Sample 90: `ba384331cfab0467`

| Field | Value |
|---|---|
| SHA-256 | `ba384331cfab04677d0338ff15c5a38d9c96f8f377c0dd913632d4a88f934d4c` |
| Family label | `FunStealer` |
| File name | `Binary.zbAxm3Wv` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:49` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5625c21de7b3935f6e2d8126f65cc8b9` |
| SHA-1 | `07c868b7c69785d8c78717a3c8cb9fedde03b9eb` |
| SHA-256 | `ba384331cfab04677d0338ff15c5a38d9c96f8f377c0dd913632d4a88f934d4c` |
| SHA3-384 | `ea08e4e29588c8591f7b92fbbabeacd1a9bbbdf523b20c067df5399b5882bd28b73c0086f8c9cb2ed6cf577bd12b9e22` |
| IMPHASH | `b125878f0c5c917f20109c1c50e2e242` |
| TLSH | `T12B562348B3E121FBE0A7643C8D225A06FFB9B81853201B9742D05175BE372D59EBE772` |
| SSDEEP | `49152:CFEdmyhgjJnYnqUDP/EK1XTkQB7E9xjCqhefpXYcPD4O608AGSMPGtRSvzeuaqs3:jvhgnMBlAQ5ELPheWaZ9IzhsPv` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_090_ba384331
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba384331cfab04677d0338ff15c5a38d9c96f8f377c0dd913632d4a88f934d4c"
    family = "FunStealer"
    file_name = "Binary.zbAxm3Wv"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:49"
  condition:
    hash.sha256(0, filesize) == "ba384331cfab04677d0338ff15c5a38d9c96f8f377c0dd913632d4a88f934d4c"
}
```

### Sample 91: `fc86e8fc56f1e15d`

| Field | Value |
|---|---|
| SHA-256 | `fc86e8fc56f1e15d9242ee607034a00607a72fd0a006b0521fbb455e51b11a07` |
| Family label | `FunStealer` |
| File name | `Binary.Zau79Xes` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:46` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5b883ac0a6bb7d90210548ecb276497` |
| SHA-1 | `d4be18bd4b4f55b8462dce1b639babb06cbf892d` |
| SHA-256 | `fc86e8fc56f1e15d9242ee607034a00607a72fd0a006b0521fbb455e51b11a07` |
| SHA3-384 | `163e1a5ede298c3a716d0a812245550bbb0480293db412e5ba8e2f939e0a7896e226206bbbbb08c0ea4c6e7d6b46dbde` |
| IMPHASH | `7e440c28c3ed2d0c799133a07dc2a4d7` |
| TLSH | `T135462353B35501F5E83EC13ACCE15B16EA35B97913205B8BC7A012A22E3FED52D7AB44` |
| SSDEEP | `49152:4Ce0aJPPaK4fYkWkw+3a8Xmw4Y+xT/y9TGaqtfIU+Y4j/3q:4N7Ja3Y/kw+KXZ/3xL+Y1` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_091_fc86e8fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc86e8fc56f1e15d9242ee607034a00607a72fd0a006b0521fbb455e51b11a07"
    family = "FunStealer"
    file_name = "Binary.Zau79Xes"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:46"
  condition:
    hash.sha256(0, filesize) == "fc86e8fc56f1e15d9242ee607034a00607a72fd0a006b0521fbb455e51b11a07"
}
```

### Sample 92: `1713f0769af0e74a`

| Field | Value |
|---|---|
| SHA-256 | `1713f0769af0e74a27514b112ceea8384aa0dd3fed9a78feb723d6b2a7f1be3a` |
| Family label | `FunStealer` |
| File name | `Binary.Z3D7DQRY` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:43` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8204633fcc092e96905b00fca22a2623` |
| SHA-1 | `e541fa573af3bdf26344d4a80299c11a24246ab9` |
| SHA-256 | `1713f0769af0e74a27514b112ceea8384aa0dd3fed9a78feb723d6b2a7f1be3a` |
| SHA3-384 | `ffce7e8944a38fc680035ca28bd7ff58ce0178cfba9104a1665d40e32c165710e95833c266ffee5d0aa011ba0992f254` |
| IMPHASH | `520ff6bf28c7862e7f1a516ef2abf202` |
| TLSH | `T13446335AA79511F9E0739174C9982203FB72B86117368A9F06B0183E4F37384EF69BB5` |
| SSDEEP | `49152:EHK2a1WTp30VY23Pi7y+hi2xDYe1p+znGnxrxR0fANW9/coNlh1ubKzbUAgPBYzP:Eq2agV36QyAu/zGnxrxiWtMPPqJ` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_092_1713f076
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1713f0769af0e74a27514b112ceea8384aa0dd3fed9a78feb723d6b2a7f1be3a"
    family = "FunStealer"
    file_name = "Binary.Z3D7DQRY"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:43"
  condition:
    hash.sha256(0, filesize) == "1713f0769af0e74a27514b112ceea8384aa0dd3fed9a78feb723d6b2a7f1be3a"
}
```

### Sample 93: `814267e9879400f0`

| Field | Value |
|---|---|
| SHA-256 | `814267e9879400f0764778e5e67bebf47ad8469f379d88e90853d07691bdf8b2` |
| Family label | `FunStealer` |
| File name | `Binary.yZc0MkBG` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:40` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b210c2fdd1be14c12b23056583c637da` |
| SHA-1 | `6db55ded8cabac63fea0a9f44221d191de4ffe60` |
| SHA-256 | `814267e9879400f0764778e5e67bebf47ad8469f379d88e90853d07691bdf8b2` |
| SHA3-384 | `e8b73658a8ac79ec1f091043fa70aacfa1f68bfb9a9ac45a984f85230cef1cc4ab27c81e4ab8a095d22862e990783f72` |
| IMPHASH | `86c9292cd09db1968e0f0a4f7d9a9e58` |
| TLSH | `T144463356B3D814C9D17B8278C6A5160ADFB3B82157284B9B07E007A39F173D16F2FB62` |
| SSDEEP | `49152:pfrI9vslcn3d6hDXsiJ4Ct4pT0SuLKvyI3OAbdEF3h8aM1RuvwciYANU:p8RNn3aciC9uLKgACF3h8aERqw0A` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_093_814267e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "814267e9879400f0764778e5e67bebf47ad8469f379d88e90853d07691bdf8b2"
    family = "FunStealer"
    file_name = "Binary.yZc0MkBG"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:40"
  condition:
    hash.sha256(0, filesize) == "814267e9879400f0764778e5e67bebf47ad8469f379d88e90853d07691bdf8b2"
}
```

### Sample 94: `6e2a9fcdecc236ae`

| Field | Value |
|---|---|
| SHA-256 | `6e2a9fcdecc236ae39b9a50df2d521d98fd29396c915d3b01c483f60e6fc93c5` |
| Family label | `FunStealer` |
| File name | `Binary.Yv44tKGr` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:38` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a0898e685f6adac87346718a2deed2a8` |
| SHA-1 | `5793e9d0cdf5ba468ca741d20f92893c08a41e8d` |
| SHA-256 | `6e2a9fcdecc236ae39b9a50df2d521d98fd29396c915d3b01c483f60e6fc93c5` |
| SHA3-384 | `4d5903fddfa1b2aaad70db3e747496465017c7a2a213eeddfe43b19b2c3ea1256a1c3485c043e79b4f54f60b1201492e` |
| IMPHASH | `5e4ac94753dddc2518c5406d8215120b` |
| TLSH | `T11A46330673B911F6D27294B889AA0206D37238315334B7EF16E45B7EBF13AC19D7A748` |
| SSDEEP | `49152:NZqPoTs4kolKAhJc+UKrLj9/36bRmGbElfg1agKwCaBlVTdllcUm:tkol/hJc7K5vQXgVg1Xy` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_094_6e2a9fcd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e2a9fcdecc236ae39b9a50df2d521d98fd29396c915d3b01c483f60e6fc93c5"
    family = "FunStealer"
    file_name = "Binary.Yv44tKGr"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:38"
  condition:
    hash.sha256(0, filesize) == "6e2a9fcdecc236ae39b9a50df2d521d98fd29396c915d3b01c483f60e6fc93c5"
}
```

### Sample 95: `7abf48700e37ae51`

| Field | Value |
|---|---|
| SHA-256 | `7abf48700e37ae510f0d4ccbab40bf23901350830514259686340745be98d178` |
| Family label | `FunStealer` |
| File name | `Binary.Yu8AIc2S` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:35` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1d2a1b2530adaafcd6d5378974bda74c` |
| SHA-1 | `a3abbd5092eb13f3e8d12dbc64dbd2e9b3657c18` |
| SHA-256 | `7abf48700e37ae510f0d4ccbab40bf23901350830514259686340745be98d178` |
| SHA3-384 | `418c80442d13e6ac230c8569e647941d2efe8444787b950020cc276d5817a1817c7e967cea112f8a6875b7cb31afdc67` |
| IMPHASH | `ec2ff75cdc22c5773606ec8bdf8bfd27` |
| TLSH | `T17F463392F1A601EAF1A5C178DBA21614FB7238651B246FFB036247F0BE235C16D7EE11` |
| SSDEEP | `49152:S78p/hcHAQwBZuIXNMK7//o9T0wbTE8zMe3hRuKHn/FMWEsW:phywbDNnAFpTFf3hNHNtW` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_095_7abf4870
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7abf48700e37ae510f0d4ccbab40bf23901350830514259686340745be98d178"
    family = "FunStealer"
    file_name = "Binary.Yu8AIc2S"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:35"
  condition:
    hash.sha256(0, filesize) == "7abf48700e37ae510f0d4ccbab40bf23901350830514259686340745be98d178"
}
```

### Sample 96: `d740d9260d37c353`

| Field | Value |
|---|---|
| SHA-256 | `d740d9260d37c3531fb189c21d154efba88280cea89187a50820434e25c0bb9e` |
| Family label | `FunStealer` |
| File name | `Binary.yu5aQBpw` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:32` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e31fbd661e4a42232e9bc06aed05fc3` |
| SHA-1 | `5146441683185ea2c8b47abd43d4675d83850806` |
| SHA-256 | `d740d9260d37c3531fb189c21d154efba88280cea89187a50820434e25c0bb9e` |
| SHA3-384 | `1426cc7b7e9ef2bb9b39f765235ca8760f93ae3a9a66fc8f4a5ddca8f5ffbaf5f97ec8eee4244f61960e7c6602e7e9a9` |
| IMPHASH | `1db4fc86ff02130bfdaa2a70b1fecc70` |
| TLSH | `T1D5463345B7A460FEE0F585349A563712EB71B4592314AEAF03A143B1AE37790FD3EB20` |
| SSDEEP | `49152:rhJf2e2+yE5Wk5toXz6vXQYW+fi0nUEZN/v42PJaZJ/B0Gv6Ap3/sRjJ9MpSu:rieJynkg6IPnM//wcMXEN9C` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_096_d740d926
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d740d9260d37c3531fb189c21d154efba88280cea89187a50820434e25c0bb9e"
    family = "FunStealer"
    file_name = "Binary.yu5aQBpw"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:32"
  condition:
    hash.sha256(0, filesize) == "d740d9260d37c3531fb189c21d154efba88280cea89187a50820434e25c0bb9e"
}
```

### Sample 97: `5024c470ee89142d`

| Field | Value |
|---|---|
| SHA-256 | `5024c470ee89142dbed1d4ec9b917e120cce10311cc3d101f5139f472987f213` |
| Family label | `FunStealer` |
| File name | `Binary.YTyNVc6I` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:28` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4326d75be09ccbc752268ae1f6e97672` |
| SHA-1 | `f63aeabe1316b746b265cdbc65879d7d47063455` |
| SHA-256 | `5024c470ee89142dbed1d4ec9b917e120cce10311cc3d101f5139f472987f213` |
| SHA3-384 | `892da5d128f251080dce9eae3955b2aa1313ca6b8e3b84451291a58a8d03c74cc6f4af6c549307c4ae405236009b1243` |
| IMPHASH | `db8a7c00aa08f55cea2ee7414d93cd1f` |
| TLSH | `T1B5463357F3B912C9C562C17D84A53601E3B3B4221720199F07A467F9EE37AD1AE7EB20` |
| SSDEEP | `49152:TcGgiMJ9H7DCq71P3lv1BU3k2bY8AX1eYFloYDhTd2xRxJkuFQ2SRK2TXJguO:TJ47bWq5PVw7becY/dl0RXkukU2Wr` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_097_5024c470
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5024c470ee89142dbed1d4ec9b917e120cce10311cc3d101f5139f472987f213"
    family = "FunStealer"
    file_name = "Binary.YTyNVc6I"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:28"
  condition:
    hash.sha256(0, filesize) == "5024c470ee89142dbed1d4ec9b917e120cce10311cc3d101f5139f472987f213"
}
```

### Sample 98: `40f4a30cd28c1878`

| Field | Value |
|---|---|
| SHA-256 | `40f4a30cd28c187866ae2460b37a01e1bf8e1e4cb225afb7db7e962e6fba908a` |
| Family label | `FunStealer` |
| File name | `Binary.yt90nH0j` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:25` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f616b49e668c41d8a67c438c50d745ee` |
| SHA-1 | `fc224912879eda870874b237cc3632173a8d5f56` |
| SHA-256 | `40f4a30cd28c187866ae2460b37a01e1bf8e1e4cb225afb7db7e962e6fba908a` |
| SHA3-384 | `acee2224c671acf8fd35bd34e6623d71467c56660c7d2dabf2284710cf8d4f13be8af534cd6c24df6d4bb203143b3530` |
| IMPHASH | `e0e4a898d776289e169845bfc483e5e1` |
| TLSH | `T15A46332AB39112F8E6770271CAB27742E732782523305BEF57A586B57E136D09D3CB12` |
| SSDEEP | `49152:dLN+xs6QRRhAeC1Us8xU1B1YP4FNO8yAGPMeO8fraNnNZu:YzM/AeC1Usgs1yAGPMGfyNZu` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_098_40f4a30c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40f4a30cd28c187866ae2460b37a01e1bf8e1e4cb225afb7db7e962e6fba908a"
    family = "FunStealer"
    file_name = "Binary.yt90nH0j"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:25"
  condition:
    hash.sha256(0, filesize) == "40f4a30cd28c187866ae2460b37a01e1bf8e1e4cb225afb7db7e962e6fba908a"
}
```

### Sample 99: `b4146e65adf0579d`

| Field | Value |
|---|---|
| SHA-256 | `b4146e65adf0579ddc9deb0c751a9e468b6202371aacfb2e44d761da3e733fd3` |
| Family label | `FunStealer` |
| File name | `Binary.YOnoFpcK` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:22` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5193fb96bad87c6f0e13abb982694c35` |
| SHA-1 | `f7b7440741138a318f3869cabd44f83398b4ea5a` |
| SHA-256 | `b4146e65adf0579ddc9deb0c751a9e468b6202371aacfb2e44d761da3e733fd3` |
| SHA3-384 | `e560e9f52d29113e28e62d1109ee4d6a98b002a342d5811d1e46346fd3d33d5485701f36b780317bd46a00bd6f38d39e` |
| IMPHASH | `81e081ed23f26ee8de3e78c90715729b` |
| TLSH | `T133463391F3E221E4E1F3017889B52645F376B4347711A7AF93A84AB47E13AC08E3BB15` |
| SSDEEP | `49152:a+2kcebf9BC84mHpEBymkjRgMpM/xTzbmyjj+iGSzg20i/qdgcEFAbeYto:NTbl55OBJ3MmAyj6iGSzIgqd4mbRo` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_099_b4146e65
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4146e65adf0579ddc9deb0c751a9e468b6202371aacfb2e44d761da3e733fd3"
    family = "FunStealer"
    file_name = "Binary.YOnoFpcK"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:22"
  condition:
    hash.sha256(0, filesize) == "b4146e65adf0579ddc9deb0c751a9e468b6202371aacfb2e44d761da3e733fd3"
}
```

### Sample 100: `812d7e5b38e9f24e`

| Field | Value |
|---|---|
| SHA-256 | `812d7e5b38e9f24e70f134740ecdd60fae43c9c5e5c181883bd8c7709dd90c42` |
| Family label | `FunStealer` |
| File name | `Binary.YMuu3ZjG` |
| File type | `exe` |
| First seen | `2026-12-10 13:04:20` |
| Reporter | `adrian__luca` |
| Tags | `exe, FunStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63e337c61987c70ebbbde2c69f68866f` |
| SHA-1 | `21c1440424bcccde743dc4fccbb8fc52dbadbbaa` |
| SHA-256 | `812d7e5b38e9f24e70f134740ecdd60fae43c9c5e5c181883bd8c7709dd90c42` |
| SHA3-384 | `98e79e3784b8a1dbcecea0f0de59ff11d77af96e0cbcc1095f40d7bf98aca78146ae30b34b1746a332aacff2926de5c8` |
| IMPHASH | `03858a3444aafa37d51393a42db65624` |
| TLSH | `T1A4463306A3EE16F8E5765779C9164205E7B778662B2566DB03B00AF11F336C08E3BF60` |
| SSDEEP | `49152:HBZ3jthle3e7TS0usEfy22k6jXo45DPikyL0p1i6aM1pbUaiwmF4Rfxe7ZR:HMe7T8Z1pMxikyL0pALM7AREfgNR` |

#### Technical Assessment

- The sample is tracked as `FunStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_FunStealer_100_812d7e5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "812d7e5b38e9f24e70f134740ecdd60fae43c9c5e5c181883bd8c7709dd90c42"
    family = "FunStealer"
    file_name = "Binary.YMuu3ZjG"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:20"
  condition:
    hash.sha256(0, filesize) == "812d7e5b38e9f24e70f134740ecdd60fae43c9c5e5c181883bd8c7709dd90c42"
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
 * Generated: 2026-12-10T14:34:39.840927+00:00
 */

rule MalwareBazaar_Mirai_001_7fe5b11d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7fe5b11d6287209d27d9614ded48378635fba414e3d52169d0744edc0c0e9557"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-10 14:31:10"
  condition:
    hash.sha256(0, filesize) == "7fe5b11d6287209d27d9614ded48378635fba414e3d52169d0744edc0c0e9557"
}

rule MalwareBazaar_QuasarRAT_002_4e1e4609
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e1e46096d24eb6ce4d01d45f500efb89f951f80013aa21e4f526e6b2e93e84e"
    family = "QuasarRAT"
    file_name = "Payment.12102026.exe"
    file_type = "exe"
    first_seen = "2026-12-10 14:24:23"
  condition:
    hash.sha256(0, filesize) == "4e1e46096d24eb6ce4d01d45f500efb89f951f80013aa21e4f526e6b2e93e84e"
}

rule MalwareBazaar_unknown_003_7edadfa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7edadfa60cd013356ca0204edd688ceef8ef983edc4648c44bbe076435b6cac3"
    family = "unknown"
    file_name = "MACHINEXSPECIFICATIONS.xls"
    file_type = "xls"
    first_seen = "2026-12-10 14:24:01"
  condition:
    hash.sha256(0, filesize) == "7edadfa60cd013356ca0204edd688ceef8ef983edc4648c44bbe076435b6cac3"
}

rule MalwareBazaar_unknown_004_6e1397e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e1397e22cd13f25d41ea0ffe0207c6e91ef321fa64166aee6e054c84252afbd"
    family = "unknown"
    file_name = "180000000.dll"
    file_type = "exe"
    first_seen = "2026-12-10 14:23:03"
  condition:
    hash.sha256(0, filesize) == "6e1397e22cd13f25d41ea0ffe0207c6e91ef321fa64166aee6e054c84252afbd"
}

rule MalwareBazaar_Mirai_005_9c1ccea8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19"
    family = "Mirai"
    file_name = "9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19"
    file_type = "elf"
    first_seen = "2026-12-10 14:21:17"
  condition:
    hash.sha256(0, filesize) == "9c1ccea852a891768cc4b6e54913512264d73bddbc9763ad5e411f6d856a6c19"
}

rule MalwareBazaar_Mirai_006_4b06099f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b06099fe0d153067e4ffed8ffd0df21dbbbcc439dbd6dd13fa87ab5fa87e784"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-10 14:11:09"
  condition:
    hash.sha256(0, filesize) == "4b06099fe0d153067e4ffed8ffd0df21dbbbcc439dbd6dd13fa87ab5fa87e784"
}

rule MalwareBazaar_unknown_007_284b69d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "284b69d0ca709b4dde06d0fd2ab2714fa59da81a2681f4988710759fe1f3fd17"
    family = "unknown"
    file_name = "installer_SamsungA15.apk"
    file_type = "apk"
    first_seen = "2026-12-10 13:54:02"
  condition:
    hash.sha256(0, filesize) == "284b69d0ca709b4dde06d0fd2ab2714fa59da81a2681f4988710759fe1f3fd17"
}

rule MalwareBazaar_unknown_008_711e2948
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "711e2948f273fc8bfdd171c12abe0e51a4c76badfadb9098235b895efb25f353"
    family = "unknown"
    file_name = "Реквизиты для оплаты.pdf.bin"
    file_type = "exe"
    first_seen = "2026-12-10 13:48:17"
  condition:
    hash.sha256(0, filesize) == "711e2948f273fc8bfdd171c12abe0e51a4c76badfadb9098235b895efb25f353"
}

rule MalwareBazaar_unknown_009_29f9ede7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29f9ede7e51084263a84844272ff96b25c6c5aeb12d0b74baa90240fc31952ad"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-10 13:48:09"
  condition:
    hash.sha256(0, filesize) == "29f9ede7e51084263a84844272ff96b25c6c5aeb12d0b74baa90240fc31952ad"
}

rule MalwareBazaar_unknown_010_79fbf0d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79fbf0d02c9516e566dd506dbc9bfe26cc85df80b403b8a0bc0bcae6276daf2c"
    family = "unknown"
    file_name = "Постановление об административном правонарушении №30 291 09 00869 2.pdf.bin"
    file_type = "exe"
    first_seen = "2026-12-10 13:48:09"
  condition:
    hash.sha256(0, filesize) == "79fbf0d02c9516e566dd506dbc9bfe26cc85df80b403b8a0bc0bcae6276daf2c"
}

rule MalwareBazaar_Prometei_011_101eef28
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "101eef2888f504a4d3303a80c36d7ccc82b02099151f76a7a33b56e0177f8bb1"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:40:12"
  condition:
    hash.sha256(0, filesize) == "101eef2888f504a4d3303a80c36d7ccc82b02099151f76a7a33b56e0177f8bb1"
}

rule MalwareBazaar_CobaltStrike_012_1b7fdc8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7"
    family = "CobaltStrike"
    file_name = "python314.dll"
    file_type = "exe"
    first_seen = "2026-12-10 13:39:12"
  condition:
    hash.sha256(0, filesize) == "1b7fdc8c367e436a44fe60b0b2a8e628e0138c76a59e0805bc44c9dafce8d9a7"
}

rule MalwareBazaar_unknown_013_ad49016b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad49016bd261dfaaac0cb3ef772510329d5dd103bdec3b597f6b5915c8889a7f"
    family = "unknown"
    file_name = "14"
    file_type = "elf"
    first_seen = "2026-12-10 13:39:11"
  condition:
    hash.sha256(0, filesize) == "ad49016bd261dfaaac0cb3ef772510329d5dd103bdec3b597f6b5915c8889a7f"
}

rule MalwareBazaar_unknown_014_2e403e5e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2e403e5e658d68b6ba500bde3ce74ca592271dd67d54027e8309e2f7f690c42a"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-10 13:37:11"
  condition:
    hash.sha256(0, filesize) == "2e403e5e658d68b6ba500bde3ce74ca592271dd67d54027e8309e2f7f690c42a"
}

rule MalwareBazaar_unknown_015_d40ae049
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d40ae04988da3bdf1c81967b79cafd7ef20f790ea0cf56024d7dc66442af3ee3"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-10 13:36:21"
  condition:
    hash.sha256(0, filesize) == "d40ae04988da3bdf1c81967b79cafd7ef20f790ea0cf56024d7dc66442af3ee3"
}

rule MalwareBazaar_Mirai_016_ea806d51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea806d512f7fc9ff7b9c2a4dd6774107846cfab0ae6593f19765b9cb47f04507"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-10 13:36:12"
  condition:
    hash.sha256(0, filesize) == "ea806d512f7fc9ff7b9c2a4dd6774107846cfab0ae6593f19765b9cb47f04507"
}

rule MalwareBazaar_QuasarRAT_017_17f7e01a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17f7e01adbd792cf5ae26f1511428351b2ba33fe2d2da2138be7876de7590277"
    family = "QuasarRAT"
    file_name = "Payment.12102026.exe"
    file_type = "exe"
    first_seen = "2026-12-10 13:35:41"
  condition:
    hash.sha256(0, filesize) == "17f7e01adbd792cf5ae26f1511428351b2ba33fe2d2da2138be7876de7590277"
}

rule MalwareBazaar_Mirai_018_e51785d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e51785d30cf6096e2057efb4cfe2008d6cae1667d94e53b8711206357000beba"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-10 13:35:18"
  condition:
    hash.sha256(0, filesize) == "e51785d30cf6096e2057efb4cfe2008d6cae1667d94e53b8711206357000beba"
}

rule MalwareBazaar_unknown_019_cd2f896e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd2f896e87345567d49ba752c7f038af32842595382c9ad326385a3f85cae042"
    family = "unknown"
    file_name = "4"
    file_type = "elf"
    first_seen = "2026-12-10 13:35:15"
  condition:
    hash.sha256(0, filesize) == "cd2f896e87345567d49ba752c7f038af32842595382c9ad326385a3f85cae042"
}

rule MalwareBazaar_Mirai_020_2b9c717f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b9c717fb708793e5d09ed4836b6c67127531dcd78c39b30ad94c14c4a93c018"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:35:13"
  condition:
    hash.sha256(0, filesize) == "2b9c717fb708793e5d09ed4836b6c67127531dcd78c39b30ad94c14c4a93c018"
}

rule MalwareBazaar_Mirai_021_5505145a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5505145a0413574f9a5a5416f1e64ac30294976358a705a630780781efeb6bad"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:34:13"
  condition:
    hash.sha256(0, filesize) == "5505145a0413574f9a5a5416f1e64ac30294976358a705a630780781efeb6bad"
}

rule MalwareBazaar_Mirai_022_a4f4163d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4f4163d32044b14d56d6bf56d55b8b5ab08acef6ca57229279ddd26c5e0d4ee"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:34:11"
  condition:
    hash.sha256(0, filesize) == "a4f4163d32044b14d56d6bf56d55b8b5ab08acef6ca57229279ddd26c5e0d4ee"
}

rule MalwareBazaar_Mirai_023_54dbf6d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "54dbf6d54383112a599d3d28a44ebe38d680ced92509518a65062eb11ee0cb60"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-10 13:31:16"
  condition:
    hash.sha256(0, filesize) == "54dbf6d54383112a599d3d28a44ebe38d680ced92509518a65062eb11ee0cb60"
}

rule MalwareBazaar_unknown_024_1953f588
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1953f5884a4e19d3aece525c6737c43974d91a0cd97789773ad8e54ba6b0f962"
    family = "unknown"
    file_name = "2"
    file_type = "elf"
    first_seen = "2026-12-10 13:31:14"
  condition:
    hash.sha256(0, filesize) == "1953f5884a4e19d3aece525c6737c43974d91a0cd97789773ad8e54ba6b0f962"
}

rule MalwareBazaar_Mirai_025_adf6103d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "adf6103d9e286cc4faff1aaf1c45684c8977a29f5a5ae1efc4f6dab3c0f7c015"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-10 13:30:23"
  condition:
    hash.sha256(0, filesize) == "adf6103d9e286cc4faff1aaf1c45684c8977a29f5a5ae1efc4f6dab3c0f7c015"
}

rule MalwareBazaar_unknown_026_5eb633fa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5eb633fa80b9c4b26ea5b402483dd8e7e05a033734f64951ad417eab11f130f3"
    family = "unknown"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-10 13:30:20"
  condition:
    hash.sha256(0, filesize) == "5eb633fa80b9c4b26ea5b402483dd8e7e05a033734f64951ad417eab11f130f3"
}

rule MalwareBazaar_Mirai_027_5d9102f8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d9102f8b2e7d38025bb0d0f7cbaaa7fc3cc06a886c07e162b0e3b782a992d98"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-10 13:29:13"
  condition:
    hash.sha256(0, filesize) == "5d9102f8b2e7d38025bb0d0f7cbaaa7fc3cc06a886c07e162b0e3b782a992d98"
}

rule MalwareBazaar_unknown_028_8c798833
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c7988330cd6571f32079f01532075c3af50fca1ecd09ff4a117a7dc48a15585"
    family = "unknown"
    file_name = "l10"
    file_type = "elf"
    first_seen = "2026-12-10 13:29:11"
  condition:
    hash.sha256(0, filesize) == "8c7988330cd6571f32079f01532075c3af50fca1ecd09ff4a117a7dc48a15585"
}

rule MalwareBazaar_AsyncRAT_029_28c08bfd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28c08bfdfd086e4ccaa0861f19e354a17fca84e4d4efc986420a5dc17357ad7c"
    family = "AsyncRAT"
    file_name = "28c08bfdfd086e4c.bin"
    file_type = "exe"
    first_seen = "2026-12-10 13:28:21"
  condition:
    hash.sha256(0, filesize) == "28c08bfdfd086e4ccaa0861f19e354a17fca84e4d4efc986420a5dc17357ad7c"
}

rule MalwareBazaar_Mirai_030_6aeaf58c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6aeaf58c3a85a70d5fe164154b9b1af7397261236dd6a64168ec825e9ba97552"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:28:12"
  condition:
    hash.sha256(0, filesize) == "6aeaf58c3a85a70d5fe164154b9b1af7397261236dd6a64168ec825e9ba97552"
}

rule MalwareBazaar_Mirai_031_410f18c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "410f18c03c9e16e988707e75a18d8654b871016bb39851c4fb92cbd61dae2ecd"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-10 13:27:16"
  condition:
    hash.sha256(0, filesize) == "410f18c03c9e16e988707e75a18d8654b871016bb39851c4fb92cbd61dae2ecd"
}

rule MalwareBazaar_unknown_032_b16b9c8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b16b9c8a20383d30f3cc487f58b97fdf7d95eeefd24a9f2de47047a3c55084b5"
    family = "unknown"
    file_name = "9"
    file_type = "elf"
    first_seen = "2026-12-10 13:27:14"
  condition:
    hash.sha256(0, filesize) == "b16b9c8a20383d30f3cc487f58b97fdf7d95eeefd24a9f2de47047a3c55084b5"
}

rule MalwareBazaar_Mirai_033_1181a982
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1181a9820ad38f8b247ffbd2c9a5d6bd22f14dc5eb638c6b27891f4912756084"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:26:21"
  condition:
    hash.sha256(0, filesize) == "1181a9820ad38f8b247ffbd2c9a5d6bd22f14dc5eb638c6b27891f4912756084"
}

rule MalwareBazaar_Mirai_034_12386d7f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12386d7fdcea93e86eaa8104afdd0e4e62b207ac69bde06f30e159ec674a9896"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:26:17"
  condition:
    hash.sha256(0, filesize) == "12386d7fdcea93e86eaa8104afdd0e4e62b207ac69bde06f30e159ec674a9896"
}

rule MalwareBazaar_RRCfgImplant_035_0fc560ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fc560adeab6ae06edb3dd0be26107f7a988c669e39473f4fec4e9358b1edec4"
    family = "RRCfgImplant"
    file_name = "download.exe"
    file_type = "exe"
    first_seen = "2026-12-10 13:25:16"
  condition:
    hash.sha256(0, filesize) == "0fc560adeab6ae06edb3dd0be26107f7a988c669e39473f4fec4e9358b1edec4"
}

rule MalwareBazaar_Mirai_036_9b984cb3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b984cb30380380b58fa11683c809ae8b64d736a90e11f15bbb8361460dd9dd0"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:25:14"
  condition:
    hash.sha256(0, filesize) == "9b984cb30380380b58fa11683c809ae8b64d736a90e11f15bbb8361460dd9dd0"
}

rule MalwareBazaar_Mirai_037_06dcbb0a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06dcbb0a60d23c8371ce7ccdb3eb9505993fe21691af2a60ad16d605eba0510d"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:25:11"
  condition:
    hash.sha256(0, filesize) == "06dcbb0a60d23c8371ce7ccdb3eb9505993fe21691af2a60ad16d605eba0510d"
}

rule MalwareBazaar_unknown_038_5bbdf62b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bbdf62bbf91da0e61d1f3c3ae85847c4d71843df95eaecdd1705bcef5c01382"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-10 13:24:24"
  condition:
    hash.sha256(0, filesize) == "5bbdf62bbf91da0e61d1f3c3ae85847c4d71843df95eaecdd1705bcef5c01382"
}

rule MalwareBazaar_Mirai_039_c96e2f01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c96e2f0171bd5ab7ab90a8a36626949c43820f1e7e45807a5e10c787b345bb23"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-10 13:24:15"
  condition:
    hash.sha256(0, filesize) == "c96e2f0171bd5ab7ab90a8a36626949c43820f1e7e45807a5e10c787b345bb23"
}

rule MalwareBazaar_Mirai_040_d37df937
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:24:12"
  condition:
    hash.sha256(0, filesize) == "d37df9377ef430c21a3693e0ca5015006d4deb479588c68bc93ced4f7c1c6c70"
}

rule MalwareBazaar_Mirai_041_592c797e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "592c797e3c4ed982c9826dd6d71ce568d6a4331a968e2133e99694c37497c4e9"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:19"
  condition:
    hash.sha256(0, filesize) == "592c797e3c4ed982c9826dd6d71ce568d6a4331a968e2133e99694c37497c4e9"
}

rule MalwareBazaar_Mirai_042_ed530fe2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed530fe2ceb15596ced0009e06cb785d3774f5c2700954512a0d4d842f9ec306"
    family = "Mirai"
    file_name = "arm6"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:16"
  condition:
    hash.sha256(0, filesize) == "ed530fe2ceb15596ced0009e06cb785d3774f5c2700954512a0d4d842f9ec306"
}

rule MalwareBazaar_unknown_043_5b52a215
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b52a215249a815e84497ba171247d7fcde707622c5f1e75920241f4c0473b3b"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:14"
  condition:
    hash.sha256(0, filesize) == "5b52a215249a815e84497ba171247d7fcde707622c5f1e75920241f4c0473b3b"
}

rule MalwareBazaar_unknown_044_47fb32f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47fb32f9568d5379c4be1caa775fc7c749ba01ded9081c15cb50dcf97b0377eb"
    family = "unknown"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-10 13:23:11"
  condition:
    hash.sha256(0, filesize) == "47fb32f9568d5379c4be1caa775fc7c749ba01ded9081c15cb50dcf97b0377eb"
}

rule MalwareBazaar_unknown_045_c5f49e8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5f49e8b39930a515d3818190bcb7e9398ed8b984d20e805bee616af999aeb06"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:34"
  condition:
    hash.sha256(0, filesize) == "c5f49e8b39930a515d3818190bcb7e9398ed8b984d20e805bee616af999aeb06"
}

rule MalwareBazaar_Mirai_046_c0539569
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0539569d1b13ae76a00799487482879c73b9f43d36d7d07876310359f52c0d6"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:18"
  condition:
    hash.sha256(0, filesize) == "c0539569d1b13ae76a00799487482879c73b9f43d36d7d07876310359f52c0d6"
}

rule MalwareBazaar_unknown_047_9ac114f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ac114f11cfb5039c7ab2e6fb1c6558621f28d1c97c548fcfe82a49684cdb057"
    family = "unknown"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:16"
  condition:
    hash.sha256(0, filesize) == "9ac114f11cfb5039c7ab2e6fb1c6558621f28d1c97c548fcfe82a49684cdb057"
}

rule MalwareBazaar_Mirai_048_acf322dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "acf322ddf191c60ec8241ab15d5ad9f9e3c7e8185695c9f13773eb7856f2ee64"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-10 13:20:13"
  condition:
    hash.sha256(0, filesize) == "acf322ddf191c60ec8241ab15d5ad9f9e3c7e8185695c9f13773eb7856f2ee64"
}

rule MalwareBazaar_Mirai_049_efb440f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "efb440f3d1b7f340710e102de4389bf2e7d2f045cc149421176b2a41b38b3e02"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-10 13:19:12"
  condition:
    hash.sha256(0, filesize) == "efb440f3d1b7f340710e102de4389bf2e7d2f045cc149421176b2a41b38b3e02"
}

rule MalwareBazaar_Mirai_050_0e0828eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e0828ebb44b06a17da0e1f06e7cc7b77fd913ef4cfce93d9bad37b16e0192e8"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-12-10 13:19:09"
  condition:
    hash.sha256(0, filesize) == "0e0828ebb44b06a17da0e1f06e7cc7b77fd913ef4cfce93d9bad37b16e0192e8"
}

rule MalwareBazaar_unknown_051_2455c4be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2455c4be8503692e54c6a8767e45be3da9ed4f747a11c4ef95de40e08a2dd3a4"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-10 13:17:52"
  condition:
    hash.sha256(0, filesize) == "2455c4be8503692e54c6a8767e45be3da9ed4f747a11c4ef95de40e08a2dd3a4"
}

rule MalwareBazaar_Mirai_052_f78bc76f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f78bc76fb828714bd87a73b1b97820a875a9ea80b7db0dd863355eeb82d16294"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-10 13:17:13"
  condition:
    hash.sha256(0, filesize) == "f78bc76fb828714bd87a73b1b97820a875a9ea80b7db0dd863355eeb82d16294"
}

rule MalwareBazaar_unknown_053_079ebaea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "079ebaead59bc8d2ea6f29d7b52cb755f66978bc895a4a45cdf439cef57235cc"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-10 13:16:48"
  condition:
    hash.sha256(0, filesize) == "079ebaead59bc8d2ea6f29d7b52cb755f66978bc895a4a45cdf439cef57235cc"
}

rule MalwareBazaar_Mirai_054_7985c203
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7985c203cf203f26fad0dd7a0560fa5005d9f7284abaf7df58d68764e94cb511"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-10 13:16:20"
  condition:
    hash.sha256(0, filesize) == "7985c203cf203f26fad0dd7a0560fa5005d9f7284abaf7df58d68764e94cb511"
}

rule MalwareBazaar_unknown_055_a8e8f64d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8e8f64d16075a11f10fb23daeb33c2b3df433ed1fa9738c111221e663694faf"
    family = "unknown"
    file_name = "8"
    file_type = "elf"
    first_seen = "2026-12-10 13:16:17"
  condition:
    hash.sha256(0, filesize) == "a8e8f64d16075a11f10fb23daeb33c2b3df433ed1fa9738c111221e663694faf"
}

rule MalwareBazaar_unknown_056_ca911046
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ca911046d48763329ca7a805b8c6fa9cce233e9d11d74909d6e63d6ffc82f086"
    family = "unknown"
    file_name = "13"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:28"
  condition:
    hash.sha256(0, filesize) == "ca911046d48763329ca7a805b8c6fa9cce233e9d11d74909d6e63d6ffc82f086"
}

rule MalwareBazaar_Mirai_057_fac5c029
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fac5c029be0d066b1d03b6b146b3d46c83a3836563c5f774152ad38e97c83f1c"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:24"
  condition:
    hash.sha256(0, filesize) == "fac5c029be0d066b1d03b6b146b3d46c83a3836563c5f774152ad38e97c83f1c"
}

rule MalwareBazaar_unknown_058_166c8272
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "166c827286ec9ff5c360ba3093e36d94e1bbce2d9ab8133a2e9bbf5c3058c0b8"
    family = "unknown"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:22"
  condition:
    hash.sha256(0, filesize) == "166c827286ec9ff5c360ba3093e36d94e1bbce2d9ab8133a2e9bbf5c3058c0b8"
}

rule MalwareBazaar_Mirai_059_eea42b5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eea42b5a2ff8b4b7d0fe7706ec53081ae80e1c8940dc8796fa3e7be2dcca12a5"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:19"
  condition:
    hash.sha256(0, filesize) == "eea42b5a2ff8b4b7d0fe7706ec53081ae80e1c8940dc8796fa3e7be2dcca12a5"
}

rule MalwareBazaar_Mirai_060_8165025d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8165025d9f6b13629f37d634b14bd65427dd1a4f7b886ee76900901e37aabd44"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:16"
  condition:
    hash.sha256(0, filesize) == "8165025d9f6b13629f37d634b14bd65427dd1a4f7b886ee76900901e37aabd44"
}

rule MalwareBazaar_unknown_061_4e385335
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e3853358b48b8f96209fe92298c69ba69932fc8baaaa69739e7c37a33af5369"
    family = "unknown"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-10 13:15:14"
  condition:
    hash.sha256(0, filesize) == "4e3853358b48b8f96209fe92298c69ba69932fc8baaaa69739e7c37a33af5369"
}

rule MalwareBazaar_unknown_062_ce8a02ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce8a02ab34ea3965b23e0bf7d6e08d42553a4e2654dc64520e360dd5988f7793"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-10 13:14:43"
  condition:
    hash.sha256(0, filesize) == "ce8a02ab34ea3965b23e0bf7d6e08d42553a4e2654dc64520e360dd5988f7793"
}

rule MalwareBazaar_Mirai_063_99581d54
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99581d5462cd9864d113db69e18dac916f949d2fd4652b32a38e7d4e50139a98"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-10 13:14:11"
  condition:
    hash.sha256(0, filesize) == "99581d5462cd9864d113db69e18dac916f949d2fd4652b32a38e7d4e50139a98"
}

rule MalwareBazaar_Mirai_064_32acdf0e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32acdf0ebd250234c944129ad0c43a38d540986ebae7ea8d239c0b30f01aafdc"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-10 13:13:15"
  condition:
    hash.sha256(0, filesize) == "32acdf0ebd250234c944129ad0c43a38d540986ebae7ea8d239c0b30f01aafdc"
}

rule MalwareBazaar_unknown_065_ab258e0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab258e0d8104540ea5dd864cde18a0a28c048ee17316758ceb3f4ddac3aeca65"
    family = "unknown"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-10 13:13:12"
  condition:
    hash.sha256(0, filesize) == "ab258e0d8104540ea5dd864cde18a0a28c048ee17316758ceb3f4ddac3aeca65"
}

rule MalwareBazaar_unknown_066_b7047153
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b70471532d17219bd11453031cc1a589aab2cebb729c97dbd4567ab5851815f4"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-10 13:12:44"
  condition:
    hash.sha256(0, filesize) == "b70471532d17219bd11453031cc1a589aab2cebb729c97dbd4567ab5851815f4"
}

rule MalwareBazaar_unknown_067_9ba5be65
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ba5be65bf6ab8123bbd42f3a204fe71291f35d4306f2d5e9c34f75c1a6c3fd6"
    family = "unknown"
    file_name = "l12"
    file_type = "elf"
    first_seen = "2026-12-10 13:12:11"
  condition:
    hash.sha256(0, filesize) == "9ba5be65bf6ab8123bbd42f3a204fe71291f35d4306f2d5e9c34f75c1a6c3fd6"
}

rule MalwareBazaar_Mirai_068_ba280814
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba280814fbcb4d33d22179caeac1a350bc0a9e947e198df183843510e5c878e5"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-10 13:11:12"
  condition:
    hash.sha256(0, filesize) == "ba280814fbcb4d33d22179caeac1a350bc0a9e947e198df183843510e5c878e5"
}

rule MalwareBazaar_unknown_069_cd89ff35
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cd89ff35b9e90eddd816554e1310af3040ce71323896894f6075024adc4ae904"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-10 13:10:18"
  condition:
    hash.sha256(0, filesize) == "cd89ff35b9e90eddd816554e1310af3040ce71323896894f6075024adc4ae904"
}

rule MalwareBazaar_Mirai_070_ac3824ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac3824ca16e07bca2e68496aca8c79fd6050e6d4908b9ae7e7edc98e65f159e1"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-10 13:10:16"
  condition:
    hash.sha256(0, filesize) == "ac3824ca16e07bca2e68496aca8c79fd6050e6d4908b9ae7e7edc98e65f159e1"
}

rule MalwareBazaar_Mirai_071_ebc28238
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebc282384cd3990f8f618327849620dc530d3ea1ea457ffb9ce017ffd1fad0b9"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-10 13:10:13"
  condition:
    hash.sha256(0, filesize) == "ebc282384cd3990f8f618327849620dc530d3ea1ea457ffb9ce017ffd1fad0b9"
}

rule MalwareBazaar_Mirai_072_46475cbd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46475cbd8235141015ed76fff8546fd40815d7f0965eb17175ae24485a23b96c"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-10 13:09:16"
  condition:
    hash.sha256(0, filesize) == "46475cbd8235141015ed76fff8546fd40815d7f0965eb17175ae24485a23b96c"
}

rule MalwareBazaar_Hajime_073_49857bfb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49857bfbaa1fcde1793123161444aa74e0bc982691dcdc8b43d734ba9fe0d86d"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-10 13:09:14"
  condition:
    hash.sha256(0, filesize) == "49857bfbaa1fcde1793123161444aa74e0bc982691dcdc8b43d734ba9fe0d86d"
}

rule MalwareBazaar_Mirai_074_aec5feb8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aec5feb85ae1e405c3d5aedb048a21cab5c2214af226974eb13828c1e181f70c"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-10 13:09:12"
  condition:
    hash.sha256(0, filesize) == "aec5feb85ae1e405c3d5aedb048a21cab5c2214af226974eb13828c1e181f70c"
}

rule MalwareBazaar_Mirai_075_e3d056bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3d056bb66757fb3e636c275d7052d4e1f73ad8b678a8b3252b48ac8cbb1542f"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-10 13:08:17"
  condition:
    hash.sha256(0, filesize) == "e3d056bb66757fb3e636c275d7052d4e1f73ad8b678a8b3252b48ac8cbb1542f"
}

rule MalwareBazaar_unknown_076_0a9b81c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0a9b81c36330052a9741a254a50c3d30acac4e792e58ad0ba0dc08120dad9d3f"
    family = "unknown"
    file_name = "l11"
    file_type = "elf"
    first_seen = "2026-12-10 13:08:15"
  condition:
    hash.sha256(0, filesize) == "0a9b81c36330052a9741a254a50c3d30acac4e792e58ad0ba0dc08120dad9d3f"
}

rule MalwareBazaar_Mirai_077_5bcbc03c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bcbc03c8cda487edffe9b1f29db4ad948a23ad71ab619784f1568b86f3fc1c2"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-10 13:08:12"
  condition:
    hash.sha256(0, filesize) == "5bcbc03c8cda487edffe9b1f29db4ad948a23ad71ab619784f1568b86f3fc1c2"
}

rule MalwareBazaar_Mirai_078_91785a66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91785a661e057396b8c456cb7b9dc10d2692c354937f0508e1422af5fee1901e"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-10 13:07:13"
  condition:
    hash.sha256(0, filesize) == "91785a661e057396b8c456cb7b9dc10d2692c354937f0508e1422af5fee1901e"
}

rule MalwareBazaar_Mirai_079_00db41c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00db41c931035557d967b4d9b695245db44c04ad10d314536a4afd06822758d1"
    family = "Mirai"
    file_name = "jklspc"
    file_type = "elf"
    first_seen = "2026-12-10 13:07:11"
  condition:
    hash.sha256(0, filesize) == "00db41c931035557d967b4d9b695245db44c04ad10d314536a4afd06822758d1"
}

rule MalwareBazaar_Prometei_080_fbe25dc1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbe25dc1f634a9068c2e0bd19073b2bdc5da9e472ab892f58bc702f275e1a9ed"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:06:11"
  condition:
    hash.sha256(0, filesize) == "fbe25dc1f634a9068c2e0bd19073b2bdc5da9e472ab892f58bc702f275e1a9ed"
}

rule MalwareBazaar_Prometei_081_e611faa7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e611faa7cab543c7770caa6632183fff24610d7815c103cde33b56c029aadbf8"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:23"
  condition:
    hash.sha256(0, filesize) == "e611faa7cab543c7770caa6632183fff24610d7815c103cde33b56c029aadbf8"
}

rule MalwareBazaar_Prometei_082_1c4c4106
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c4c4106533ca363c7164135b3491d2ed0f9fa1f0551bbe31a05c10b68587181"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:20"
  condition:
    hash.sha256(0, filesize) == "1c4c4106533ca363c7164135b3491d2ed0f9fa1f0551bbe31a05c10b68587181"
}

rule MalwareBazaar_Mirai_083_f81c9500
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f81c950054e9a3fcc415e537dc43534b4fdf6fc261072d02259b20ab38a2f22f"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:17"
  condition:
    hash.sha256(0, filesize) == "f81c950054e9a3fcc415e537dc43534b4fdf6fc261072d02259b20ab38a2f22f"
}

rule MalwareBazaar_unknown_084_1275d991
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1275d9916df4c2b58f4bbeb564d875e61294bcfccab4b071fb4ff1af46412f53"
    family = "unknown"
    file_name = "l14"
    file_type = "elf"
    first_seen = "2026-12-10 13:05:15"
  condition:
    hash.sha256(0, filesize) == "1275d9916df4c2b58f4bbeb564d875e61294bcfccab4b071fb4ff1af46412f53"
}

rule MalwareBazaar_FunStealer_085_184dc057
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "184dc0573af11533f9594d5f575b3cddac4e6489e915b5e2e825d5a3f3ab3a7b"
    family = "FunStealer"
    file_name = "Binary.ZYuAJQCh"
    file_type = "exe"
    first_seen = "2026-12-10 13:05:06"
  condition:
    hash.sha256(0, filesize) == "184dc0573af11533f9594d5f575b3cddac4e6489e915b5e2e825d5a3f3ab3a7b"
}

rule MalwareBazaar_FunStealer_086_7e280568
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7e280568b9d0537bbf54949eae7aa301629e1ec0470fbcea4bc2f8e15589fa20"
    family = "FunStealer"
    file_name = "Binary.ZOVArpHE"
    file_type = "exe"
    first_seen = "2026-12-10 13:05:00"
  condition:
    hash.sha256(0, filesize) == "7e280568b9d0537bbf54949eae7aa301629e1ec0470fbcea4bc2f8e15589fa20"
}

rule MalwareBazaar_FunStealer_087_2750e8f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2750e8f12e8f3cc1e2b2236d79f327ad85595283ed5c0db9428fbbc5742e4bad"
    family = "FunStealer"
    file_name = "Binary.zHgKE05D"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:58"
  condition:
    hash.sha256(0, filesize) == "2750e8f12e8f3cc1e2b2236d79f327ad85595283ed5c0db9428fbbc5742e4bad"
}

rule MalwareBazaar_FunStealer_088_2a434785
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a434785d82d639fbac0ead8dd6e0a8045e2899b11f4d9444a828538ff1c88bf"
    family = "FunStealer"
    file_name = "Binary.Zh7dDpCm"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:55"
  condition:
    hash.sha256(0, filesize) == "2a434785d82d639fbac0ead8dd6e0a8045e2899b11f4d9444a828538ff1c88bf"
}

rule MalwareBazaar_FunStealer_089_017fdb99
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "017fdb99fcba21b14220a2c375b0339abea6081401fae346753a11ceb861d6a1"
    family = "FunStealer"
    file_name = "Binary.zByazpvE"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:52"
  condition:
    hash.sha256(0, filesize) == "017fdb99fcba21b14220a2c375b0339abea6081401fae346753a11ceb861d6a1"
}

rule MalwareBazaar_FunStealer_090_ba384331
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba384331cfab04677d0338ff15c5a38d9c96f8f377c0dd913632d4a88f934d4c"
    family = "FunStealer"
    file_name = "Binary.zbAxm3Wv"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:49"
  condition:
    hash.sha256(0, filesize) == "ba384331cfab04677d0338ff15c5a38d9c96f8f377c0dd913632d4a88f934d4c"
}

rule MalwareBazaar_FunStealer_091_fc86e8fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fc86e8fc56f1e15d9242ee607034a00607a72fd0a006b0521fbb455e51b11a07"
    family = "FunStealer"
    file_name = "Binary.Zau79Xes"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:46"
  condition:
    hash.sha256(0, filesize) == "fc86e8fc56f1e15d9242ee607034a00607a72fd0a006b0521fbb455e51b11a07"
}

rule MalwareBazaar_FunStealer_092_1713f076
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1713f0769af0e74a27514b112ceea8384aa0dd3fed9a78feb723d6b2a7f1be3a"
    family = "FunStealer"
    file_name = "Binary.Z3D7DQRY"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:43"
  condition:
    hash.sha256(0, filesize) == "1713f0769af0e74a27514b112ceea8384aa0dd3fed9a78feb723d6b2a7f1be3a"
}

rule MalwareBazaar_FunStealer_093_814267e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "814267e9879400f0764778e5e67bebf47ad8469f379d88e90853d07691bdf8b2"
    family = "FunStealer"
    file_name = "Binary.yZc0MkBG"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:40"
  condition:
    hash.sha256(0, filesize) == "814267e9879400f0764778e5e67bebf47ad8469f379d88e90853d07691bdf8b2"
}

rule MalwareBazaar_FunStealer_094_6e2a9fcd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e2a9fcdecc236ae39b9a50df2d521d98fd29396c915d3b01c483f60e6fc93c5"
    family = "FunStealer"
    file_name = "Binary.Yv44tKGr"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:38"
  condition:
    hash.sha256(0, filesize) == "6e2a9fcdecc236ae39b9a50df2d521d98fd29396c915d3b01c483f60e6fc93c5"
}

rule MalwareBazaar_FunStealer_095_7abf4870
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7abf48700e37ae510f0d4ccbab40bf23901350830514259686340745be98d178"
    family = "FunStealer"
    file_name = "Binary.Yu8AIc2S"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:35"
  condition:
    hash.sha256(0, filesize) == "7abf48700e37ae510f0d4ccbab40bf23901350830514259686340745be98d178"
}

rule MalwareBazaar_FunStealer_096_d740d926
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d740d9260d37c3531fb189c21d154efba88280cea89187a50820434e25c0bb9e"
    family = "FunStealer"
    file_name = "Binary.yu5aQBpw"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:32"
  condition:
    hash.sha256(0, filesize) == "d740d9260d37c3531fb189c21d154efba88280cea89187a50820434e25c0bb9e"
}

rule MalwareBazaar_FunStealer_097_5024c470
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5024c470ee89142dbed1d4ec9b917e120cce10311cc3d101f5139f472987f213"
    family = "FunStealer"
    file_name = "Binary.YTyNVc6I"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:28"
  condition:
    hash.sha256(0, filesize) == "5024c470ee89142dbed1d4ec9b917e120cce10311cc3d101f5139f472987f213"
}

rule MalwareBazaar_FunStealer_098_40f4a30c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40f4a30cd28c187866ae2460b37a01e1bf8e1e4cb225afb7db7e962e6fba908a"
    family = "FunStealer"
    file_name = "Binary.yt90nH0j"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:25"
  condition:
    hash.sha256(0, filesize) == "40f4a30cd28c187866ae2460b37a01e1bf8e1e4cb225afb7db7e962e6fba908a"
}

rule MalwareBazaar_FunStealer_099_b4146e65
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4146e65adf0579ddc9deb0c751a9e468b6202371aacfb2e44d761da3e733fd3"
    family = "FunStealer"
    file_name = "Binary.YOnoFpcK"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:22"
  condition:
    hash.sha256(0, filesize) == "b4146e65adf0579ddc9deb0c751a9e468b6202371aacfb2e44d761da3e733fd3"
}

rule MalwareBazaar_FunStealer_100_812d7e5b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "812d7e5b38e9f24e70f134740ecdd60fae43c9c5e5c181883bd8c7709dd90c42"
    family = "FunStealer"
    file_name = "Binary.YMuu3ZjG"
    file_type = "exe"
    first_seen = "2026-12-10 13:04:20"
  condition:
    hash.sha256(0, filesize) == "812d7e5b38e9f24e70f134740ecdd60fae43c9c5e5c181883bd8c7709dd90c42"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
