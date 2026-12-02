# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-02

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 660 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 660 |
| Unique family labels | 6 |
| Unique file types | 13 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 63 |
| Mirai | 24 |
| Prometei | 9 |
| AgentTesla | 2 |
| Hajime | 1 |
| MimiKatz | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 48 |
| exe | 32 |
| sh | 6 |
| macho | 4 |
| ps1 | 2 |
| zip | 1 |
| rar | 1 |
| zsh | 1 |
| jar | 1 |
| cab | 1 |

## Per-Sample Analysis

### Sample 1: `e875eefd461b7eb4`

| Field | Value |
|---|---|
| SHA-256 | `e875eefd461b7eb4d3bea0118c50480c461a2e797323dacac867dc3b7a1867e0` |
| Family label | `unknown` |
| File name | `3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b` |
| File type | `elf` |
| First seen | `2026-12-02 21:39:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa5b493c1431a685acc9ab6f45aae506` |
| SHA-1 | `87670de0f9d08380d6636a94e14c139d94dede51` |
| SHA-256 | `e875eefd461b7eb4d3bea0118c50480c461a2e797323dacac867dc3b7a1867e0` |
| SHA3-384 | `d5981f3600da96e80a86c9008b6229d4b116612aa7342e489b842e6879a50132f5ed3531a0ff7dda6cff474b1adc7f9f` |
| TLSH | `T1B8967D5AB5BB14FDC19AC870835FD563BD3074980261793B7A84AA702F27F601B6EF21` |
| TELFHASH | `t13c3272704aee30f4b1eac659f372f0b09a3368f526e876b501267d81dfd0d811ca681e` |
| SSDEEP | `98304:daf4OFrNIxysukqzX0QHZ7/mfW1+h2BqfPEOXW1E58d+KmRVVBs8CEqXMlHDYtcv:WhOlXXUJmRV84ljWNUdEVxTX9d` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_e875eefd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e875eefd461b7eb4d3bea0118c50480c461a2e797323dacac867dc3b7a1867e0"
    family = "unknown"
    file_name = "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
    file_type = "elf"
    first_seen = "2026-12-02 21:39:17"
  condition:
    hash.sha256(0, filesize) == "e875eefd461b7eb4d3bea0118c50480c461a2e797323dacac867dc3b7a1867e0"
}
```

### Sample 2: `0eb2c1f06f4d12f3`

| Field | Value |
|---|---|
| SHA-256 | `0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa` |
| Family label | `unknown` |
| File name | `0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa.sh` |
| File type | `sh` |
| First seen | `2026-12-02 21:39:03` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f6fa56cc23ab02af21a93ab00d14120` |
| SHA-1 | `92bdcb14ff95ff32b2f83d710e71b05cbdc40743` |
| SHA-256 | `0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa` |
| SHA3-384 | `cd75d30a2ec7378bfb81e4e2a407d8a36b9063cd7ada76e745975fbea3823178c20523369dec18b6cf8649ca59564664` |
| TLSH | `T1E4B12AF130F20C331A65A540B3334BD6DFB6D89788D37E48B5AD1B362BA9702E16AD45` |
| SSDEEP | `96:cLuA64l474n4U34jV474n4UDZnjsMnjVB6t73aofATbSmTbSFTbb4TbbR64l474E:cLuXYm8R32m8RDZnjsMnjn6t73aoMnon` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_0eb2c1f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa"
    family = "unknown"
    file_name = "0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa.sh"
    file_type = "sh"
    first_seen = "2026-12-02 21:39:03"
  condition:
    hash.sha256(0, filesize) == "0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa"
}
```

### Sample 3: `3c622224e957297f`

| Field | Value |
|---|---|
| SHA-256 | `3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b` |
| Family label | `unknown` |
| File name | `3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b` |
| File type | `elf` |
| First seen | `2026-12-02 21:38:56` |
| Reporter | `ArchonLabs` |
| Tags | `elf, ELF 64-bit, miner, upx, XMRig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f683a6912369c532cdc80c6c58068c0e` |
| SHA-1 | `dead365dd9424fab29710de895a4022311010f42` |
| SHA-256 | `3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b` |
| SHA3-384 | `f3c0eb88cd739901817b5888edf7daa7022a262a4967bb56c46ba9fc82cf4160ba85f8df3d6e4b3b55dfd11707f09246` |
| TLSH | `T1B0F53361302662DFFA8C6558686AF3427508151670179F69FAC6F3E7A3FCFAC07861C2` |
| SSDEEP | `98304:/dqlPlIo9erRUjxZ4VPGuLSroUzn+BmUpYn42a6dwhtdkC:cXIoiRUjxKGuOknZ76OJkC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_3c622224
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
    family = "unknown"
    file_name = "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
    file_type = "elf"
    first_seen = "2026-12-02 21:38:56"
  condition:
    hash.sha256(0, filesize) == "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
}
```

### Sample 4: `85265df702d9aa8b`

| Field | Value |
|---|---|
| SHA-256 | `85265df702d9aa8bd78885c45cfa5c0d35b91cfc319806bd807686f2bec69e7c` |
| Family label | `unknown` |
| File name | `dhcpd` |
| File type | `elf` |
| First seen | `2026-12-02 21:29:50` |
| Reporter | `DoberGroup` |
| Tags | `cups, elf, rhel` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `25c532da0bf42e26561a9afb7b23a480` |
| SHA-1 | `34f10309a4f4ce5b8dbfb79d6a49ae5de5461a81` |
| SHA-256 | `85265df702d9aa8bd78885c45cfa5c0d35b91cfc319806bd807686f2bec69e7c` |
| SHA3-384 | `d10d88ce09a1aa194e3e7a48d49b191523bc45c93289fb6e49d3fa4496f710f8d0ca27116aa052599d1d4d71f00918f5` |
| TLSH | `T12493E90FB660CE7CD08890748E8F841343A4F0A1FD32364F3B526B7E299666B977E655` |
| TELFHASH | `t14511ba0f993e07ec89651d24ed2403e38187e27aa062a714ff10edc0245f046f118d5f` |
| SSDEEP | `1536:2GkDhIcXUbANy1mOFWbV1r2p83w4B2Ukm3nK4MAH/l6BThsy2m:2GkVbX6W51rsYw4D1K4H/wZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_85265df7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85265df702d9aa8bd78885c45cfa5c0d35b91cfc319806bd807686f2bec69e7c"
    family = "unknown"
    file_name = "dhcpd"
    file_type = "elf"
    first_seen = "2026-12-02 21:29:50"
  condition:
    hash.sha256(0, filesize) == "85265df702d9aa8bd78885c45cfa5c0d35b91cfc319806bd807686f2bec69e7c"
}
```

### Sample 5: `032e73742c45c02f`

| Field | Value |
|---|---|
| SHA-256 | `032e73742c45c02f0d2628290720536638d29b1f8d40fbe9a29f63d520272408` |
| Family label | `Mirai` |
| File name | `psh4` |
| File type | `elf` |
| First seen | `2026-12-02 21:28:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d3bf1f11bc6e59098e696ab541db8f7` |
| SHA-1 | `708f20918a4aaf07bc9af0058949a8157aa8afa0` |
| SHA-256 | `032e73742c45c02f0d2628290720536638d29b1f8d40fbe9a29f63d520272408` |
| SHA3-384 | `3177516feafdeeed5435d7f7d2ee19b6c4d135da121cdea18d218f5ed6015812785e699fa296bfb9d296d019e3f257c8` |
| TLSH | `T19CF39E63C8256E58D664D4F0B072DF7C1B23956181875FABA577C3B98087EDCBA083B8` |
| SSDEEP | `3072:aZLDke0x+biDgZdiFGdyVp7IMHWT7AHVSh3z:aZsUmeiFGej2TYVS1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_032e7374
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "032e73742c45c02f0d2628290720536638d29b1f8d40fbe9a29f63d520272408"
    family = "Mirai"
    file_name = "psh4"
    file_type = "elf"
    first_seen = "2026-12-02 21:28:03"
  condition:
    hash.sha256(0, filesize) == "032e73742c45c02f0d2628290720536638d29b1f8d40fbe9a29f63d520272408"
}
```

### Sample 6: `714a5906aa61f022`

| Field | Value |
|---|---|
| SHA-256 | `714a5906aa61f0229c888f20324949dd4066106cb762f235f4d19b50dac1f84a` |
| Family label | `Mirai` |
| File name | `parm` |
| File type | `elf` |
| First seen | `2026-12-02 21:26:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d5c1986c96390bdc6698f7150397c9a` |
| SHA-1 | `c651b3dbcf70e496db63efa4d12e32d2af853612` |
| SHA-256 | `714a5906aa61f0229c888f20324949dd4066106cb762f235f4d19b50dac1f84a` |
| SHA3-384 | `fac9269f5048f3c7bf2a7d66c9abddcde9ab467f8999ff43b09ba33023cdcccd4da0ea24619014ce14648ce6552c4064` |
| TLSH | `T137142A55F8815A17C6C222BBFB4E428D372A53A8D3EE7103DD265F21378B96B0E3B541` |
| TELFHASH | `t1daa002d179ab66384e1269bdc4df041732587a681934011345c56b5d48d19c3257b5b2` |
| SSDEEP | `3072:YTEO9DzU3WucM86Iba4v6cmb48Fg1eTnGjNXZxd:CvjNm4Fmb48i1eTiNXJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_714a5906
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "714a5906aa61f0229c888f20324949dd4066106cb762f235f4d19b50dac1f84a"
    family = "Mirai"
    file_name = "parm"
    file_type = "elf"
    first_seen = "2026-12-02 21:26:04"
  condition:
    hash.sha256(0, filesize) == "714a5906aa61f0229c888f20324949dd4066106cb762f235f4d19b50dac1f84a"
}
```

### Sample 7: `7b2cd47872e08faa`

| Field | Value |
|---|---|
| SHA-256 | `7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb` |
| Family label | `Mirai` |
| File name | `7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb` |
| File type | `sh` |
| First seen | `2026-12-02 21:24:20` |
| Reporter | `spydisec` |
| Tags | `cowrie, dropper, honeypot, Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ef6583e5a5f23b18156e324558e10860` |
| SHA-1 | `7e915c906d48ae03dedb4a4bdb2422e2b2bd82d2` |
| SHA-256 | `7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb` |
| SHA3-384 | `4f84f15591462c30ee8bea339b0751357aed76ee25fec883a9a02e8ddb5862ee5ddd254dcd1b5a28280ca9607c8af2da` |
| TLSH | `T1AF128457BF8612398B86C2790B5BB787D30442131DA19498FC8CB5683F66836F1BEEC5` |
| SSDEEP | `192:BF6op/0xfGlZDFGN4SBIfQmFG8sjiy+6/BTu0gXQS3arJ:LPpcxfGjECtnsj0CBTTYfy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_7b2cd478
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb"
    family = "Mirai"
    file_name = "7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb"
    file_type = "sh"
    first_seen = "2026-12-02 21:24:20"
  condition:
    hash.sha256(0, filesize) == "7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb"
}
```

### Sample 8: `6d014760fd9d1986`

| Field | Value |
|---|---|
| SHA-256 | `6d014760fd9d19868e726cd98e2e4850cd9ede609d7a9f93f401bcc7cbf589d0` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 21:20:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4361ad50c4bc31d4095cabbd14ad42b1` |
| SHA-1 | `593c4e3d8f38f522144acd830cdae8f406245d91` |
| SHA-256 | `6d014760fd9d19868e726cd98e2e4850cd9ede609d7a9f93f401bcc7cbf589d0` |
| SHA3-384 | `c9827a0478c9b05b8e45d9ce029d46062a0c4536d4ab1860e0fbfd37ef73dafcd679682ac843fef9e4b9227d9e5f15d9` |
| TLSH | `T14C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSE:SDjxB4m5n8XlaPWi+d+a4TjxQP4q` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_008_6d014760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d014760fd9d19868e726cd98e2e4850cd9ede609d7a9f93f401bcc7cbf589d0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 21:20:04"
  condition:
    hash.sha256(0, filesize) == "6d014760fd9d19868e726cd98e2e4850cd9ede609d7a9f93f401bcc7cbf589d0"
}
```

### Sample 9: `d269a9a561a649a5`

| Field | Value |
|---|---|
| SHA-256 | `d269a9a561a649a5079154225a31ebed46b4a4b2c0b36cb3424850171aec1a80` |
| Family label | `unknown` |
| File name | `sample` |
| File type | `sh` |
| First seen | `2026-12-02 21:01:25` |
| Reporter | `pickledrick` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a719653bfb4198b90944526751c7067f` |
| SHA-1 | `ea9f0c24440a250a8c1f280cb572faddcc8dd6f7` |
| SHA-256 | `d269a9a561a649a5079154225a31ebed46b4a4b2c0b36cb3424850171aec1a80` |
| SHA3-384 | `622942b6c04c24f04c7d55a03ba36f2233e76104326324635d5faf5fcb32caa7ab2ebe1da0e0091cd9df8c0cda411043` |
| TLSH | `T15C418DA664E3B9ED7855695EB363821C54C0F6C81DEB57CCB80C6D3AB349508F2223EC` |
| SSDEEP | `24:o9qMkpnIDd3Eo+h/s54NvIaNHnJl9vYp1MSQ7BVKf+SKSCSQS2DND7DWScrSMPSE:o9qMyIB3ETK8VE9cBCaRHEi5m` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_d269a9a5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d269a9a561a649a5079154225a31ebed46b4a4b2c0b36cb3424850171aec1a80"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-02 21:01:25"
  condition:
    hash.sha256(0, filesize) == "d269a9a561a649a5079154225a31ebed46b4a4b2c0b36cb3424850171aec1a80"
}
```

### Sample 10: `5115d36a6450ba81`

| Field | Value |
|---|---|
| SHA-256 | `5115d36a6450ba814c80bf0180c0198ba4845ac2c9a6915af9af326c59ba742d` |
| Family label | `Mirai` |
| File name | `b64` |
| File type | `elf` |
| First seen | `2026-12-02 20:43:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b537365b9d96e3a08ea5b0250c3ae10` |
| SHA-1 | `15e29f3ef03fe433272d013a875ab64939590e54` |
| SHA-256 | `5115d36a6450ba814c80bf0180c0198ba4845ac2c9a6915af9af326c59ba742d` |
| SHA3-384 | `9a692a2632f8b8b655f282152ccb547bb94c52b52327e9535d4954b3dbc5731de2e13adea2b974d02c36fd3596497fae` |
| TLSH | `T1EF54F88CD2F1E3CEE298E97553057C1B5C76163630A3719A315FAA7323A72944AF9E30` |
| TELFHASH | `t135f0460965b9e5ae8d934e70ac794bb45913e63320b24b21ef01cee4983e480f20dd0b` |
| SSDEEP | `3072:+nkcURZ1POfyvgw0+aRqHtxVKmaWNgiQV+kAXA5bt5Gt1Ps8CVnJjma90VCbLf3o:+kPa9LHd4ZKuNBFwvPf+xvuWF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_5115d36a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5115d36a6450ba814c80bf0180c0198ba4845ac2c9a6915af9af326c59ba742d"
    family = "Mirai"
    file_name = "b64"
    file_type = "elf"
    first_seen = "2026-12-02 20:43:03"
  condition:
    hash.sha256(0, filesize) == "5115d36a6450ba814c80bf0180c0198ba4845ac2c9a6915af9af326c59ba742d"
}
```

### Sample 11: `210fb148c9352883`

| Field | Value |
|---|---|
| SHA-256 | `210fb148c9352883600ce03037db5bb1a5616d07d6baea29452fb2a3a3e906d7` |
| Family label | `AgentTesla` |
| File name | `f45b853c-c9d3-495e-9acb-d41a4a90029f.exe` |
| File type | `exe` |
| First seen | `2026-12-02 20:29:45` |
| Reporter | `chronobserver` |
| Tags | `AgentTesla, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89023b031356748e4b6d8073f0b40c92` |
| SHA-1 | `539e602f7a7310ea548b856403b3cca7cbf8fe7e` |
| SHA-256 | `210fb148c9352883600ce03037db5bb1a5616d07d6baea29452fb2a3a3e906d7` |
| SHA3-384 | `6fbb1d1c4a467b7ef13c79923c341d3a67a333b4f920d49d19bda10becb663dd7f3656970901fd1d6d3144ded1137b8a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D4340F027F88EB15E1A93E3782EF6C2453B2B4C71633C60B6F49AF5524516826C7E72D` |
| SSDEEP | `3072:J2p6CyKaNWSKOzujU4nTHo9rG8KaG5jnThfqsufzz:s6CyKagDf9sq8KaWTt` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_011_210fb148
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "210fb148c9352883600ce03037db5bb1a5616d07d6baea29452fb2a3a3e906d7"
    family = "AgentTesla"
    file_name = "f45b853c-c9d3-495e-9acb-d41a4a90029f.exe"
    file_type = "exe"
    first_seen = "2026-12-02 20:29:45"
  condition:
    hash.sha256(0, filesize) == "210fb148c9352883600ce03037db5bb1a5616d07d6baea29452fb2a3a3e906d7"
}
```

### Sample 12: `978fa30a400882fd`

| Field | Value |
|---|---|
| SHA-256 | `978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750` |
| Family label | `unknown` |
| File name | `978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750.bin` |
| File type | `zip` |
| First seen | `2026-12-02 20:28:56` |
| Reporter | `amirulcyber` |
| Tags | `contains-pe, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7031427d0d86186f4b98aea5ad4a6cb3` |
| SHA-1 | `9ae8011cbb052c8dde349efb3585f02f86baa63b` |
| SHA-256 | `978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750` |
| SHA3-384 | `240b19dd6ea5a0ef5d9be5dd4ab9364953e38a6a039fd19a9a15c81f25e1773478dcc920cec141b16b2a0a5327c8bf71` |
| TLSH | `T16FA42360A74E7FEDE491535D5E5A4B2A0F03834F92B8234AFEB5DCA74EE104C2A4117E` |
| SSDEEP | `12288:m5ztLLiKNQUvKwqkwll3zVnBU0wZr+X2t5RamUSsVPI68f4o:mrN3tqkwl5Ud+XiRatlAz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_978fa30a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750"
    family = "unknown"
    file_name = "978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750.bin"
    file_type = "zip"
    first_seen = "2026-12-02 20:28:56"
  condition:
    hash.sha256(0, filesize) == "978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750"
}
```

### Sample 13: `886742c057211518`

| Field | Value |
|---|---|
| SHA-256 | `886742c0572115184351e25e78c4df28085f7ac93ba0d985c2e18388c080acde` |
| Family label | `AgentTesla` |
| File name | `Swift Message Copies.rar` |
| File type | `rar` |
| First seen | `2026-12-02 20:24:49` |
| Reporter | `chronobserver` |
| Tags | `AgentTesla, rar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d54c144fbad3cbd483e7e548ea2df873` |
| SHA-1 | `73e60edb9dcf894cf6c5b9efc43065e858334781` |
| SHA-256 | `886742c0572115184351e25e78c4df28085f7ac93ba0d985c2e18388c080acde` |
| SHA3-384 | `587861443989c10d592876966c00f3e8c37b7c95fb7eb1520f90da44ab1a5d6e0d38d942847d6a426fbb571749597412` |
| TLSH | `T1CF5533690D6BF7CB4C91995257821CD7B38A481EA25CDD7FDB998B02023CB9303E49DB` |
| SSDEEP | `24576:IcpMOkGeJJc/92SUDlIum/PztrrBtZA23lzJFBF3btN/BtY5BSmwnbn:dpMW/kSWlwztrtxlzJlbtNwBSrnbn` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `rar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_013_886742c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "886742c0572115184351e25e78c4df28085f7ac93ba0d985c2e18388c080acde"
    family = "AgentTesla"
    file_name = "Swift Message Copies.rar"
    file_type = "rar"
    first_seen = "2026-12-02 20:24:49"
  condition:
    hash.sha256(0, filesize) == "886742c0572115184351e25e78c4df28085f7ac93ba0d985c2e18388c080acde"
}
```

### Sample 14: `8ff8e4380c869027`

| Field | Value |
|---|---|
| SHA-256 | `8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3` |
| Family label | `unknown` |
| File name | `8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3` |
| File type | `sh` |
| First seen | `2026-12-02 20:13:07` |
| Reporter | `ArchonLabs` |
| Tags | `sh, Shell dropper, shell script` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e608d36f9b020f4d839d6f585dfa494` |
| SHA-1 | `d0c4eed37b9aaf8c2b9affe2e653e00183b78652` |
| SHA-256 | `8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3` |
| SHA3-384 | `d73c1545b0f525688d08782d0f798e7936e8b9acc5a96e1cc2e8942ea43af1a2392e0c68b0ff6c3f86b02f278ee9294a` |
| TLSH | `T13F61609FCE191DFC914DA838D88904A4531F53DB6CA684E479BC8A4D2B472B5F53C4A3` |
| SSDEEP | `96:w6RVx+zseZrmrbz1hTsGhaCjRs+XyRSTi3S2SMSsnxeoEl5KQoBzpJnIaiMII:lLx+gexKbzLhPSSTi3S2SMSkAoEl5dot` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_8ff8e438
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3"
    family = "unknown"
    file_name = "8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3"
    file_type = "sh"
    first_seen = "2026-12-02 20:13:07"
  condition:
    hash.sha256(0, filesize) == "8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3"
}
```

### Sample 15: `b76868591dd8d344`

| Field | Value |
|---|---|
| SHA-256 | `b76868591dd8d344f40d6bb8162194acde03110cdf0f7c3decf38e24152c7635` |
| Family label | `unknown` |
| File name | `ll_decoded.bin` |
| File type | `exe` |
| First seen | `2026-12-02 20:07:19` |
| Reporter | `pmbureau` |
| Tags | `ClickFix, CurlyGate, exe, LegionLoader, Satacom, x64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dda035ddf2c27a81cd57dae2b8f9a5f7` |
| SHA-1 | `dc9b238d8a69493972e72e44049f3f9292cc67db` |
| SHA-256 | `b76868591dd8d344f40d6bb8162194acde03110cdf0f7c3decf38e24152c7635` |
| SHA3-384 | `ae861395f74f3b703e3270d9c0a1f8b3e4a103b3cabe8a0619345ed47a260b644705b0e6cd2d667beb48f3776af5ae9c` |
| IMPHASH | `36b8907472f233f0c84c3ece211e81a0` |
| TLSH | `T182B4D88BEAB651E4D4BAC0389562712BFC7134594374ABD79B808B531B72BF4E93E700` |
| SSDEEP | `6144:952feFNoH1+kcSBGDnyzL1V5d+5OoeyYbFMNDcQMFfWQGkmQSNzM06H:FUcSIEL1Tdsex5MNoFfWrkmQE2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_b7686859
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b76868591dd8d344f40d6bb8162194acde03110cdf0f7c3decf38e24152c7635"
    family = "unknown"
    file_name = "ll_decoded.bin"
    file_type = "exe"
    first_seen = "2026-12-02 20:07:19"
  condition:
    hash.sha256(0, filesize) == "b76868591dd8d344f40d6bb8162194acde03110cdf0f7c3decf38e24152c7635"
}
```

### Sample 16: `8f78b24d52a5bc31`

| Field | Value |
|---|---|
| SHA-256 | `8f78b24d52a5bc317698ddc9cf23a2bee33b90c7e9e522a3c33145e634684bea` |
| Family label | `unknown` |
| File name | `dhcpd` |
| File type | `elf` |
| First seen | `2026-12-02 20:01:33` |
| Reporter | `smica83` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f6272d4aed43dc7dc47840cd76ca363` |
| SHA-1 | `48ada3e66f627d14859b46262dc449e9c235c982` |
| SHA-256 | `8f78b24d52a5bc317698ddc9cf23a2bee33b90c7e9e522a3c33145e634684bea` |
| SHA3-384 | `55203b456b9efca88b3f1574ccf247f48ac5cd3f4e341486c4027814da2b1edff117ba495375bc47ff4299e7475fed67` |
| TLSH | `T1AE93E90FB660CE7CD08890748E8F841343A4F0A1FD32364F3B526B7E299666B977E655` |
| TELFHASH | `t14511ba0f993e07ec89651d24ed2403e38187e27aa062a714ff10edc0245f046f118d5f` |
| SSDEEP | `1536:JGkDhIcXUbANy1mOFWbV1r2p83w4B2Ukm3nK4MAH/l6BThsy2m:JGkVbX6W51rsYw4D1K4H/wZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_8f78b24d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f78b24d52a5bc317698ddc9cf23a2bee33b90c7e9e522a3c33145e634684bea"
    family = "unknown"
    file_name = "dhcpd"
    file_type = "elf"
    first_seen = "2026-12-02 20:01:33"
  condition:
    hash.sha256(0, filesize) == "8f78b24d52a5bc317698ddc9cf23a2bee33b90c7e9e522a3c33145e634684bea"
}
```

### Sample 17: `c5cc30c9e8f965cb`

| Field | Value |
|---|---|
| SHA-256 | `c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2` |
| Family label | `unknown` |
| File name | `systemd-resolved-ijpgrpc20261101p132` |
| File type | `elf` |
| First seen | `2026-12-02 19:58:51` |
| Reporter | `smica83` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b0670b56018e7a04d6c30f7122e41c79` |
| SHA-1 | `08b2c5cdbb1cf1879b49aea023680562a5dfe4e3` |
| SHA-256 | `c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2` |
| SHA3-384 | `3026cce8a6581c5efa2b585a6d32cea648c1149281fad8f75aaa686422fb4d7c597e91188da6dcae272bece78a575e84` |
| TLSH | `T133C44A03B9A158BCE996C83C874E5222E675B809D351F9EB23C56F213D75AD0AF3E740` |
| TELFHASH | `t1870126c163dc8e9e3ed16305232114165c6f529465ca38e693c4d72a84b8f152b744b2` |
| SSDEEP | `12288:jb7yiTLfXg+ZWutG1Sx67TrkkROQ0PAG1WohLjK:byiTrXxV01Sx67ROoue` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_c5cc30c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2"
    family = "unknown"
    file_name = "systemd-resolved-ijpgrpc20261101p132"
    file_type = "elf"
    first_seen = "2026-12-02 19:58:51"
  condition:
    hash.sha256(0, filesize) == "c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2"
}
```

### Sample 18: `163b59c6cc2a437b`

| Field | Value |
|---|---|
| SHA-256 | `163b59c6cc2a437bdfbb8b55db986c7031e7163bda6b417fa7fd6cbb3f235262` |
| Family label | `unknown` |
| File name | `macho_163b59c6cc2a.bin` |
| File type | `macho` |
| First seen | `2026-12-02 19:43:37` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5554641db032be3dea3f2cb2cdbc5298` |
| SHA-1 | `31bb053d8ed86ca8b48c6f047060eb41031d1d17` |
| SHA-256 | `163b59c6cc2a437bdfbb8b55db986c7031e7163bda6b417fa7fd6cbb3f235262` |
| SHA3-384 | `f207a11548385ebab29ad8b90710ed12e6e27595c29c1d6aac29223d310bed7f391ce896528d2e65192bc142d16fc838` |
| TLSH | `T1C03612908FAA4196D9954133ACCB8B0549B431A1CE88EDD4174160ABCF3B7D3B39B5FB` |
| SSDEEP | `49152:X7yVY+7Mh1HnkurQsGI1+ZGJEAYHm2ybQhEjHMnmRBRn8Fk8npFEIhz7XclmC5AW:X7Q17EnOAeGx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_163b59c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "163b59c6cc2a437bdfbb8b55db986c7031e7163bda6b417fa7fd6cbb3f235262"
    family = "unknown"
    file_name = "macho_163b59c6cc2a.bin"
    file_type = "macho"
    first_seen = "2026-12-02 19:43:37"
  condition:
    hash.sha256(0, filesize) == "163b59c6cc2a437bdfbb8b55db986c7031e7163bda6b417fa7fd6cbb3f235262"
}
```

### Sample 19: `712b1294c19c021c`

| Field | Value |
|---|---|
| SHA-256 | `712b1294c19c021ca3b7cd70a9c483c4c3d8bdb972528d2213f56262a7dea51b` |
| Family label | `unknown` |
| File name | `install_router.sh` |
| File type | `sh` |
| First seen | `2026-12-02 19:43:31` |
| Reporter | `welron` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2285b53c430d5dea7c4696b67afcb27c` |
| SHA-1 | `ff482437f7fdc0e5ddf05ea4269f963d6e650695` |
| SHA-256 | `712b1294c19c021ca3b7cd70a9c483c4c3d8bdb972528d2213f56262a7dea51b` |
| SHA3-384 | `6fbb20533dc899a2ac1fe07b324846319f081dd8194802a9fd1a12920c31ed2baaadb880a7a00cd287890758a7998ebf` |
| TLSH | `T1E6914FE4FE348B31314CC419F6AEA1896D87067F08B67EE4B052A8743A2C594B11AB76` |
| SSDEEP | `96:VaWY7Cb7ksJ6mSl9TC9opQOi4tcJSpOzGb:VaWY7C0sMmyxC9opVtcg9b` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_712b1294
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "712b1294c19c021ca3b7cd70a9c483c4c3d8bdb972528d2213f56262a7dea51b"
    family = "unknown"
    file_name = "install_router.sh"
    file_type = "sh"
    first_seen = "2026-12-02 19:43:31"
  condition:
    hash.sha256(0, filesize) == "712b1294c19c021ca3b7cd70a9c483c4c3d8bdb972528d2213f56262a7dea51b"
}
```

### Sample 20: `8b97236622525c3e`

| Field | Value |
|---|---|
| SHA-256 | `8b97236622525c3e884c66a08170f1e07df672339cd30456b61517c9f6add9f5` |
| Family label | `unknown` |
| File name | `nzr.sh` |
| File type | `sh` |
| First seen | `2026-12-02 19:39:10` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6063317476f6af41f81a9acb04618716` |
| SHA-1 | `5fa0750d5e30502ee1acdcca5b96f3f313da0190` |
| SHA-256 | `8b97236622525c3e884c66a08170f1e07df672339cd30456b61517c9f6add9f5` |
| SHA3-384 | `5f92e36e0fa453a839d45843b153c8dcad5bb0ebb43d027ee178a8c64e06893c9ba2f389c73b205a42422c80a5cc75e7` |
| TLSH | `T1B441CE8679B3D63243CB84741F86B301E296654304A7D8D8B49E7D313FEA050FDA5E96` |
| SSDEEP | `48:fIVdtxzIIamf1KG1efwFWZY4r/YNgNimQp/P8p1MlmlBFInKIYgVDF9jQul4dQEZ:qd78/mdwfkepbgnm/2nKI3VDv6wGHBl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_8b972366
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b97236622525c3e884c66a08170f1e07df672339cd30456b61517c9f6add9f5"
    family = "unknown"
    file_name = "nzr.sh"
    file_type = "sh"
    first_seen = "2026-12-02 19:39:10"
  condition:
    hash.sha256(0, filesize) == "8b97236622525c3e884c66a08170f1e07df672339cd30456b61517c9f6add9f5"
}
```

### Sample 21: `daaa447561717dec`

| Field | Value |
|---|---|
| SHA-256 | `daaa447561717decf4f0a38374959575b5ccf7841bba9b020d20410e269d7004` |
| Family label | `unknown` |
| File name | `BeduUtility.exe` |
| File type | `exe` |
| First seen | `2026-12-02 19:27:35` |
| Reporter | `rifteyy` |
| Tags | `exe, PavokwiLoader, rat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `455b67de7e1aa83e0a63c549e465063c` |
| SHA-1 | `36746b5f5a012e159f2b2cff362f3913ef468476` |
| SHA-256 | `daaa447561717decf4f0a38374959575b5ccf7841bba9b020d20410e269d7004` |
| SHA3-384 | `c6fb24ec6e95bf34dde0ecbf2bc678403c6255c0448543020678d88ef8343cf19eaef0f633922ccfa6bd07fefe5c41d3` |
| IMPHASH | `de85a398477c39117ee5fd3f2278b959` |
| TLSH | `T15175D093EFB286E4C0A29C38563DA113E134380DC71896BBF7DD49913F29758A5B8B1D` |
| SSDEEP | `49152:L/ZmxikYlklmLaAIiKO0MOACildCF1tt70:kXmLKw09I` |
| ICON-DHASH | `02e9e9e9e9e9e906` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_daaa4475
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "daaa447561717decf4f0a38374959575b5ccf7841bba9b020d20410e269d7004"
    family = "unknown"
    file_name = "BeduUtility.exe"
    file_type = "exe"
    first_seen = "2026-12-02 19:27:35"
  condition:
    hash.sha256(0, filesize) == "daaa447561717decf4f0a38374959575b5ccf7841bba9b020d20410e269d7004"
}
```

### Sample 22: `1c72496d7a2dcbbb`

| Field | Value |
|---|---|
| SHA-256 | `1c72496d7a2dcbbbc929ba56d40106d8f4eacaead2deb91c733e23344046af0e` |
| Family label | `unknown` |
| File name | `PineComponent.exe` |
| File type | `exe` |
| First seen | `2026-12-02 19:27:32` |
| Reporter | `rifteyy` |
| Tags | `exe, PavokwiLoader, rat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f03271a8329e836e9236dd76898e7a4` |
| SHA-1 | `fe456abcb526edc7c0933c5b5a43143dece12a4a` |
| SHA-256 | `1c72496d7a2dcbbbc929ba56d40106d8f4eacaead2deb91c733e23344046af0e` |
| SHA3-384 | `51fe842efe3a38f97ae0edc90429df9c8356b112f87e755498f7afc7f1f1f6fa67919d8a469d1cc758500ad5c2f8db46` |
| IMPHASH | `4fecd44dfc94ffab3c4ae3356e71b8f6` |
| TLSH | `T157A5AE824ED91464D2D2B138659F5792C132BD201F28BDFB22ED62713EB258D70BDB27` |
| SSDEEP | `49152:qj+juDeEyYTPJYRl4CWjeo1Qkj8Hoz3Y2Q1br+KECNhLc2oRuZ4cFQ7PQ8loaQ:G7eEyTl1FHY01rnFE88lD` |
| ICON-DHASH | `b2b2b23232b2b2b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_1c72496d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c72496d7a2dcbbbc929ba56d40106d8f4eacaead2deb91c733e23344046af0e"
    family = "unknown"
    file_name = "PineComponent.exe"
    file_type = "exe"
    first_seen = "2026-12-02 19:27:32"
  condition:
    hash.sha256(0, filesize) == "1c72496d7a2dcbbbc929ba56d40106d8f4eacaead2deb91c733e23344046af0e"
}
```

### Sample 23: `2cbc420ceb9c50f2`

| Field | Value |
|---|---|
| SHA-256 | `2cbc420ceb9c50f2abe5bb9fb6e2e8a1abfa47cccbf73a3768f99431393717df` |
| Family label | `unknown` |
| File name | `macho_2cbc420ceb9c.bin` |
| File type | `macho` |
| First seen | `2026-12-02 19:06:32` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d6dbfc04e60d455e630f6f84a096c51` |
| SHA-1 | `a8756d9fced4ffcf7ee0c84afbde3ffa9d90c436` |
| SHA-256 | `2cbc420ceb9c50f2abe5bb9fb6e2e8a1abfa47cccbf73a3768f99431393717df` |
| SHA3-384 | `2a8aeb53d63c7a2844dade1517c3f05042e5b260fa7b2076462dc05a95c09f93781b56b97dd53fd8cda52f23810162b1` |
| TLSH | `T1F0362374127725B4CC452E31651D2FE916602AA17A0C79E73B60EE2E2F3BAD35993333` |
| SSDEEP | `49152:z20ARhFNxlkuyYMRC18eKaJ9cLSa8I1Q0fkmmYgl8SiMAdE3HNxAgrBpUp8IPhJf:93` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_2cbc420c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cbc420ceb9c50f2abe5bb9fb6e2e8a1abfa47cccbf73a3768f99431393717df"
    family = "unknown"
    file_name = "macho_2cbc420ceb9c.bin"
    file_type = "macho"
    first_seen = "2026-12-02 19:06:32"
  condition:
    hash.sha256(0, filesize) == "2cbc420ceb9c50f2abe5bb9fb6e2e8a1abfa47cccbf73a3768f99431393717df"
}
```

### Sample 24: `9fadf0c42cea4868`

| Field | Value |
|---|---|
| SHA-256 | `9fadf0c42cea4868037ad25506a84e2724e821e7f2a93f28e9ef603dd7a93fd4` |
| Family label | `unknown` |
| File name | `stage1_9fadf0c42cea.zsh` |
| File type | `zsh` |
| First seen | `2026-12-02 19:06:25` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, macOS, zsh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1652df9e37f8c3130c4871a301f6c858` |
| SHA-1 | `a29ecd7ee727ba261b1a5543814bacd713e5633a` |
| SHA-256 | `9fadf0c42cea4868037ad25506a84e2724e821e7f2a93f28e9ef603dd7a93fd4` |
| SHA3-384 | `1667c6fdeab10948a37600500b5c99178037e60ff0ed38dce35a0ddc610733bd23f3401b8671d10ac64846fc41d05cea` |
| TLSH | `T118515BF9089040B6D1DE4506FE07FDA91AB8F0700FF091CBF0D226A9A8BC830502DC0C` |
| SSDEEP | `48:Sj2nnWyKmAQSq5ZoBXWRGQSg2KsR7mopVpLHyF2ntDa8CCT7fGqvU0:SjuVEpq5ZoJWgng2KsVbpVpHyF2ntDg2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zsh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_9fadf0c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fadf0c42cea4868037ad25506a84e2724e821e7f2a93f28e9ef603dd7a93fd4"
    family = "unknown"
    file_name = "stage1_9fadf0c42cea.zsh"
    file_type = "zsh"
    first_seen = "2026-12-02 19:06:25"
  condition:
    hash.sha256(0, filesize) == "9fadf0c42cea4868037ad25506a84e2724e821e7f2a93f28e9ef603dd7a93fd4"
}
```

### Sample 25: `289f8df01eaa8596`

| Field | Value |
|---|---|
| SHA-256 | `289f8df01eaa8596726f7614b9c56004a26e5c9ec898906145263092acd83870` |
| Family label | `unknown` |
| File name | `macho_289f8df01eaa.bin` |
| File type | `macho` |
| First seen | `2026-12-02 19:02:47` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cf226c2d429246677a1bf12e50c11a67` |
| SHA-1 | `6205a9a090084f8d44fea35f9afcab28df28e54a` |
| SHA-256 | `289f8df01eaa8596726f7614b9c56004a26e5c9ec898906145263092acd83870` |
| SHA3-384 | `6d6a940af17187dda88f7ff681415126ac881e7bc789a7e6a7a2ad0f4c4b7d64396117dee04b56ec19d415139837be70` |
| TLSH | `T1B13612200B6B60A6F54140736CD90B8846B029F0DA0EF9E65752E32B9F375D3726A5FF` |
| SSDEEP | `49152:s359B2RajXBlenyW45wRV3CPShLyWwTva+Qlh3TIa+bfa3Cb///mLsUO5qRNrC90:8BEWm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_289f8df0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "289f8df01eaa8596726f7614b9c56004a26e5c9ec898906145263092acd83870"
    family = "unknown"
    file_name = "macho_289f8df01eaa.bin"
    file_type = "macho"
    first_seen = "2026-12-02 19:02:47"
  condition:
    hash.sha256(0, filesize) == "289f8df01eaa8596726f7614b9c56004a26e5c9ec898906145263092acd83870"
}
```

### Sample 26: `456c41a1418663f3`

| Field | Value |
|---|---|
| SHA-256 | `456c41a1418663f3bd57dd9d0c7ad273bd72610ab0b9ad06e6eca2419076be27` |
| Family label | `unknown` |
| File name | `op6b_browse-gh-codes.beer_WMIscpu.exe` |
| File type | `exe` |
| First seen | `2026-12-02 18:59:37` |
| Reporter | `anonymous` |
| Tags | `ClickFix, ErrTraffic, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ffeca6aedd941b5509c5c695a5f503e` |
| SHA-1 | `d89aa0c61c9d87b73f35fe90efdba2013fd8fbd9` |
| SHA-256 | `456c41a1418663f3bd57dd9d0c7ad273bd72610ab0b9ad06e6eca2419076be27` |
| SHA3-384 | `7fe9a947bcd8cb6da202e3aa70d56d6a7c54f293a2b28843348339463ab2d828f3be0a867eda2a233b86d93df180f601` |
| IMPHASH | `a9003b53500a1563e9ff59284241136a` |
| TLSH | `T1C737CF19A3E605B2E82BC738CA55C333CAB1BD665635C50F094DF6821F779628F2F621` |
| SSDEEP | `196608:QFOdCeo121VDLrhKeta2+ELD3/3m1rcnKVBi7bvGbfXDod6ZZ:kORo12bNjtiELD3e1r3BOeXod6ZZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_456c41a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "456c41a1418663f3bd57dd9d0c7ad273bd72610ab0b9ad06e6eca2419076be27"
    family = "unknown"
    file_name = "op6b_browse-gh-codes.beer_WMIscpu.exe"
    file_type = "exe"
    first_seen = "2026-12-02 18:59:37"
  condition:
    hash.sha256(0, filesize) == "456c41a1418663f3bd57dd9d0c7ad273bd72610ab0b9ad06e6eca2419076be27"
}
```

### Sample 27: `1d6fc6f53bf5efc9`

| Field | Value |
|---|---|
| SHA-256 | `1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf` |
| Family label | `Mirai` |
| File name | `sample` |
| File type | `elf` |
| First seen | `2026-12-02 18:58:42` |
| Reporter | `pickledrick` |
| Tags | `Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `779c099da16a95e804f350614c0a655f` |
| SHA-1 | `2d9510e6079cfbbf7c72724895fd0042e559a720` |
| SHA-256 | `1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf` |
| SHA3-384 | `47c9960ed8bacaeac9f597736d8f32734e6bc235c5a62117afb7bbfb0cfd4f34431d2be7b32da5449f70b3995cbcc916` |
| TLSH | `T1D764098CD2F2E3CEE298E97452157C1A5C72463631A3B187719FA57723A728486FDE30` |
| TELFHASH | `t179f0280565b9d5aa8dd38e70ac794aa45653e53761a24721ef01cee4983e481f20dd0f` |
| SSDEEP | `3072:zpdX/Z1POfyvgw0+aRqHtxVKmaWNgiQV+kAXA5bt5Gt1Ps8CVnJjWa90VPjzV6Z/:zpNa9izV6ZsBKVABVEwYRFvaUdIGz` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_1d6fc6f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf"
    family = "Mirai"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-12-02 18:58:42"
  condition:
    hash.sha256(0, filesize) == "1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf"
}
```

### Sample 28: `ec1e985b75bea130`

| Field | Value |
|---|---|
| SHA-256 | `ec1e985b75bea1307e55a60d3e2fec2dc18bd971fb64ce6eb6312aafacf82522` |
| Family label | `unknown` |
| File name | `windows-x64-package-suite.ps1` |
| File type | `ps1` |
| First seen | `2026-12-02 18:55:41` |
| Reporter | `josie` |
| Tags | `powershell, ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `309696d67ab439892f8063b10c4dc4ce` |
| SHA-1 | `c628332b8df1ee1b668d2f0c050b8e4bebc9d1ae` |
| SHA-256 | `ec1e985b75bea1307e55a60d3e2fec2dc18bd971fb64ce6eb6312aafacf82522` |
| SHA3-384 | `c54c994075d56686cc4d50b2857610ff56093b7f244484829786671277636bf4ed8c140d5198d8167bebb30a1409f513` |
| TLSH | `T17A12D606E32416BBC5961B6429F727A955BB32AD80762480B6FCC303FD9A36B472F430` |
| SSDEEP | `192:nVHPxl8g5sZioOqCAE75as4ao4l7eeWARHARRgqm9ty1dO4S4C7h4S4s/bekcngx:VHPsSPOOoEdRHLthHE38` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_ec1e985b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec1e985b75bea1307e55a60d3e2fec2dc18bd971fb64ce6eb6312aafacf82522"
    family = "unknown"
    file_name = "windows-x64-package-suite.ps1"
    file_type = "ps1"
    first_seen = "2026-12-02 18:55:41"
  condition:
    hash.sha256(0, filesize) == "ec1e985b75bea1307e55a60d3e2fec2dc18bd971fb64ce6eb6312aafacf82522"
}
```

### Sample 29: `d0d89d7625e87cd7`

| Field | Value |
|---|---|
| SHA-256 | `d0d89d7625e87cd7b850bf500c8f960f13ca738cf03f477e0b0841e3190bbffe` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:55:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `002f7efc49485a3337ac92ac7881b217` |
| SHA-1 | `82384dfa6c19d21af98361966105bc602866a553` |
| SHA-256 | `d0d89d7625e87cd7b850bf500c8f960f13ca738cf03f477e0b0841e3190bbffe` |
| SHA3-384 | `79efd956c74c0943bbb98fef9512cdd8deb400a888a8569db3e8921d6e2272d249ca4a62f4ebf19fb646402d20cd58ca` |
| TLSH | `T138556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS4:SDjxB4m5n8XlaPWi+d+a4TjxQP4G` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_029_d0d89d76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0d89d7625e87cd7b850bf500c8f960f13ca738cf03f477e0b0841e3190bbffe"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:55:07"
  condition:
    hash.sha256(0, filesize) == "d0d89d7625e87cd7b850bf500c8f960f13ca738cf03f477e0b0841e3190bbffe"
}
```

### Sample 30: `5be9a3a87ec1c1a8`

| Field | Value |
|---|---|
| SHA-256 | `5be9a3a87ec1c1a8880cc4f3db5cfc7e07da27290d263830706bdc9bc2d3ae8b` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-12-02 18:55:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4eafeb31421d2e8deed0895697c0d593` |
| SHA-1 | `c5235e1d96d24e2664035826d07a44991db0d22a` |
| SHA-256 | `5be9a3a87ec1c1a8880cc4f3db5cfc7e07da27290d263830706bdc9bc2d3ae8b` |
| SHA3-384 | `1376923c0be4063f5965ba89a52938a33acd31bdf41f98d8aa132890a04f8f7f0df64a4c530f8afff7bff7b92126ab00` |
| TLSH | `T16594935A6BB19EB7DC5ECD3305E40625108C909A52E92F5FFAB0CD88F74B80E49E3D94` |
| SSDEEP | `3072:f+OlX2OKbwDSYhyAZJtgsr5valLcIIjrDtH/VVZrXfDykbNn5H7XXHYrUvK:Tt4wDyAv+fIPDZ/5Xff5HLd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_5be9a3a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5be9a3a87ec1c1a8880cc4f3db5cfc7e07da27290d263830706bdc9bc2d3ae8b"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-02 18:55:05"
  condition:
    hash.sha256(0, filesize) == "5be9a3a87ec1c1a8880cc4f3db5cfc7e07da27290d263830706bdc9bc2d3ae8b"
}
```

### Sample 31: `465679e6681b6a71`

| Field | Value |
|---|---|
| SHA-256 | `465679e6681b6a710da93b28792c11dc434908449ea5da99e519680accee8ec8` |
| Family label | `unknown` |
| File name | `RuneWild.jar` |
| File type | `jar` |
| First seen | `2026-12-02 18:54:53` |
| Reporter | `rc4` |
| Tags | `clipper, jar, java, runelure, signed, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6193a980d73c45dc54d2b0ea7fff3a7` |
| SHA-1 | `42510baf7227a9192b6432a8c64864acd1c405a0` |
| SHA-256 | `465679e6681b6a710da93b28792c11dc434908449ea5da99e519680accee8ec8` |
| SHA3-384 | `3d7ba72b6b006ba9cb9855344ae7d5e8990f82c91a36f4d31e5ec9ea42af02decef349a7e0f11689fa30b5cd00381330` |
| TLSH | `T1B8072323BFDEC929DA6755B391D38182647F65A4AC0B807E03985DC6CA20C4B1753FFA` |
| SSDEEP | `393216:G6CIPaHOUlJfCS8/EJ6pGBw1i8nJ0Hp+tR/qPyHJf3CADsoA:nCI6OUlJfyEopGa1nJgeR5HJvjjA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_465679e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "465679e6681b6a710da93b28792c11dc434908449ea5da99e519680accee8ec8"
    family = "unknown"
    file_name = "RuneWild.jar"
    file_type = "jar"
    first_seen = "2026-12-02 18:54:53"
  condition:
    hash.sha256(0, filesize) == "465679e6681b6a710da93b28792c11dc434908449ea5da99e519680accee8ec8"
}
```

### Sample 32: `e245a7be35e4d8ba`

| Field | Value |
|---|---|
| SHA-256 | `e245a7be35e4d8ba2a5efacc3c4afbcf33b89b68284578cd353ba0e0d3867a23` |
| Family label | `Hajime` |
| File name | `.i` |
| File type | `elf` |
| First seen | `2026-12-02 18:54:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `70278d9bb88bba7cd2317ad04a738880` |
| SHA-1 | `769fe183fb1633c2f34a621c06eed12ec8863e45` |
| SHA-256 | `e245a7be35e4d8ba2a5efacc3c4afbcf33b89b68284578cd353ba0e0d3867a23` |
| SHA3-384 | `a7f3c427dc9c72ce4fa7c67d9d8261e83ab99d82e83fdd5b176923c844632b0c2253d7b7672a9589d18a8272556620d7` |
| TLSH | `T1F253020223AA29B596714AF1E7FDBB8CEA493D588FF26C256C113D6CF97235D1CC4908` |
| SSDEEP | `1536:yYI0ARqw1qAEW67UIWi7M8gmfmJo0WgswnD6Efyq8PxE:yYI0ARqw1qAEv7UIFM8oJorFquyjV` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_032_e245a7be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e245a7be35e4d8ba2a5efacc3c4afbcf33b89b68284578cd353ba0e0d3867a23"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-02 18:54:06"
  condition:
    hash.sha256(0, filesize) == "e245a7be35e4d8ba2a5efacc3c4afbcf33b89b68284578cd353ba0e0d3867a23"
}
```

### Sample 33: `bc06832be43cfc82`

| Field | Value |
|---|---|
| SHA-256 | `bc06832be43cfc829dc5053f539a054e6b25937e8b27b72a58fd8dfe599f9aa3` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-02 18:54:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4dec6f08fc882c6281f6fd97d626654f` |
| SHA-1 | `d3911f0483a2f2a37807de6a5ef000df49ac28dc` |
| SHA-256 | `bc06832be43cfc829dc5053f539a054e6b25937e8b27b72a58fd8dfe599f9aa3` |
| SHA3-384 | `ca7a4c22a1bd06155c75ca83cfa671d407dbeeec93346b14e2c6dfa8c8738109abb77d9c3783c3e1a2749a2b01f1e1d4` |
| TLSH | `T10954C91A3E21DFBFF168873047B38A3092D9769626E19756F25CD71C1F2028E641F7A8` |
| TELFHASH | `t1b2813049943c09d9ef232c2968ac6bf35857e52632e6bb19ff16dec0144e429f148d1f` |
| SSDEEP | `6144:uYwJu9Uwaisd3rfIji9rgPhx+bn5GS+UvcHgC/BYjjUW7gLQA:owaisVrfEDUvcHgC/BYjjUW7gLQA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_bc06832b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bc06832be43cfc829dc5053f539a054e6b25937e8b27b72a58fd8dfe599f9aa3"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-02 18:54:04"
  condition:
    hash.sha256(0, filesize) == "bc06832be43cfc829dc5053f539a054e6b25937e8b27b72a58fd8dfe599f9aa3"
}
```

### Sample 34: `0d05d24c8b92f44e`

| Field | Value |
|---|---|
| SHA-256 | `0d05d24c8b92f44ebbdd73b5f433dbcbe95013a0f4463b56c6fd7d4886db4875` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:51:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dd7892ec0824f8f8ba8002b53537dd1` |
| SHA-1 | `3558416790f5f73e71bb89614bf99ab5fe63b587` |
| SHA-256 | `0d05d24c8b92f44ebbdd73b5f433dbcbe95013a0f4463b56c6fd7d4886db4875` |
| SHA3-384 | `eac51704a1418baf2b24bc1dcb02abc8b2139bdfff4944b1d3a63ba6351620990764a2e9b2fd3aa10b2396182cdc2668` |
| TLSH | `T161556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSz:SDjxB4m5n8XlaPWi+d+a4TjxQP4t` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_034_0d05d24c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d05d24c8b92f44ebbdd73b5f433dbcbe95013a0f4463b56c6fd7d4886db4875"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:51:04"
  condition:
    hash.sha256(0, filesize) == "0d05d24c8b92f44ebbdd73b5f433dbcbe95013a0f4463b56c6fd7d4886db4875"
}
```

### Sample 35: `489bd801758e0918`

| Field | Value |
|---|---|
| SHA-256 | `489bd801758e0918eda50c9434c2f01914d2809122c9ea7c47d7c45e2d21c8da` |
| Family label | `Mirai` |
| File name | `i586` |
| File type | `elf` |
| First seen | `2026-12-02 18:50:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9d8cdede026aec81e3a9901e6204d98` |
| SHA-1 | `7c522d25065ba4261ae034af7a5579ebc1b0f1f1` |
| SHA-256 | `489bd801758e0918eda50c9434c2f01914d2809122c9ea7c47d7c45e2d21c8da` |
| SHA3-384 | `d3f5a936aa341e9f571b13566f503529830b00098230419f51de8023120d4fd4f599fd29a071bb7d9d5a2e2b714d1ebb` |
| TLSH | `T1F5143942A642CAB7D4930BB512B787610633E83A1B2FDB45F32DBDB45E551C9F60A32C` |
| TELFHASH | `t1fc814148943c09ddaf232c2968ac6bf35957e52a32e6bb19ff16cec0144e428f548d1f` |
| SSDEEP | `3072:2YRizvWMltSFd4nzZTX1IfhHj+jB+ZA5ywP5jLy//OEK0lI4XH/:HiTWFwZTFI5+l+ZAgwP5jLy//OEK0lIw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_035_489bd801
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "489bd801758e0918eda50c9434c2f01914d2809122c9ea7c47d7c45e2d21c8da"
    family = "Mirai"
    file_name = "i586"
    file_type = "elf"
    first_seen = "2026-12-02 18:50:07"
  condition:
    hash.sha256(0, filesize) == "489bd801758e0918eda50c9434c2f01914d2809122c9ea7c47d7c45e2d21c8da"
}
```

### Sample 36: `bed1654b0d0c7ed4`

| Field | Value |
|---|---|
| SHA-256 | `bed1654b0d0c7ed4ae08d29319511322da0ffbee5219865e0ec8c701a7d1e997` |
| Family label | `Mirai` |
| File name | `armv5l` |
| File type | `elf` |
| First seen | `2026-12-02 18:50:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `009da06e3055bdec27774bebf05150f8` |
| SHA-1 | `6bb11225ef069383931273154a66d0b659dc92ee` |
| SHA-256 | `bed1654b0d0c7ed4ae08d29319511322da0ffbee5219865e0ec8c701a7d1e997` |
| SHA3-384 | `ca275f281e911e858c8b1ee7a46db82dadbfc4f778f011096303f9a20d5f1ef76d1fbedd0a194a49065fdc4b287c4b6c` |
| TLSH | `T126241B01B9114F53C5C71BBBBBDF82953736672897EB3302EA287EB42F4668D1E29111` |
| TELFHASH | `t1b2813049943c09d9ef232c2968ac6bf35857e52632e6bb19ff16dec0144e429f148d1f` |
| SSDEEP | `6144:VT874Z9f6Q4xsumTmqhUSuDJ/qvTuXj8jo+AiPyVBO5m1:VTg4yQ49/qZuDeTuXj8jo+AiPyVBO5m1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_036_bed1654b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bed1654b0d0c7ed4ae08d29319511322da0ffbee5219865e0ec8c701a7d1e997"
    family = "Mirai"
    file_name = "armv5l"
    file_type = "elf"
    first_seen = "2026-12-02 18:50:04"
  condition:
    hash.sha256(0, filesize) == "bed1654b0d0c7ed4ae08d29319511322da0ffbee5219865e0ec8c701a7d1e997"
}
```

### Sample 37: `e0d1e388f20270ad`

| Field | Value |
|---|---|
| SHA-256 | `e0d1e388f20270ad09c9e41511571df26f75c457f07e0cc88b05b748cf17ec15` |
| Family label | `Mirai` |
| File name | `i686` |
| File type | `elf` |
| First seen | `2026-12-02 18:48:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `05735d95f19dd4f244928c8b825c1803` |
| SHA-1 | `0c4412f195ce8893d8468eee2aca5dcf37c0b344` |
| SHA-256 | `e0d1e388f20270ad09c9e41511571df26f75c457f07e0cc88b05b748cf17ec15` |
| SHA3-384 | `9ff88ef5d86a0f2ff2f16eef6217d51922cb6494ef735ef19c4cb06fb38d4ae53716921e79edd6b2d1d97049489ad594` |
| TLSH | `T136145B417A06CAF3C4930FB512A75B364632E8365B2B9A45F72DBDF48E175C9B20932C` |
| TELFHASH | `t1fc814148943c09ddaf232c2968ac6bf35957e52a32e6bb19ff16cec0144e428f548d1f` |
| SSDEEP | `6144:fVgWF8wy5yRBQSfXTq3eWmO5x4n5jLy//OEK0lI4XH/:fVgWF8nK7WeTW4n5jLy//OEK0lI4XH/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_e0d1e388
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0d1e388f20270ad09c9e41511571df26f75c457f07e0cc88b05b748cf17ec15"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-02 18:48:04"
  condition:
    hash.sha256(0, filesize) == "e0d1e388f20270ad09c9e41511571df26f75c457f07e0cc88b05b748cf17ec15"
}
```

### Sample 38: `0e3463fcff3c9185`

| Field | Value |
|---|---|
| SHA-256 | `0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6` |
| Family label | `Mirai` |
| File name | `sh4` |
| File type | `elf` |
| First seen | `2026-12-02 18:42:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa866a79410e922899568c7794d2878a` |
| SHA-1 | `277285bfbb0d46b8303ff744e2ed359eff57d865` |
| SHA-256 | `0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6` |
| SHA3-384 | `343997132b523e757888df4258c5c9dcb185d681d2fbeb2e9820552024d432b46347c4e80abbe15d2cc4df54dafff6f2` |
| TLSH | `T199144A13A8A49F97C1829FF662A38B740B43E8155B471F7BB22AE9F44643DCCB509374` |
| TELFHASH | `t1bb813f49983c09d9af232c2968ac6bf35857e52632e6bb19ff16dec0144e429f148d1f` |
| SSDEEP | `6144:4Z9I68UTwRM0IfDD7FJE/OS1xSmc8bHqO0v/judlUdk/3PoPnlr4eHp:sBwRM0IfP7jE/X1xSmc8bHdyudlUdk/O` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_0e3463fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-02 18:42:03"
  condition:
    hash.sha256(0, filesize) == "0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6"
}
```

### Sample 39: `73f64bfc3fa41951`

| Field | Value |
|---|---|
| SHA-256 | `73f64bfc3fa419511ae6f83369e36b6ea47da161e86a4a5adb5fe06ec71b3c0e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:35:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b092d7a1132126adda5ecbfa87ffc8c9` |
| SHA-1 | `33408ec388a40e58aae7bb75206a67a9cc7a50f9` |
| SHA-256 | `73f64bfc3fa419511ae6f83369e36b6ea47da161e86a4a5adb5fe06ec71b3c0e` |
| SHA3-384 | `cbae88f4b4f30ebbe98f9b27990bd47481f9478537a361bdcad160ba3c76ac27dab2fd872364f3d299af504f9f7050cf` |
| TLSH | `T188556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSQ:SDjxB4m5n8XlaPWi+d+a4TjxQP4C` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_039_73f64bfc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73f64bfc3fa419511ae6f83369e36b6ea47da161e86a4a5adb5fe06ec71b3c0e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:35:05"
  condition:
    hash.sha256(0, filesize) == "73f64bfc3fa419511ae6f83369e36b6ea47da161e86a4a5adb5fe06ec71b3c0e"
}
```

### Sample 40: `68cbe75134d5a563`

| Field | Value |
|---|---|
| SHA-256 | `68cbe75134d5a563aeb092971fe421a83898f3fcf32c7905d0e234e7f9eb3e38` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:34:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e7994ef06d6ac799e46b93eeb839cfb` |
| SHA-1 | `ff57230a43b7b647c7f1fbe02ee45029e579036f` |
| SHA-256 | `68cbe75134d5a563aeb092971fe421a83898f3fcf32c7905d0e234e7f9eb3e38` |
| SHA3-384 | `620ac4560882a03ee9a24b35443f1bd4fb47896004afe74cf4942080e77cd7e6c33d290c9a093f600877ee1b9aaedaa1` |
| TLSH | `T126556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSd:SDjxB4m5n8XlaPWi+d+a4TjxQP4D` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_040_68cbe751
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68cbe75134d5a563aeb092971fe421a83898f3fcf32c7905d0e234e7f9eb3e38"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:34:05"
  condition:
    hash.sha256(0, filesize) == "68cbe75134d5a563aeb092971fe421a83898f3fcf32c7905d0e234e7f9eb3e38"
}
```

### Sample 41: `28d9b48fc45e5750`

| Field | Value |
|---|---|
| SHA-256 | `28d9b48fc45e57504a917ffa9e1089fa37112d298a249634a4500846827f80ca` |
| Family label | `unknown` |
| File name | `macho_28d9b48fc45e.bin` |
| File type | `macho` |
| First seen | `2026-12-02 18:33:12` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `32ac375094414cdeac083feb413197ac` |
| SHA-1 | `6ae090208bc5ac4ffa5ad93ba16648815b72563a` |
| SHA-256 | `28d9b48fc45e57504a917ffa9e1089fa37112d298a249634a4500846827f80ca` |
| SHA3-384 | `e552e2b288987e4424ff84c4fcaeaf4ad9e420c906812eaed32538ebce7873da0253a16f4d26242f7613d25b78aa8413` |
| TLSH | `T1E3562310AFAE962AD7C8513FBC269F1A55E006C09D0CBAF8D6A4C3C71D35B53F5A3612` |
| SSDEEP | `49152:95cw2W5MRrAUQql5IZPHFp8BdWlIPExNrrLE0J8YtzGhhMUxNkSfp3W2i9MRVAyk:k2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_28d9b48f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28d9b48fc45e57504a917ffa9e1089fa37112d298a249634a4500846827f80ca"
    family = "unknown"
    file_name = "macho_28d9b48fc45e.bin"
    file_type = "macho"
    first_seen = "2026-12-02 18:33:12"
  condition:
    hash.sha256(0, filesize) == "28d9b48fc45e57504a917ffa9e1089fa37112d298a249634a4500846827f80ca"
}
```

### Sample 42: `099c2542f5a3836a`

| Field | Value |
|---|---|
| SHA-256 | `099c2542f5a3836abad83a3cc2d010051eb76c92c0045eeed4cfe1e7a12a2db9` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:33:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2054ec200a1fd6010e01fb7f9dfaa5f` |
| SHA-1 | `a1f78e500830ea4c419e93fd93ea2087df2b8846` |
| SHA-256 | `099c2542f5a3836abad83a3cc2d010051eb76c92c0045eeed4cfe1e7a12a2db9` |
| SHA3-384 | `52472e5d226d0b15a0cf8a6e2c25a51e603802f7121ccb293a53b8d43bf6da2df982f9536a2d872c0ac950d74f630b2a` |
| TLSH | `T176556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS7:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_042_099c2542
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "099c2542f5a3836abad83a3cc2d010051eb76c92c0045eeed4cfe1e7a12a2db9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:33:08"
  condition:
    hash.sha256(0, filesize) == "099c2542f5a3836abad83a3cc2d010051eb76c92c0045eeed4cfe1e7a12a2db9"
}
```

### Sample 43: `9d724e6262c66071`

| Field | Value |
|---|---|
| SHA-256 | `9d724e6262c660716ed0e11520975aec5aaf7817c5b79b068dde3da0ef95af92` |
| Family label | `Mirai` |
| File name | `mipsel` |
| File type | `elf` |
| First seen | `2026-12-02 18:33:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2fa166e8bf433c4eb13451fb55cdafa3` |
| SHA-1 | `b664b4517e84edeb3a826ed1a196bdec10a1da7e` |
| SHA-256 | `9d724e6262c660716ed0e11520975aec5aaf7817c5b79b068dde3da0ef95af92` |
| SHA3-384 | `7dd5899fc807571251e7c33db46060250fedef50c523735740f4f6a4531f3c3b94d0c515e84429060c9742b90d2267fc` |
| TLSH | `T1E154E7067B509EF7C89FCE3706F68B1124CDF44721646B2B7638EB1CBA0A94F45939A4` |
| TELFHASH | `t1b2813049943c09d9ef232c2968ac6bf35857e52632e6bb19ff16dec0144e429f148d1f` |
| SSDEEP | `6144:AuAfJfJpwi1JQQ0vdmNolMXd1UUKcHgC/BYjjUW7gLQA:Cf9DZ4xj4duUKcHgC/BYjjUW7gLQA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_9d724e62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d724e6262c660716ed0e11520975aec5aaf7817c5b79b068dde3da0ef95af92"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-02 18:33:06"
  condition:
    hash.sha256(0, filesize) == "9d724e6262c660716ed0e11520975aec5aaf7817c5b79b068dde3da0ef95af92"
}
```

### Sample 44: `70c063381ed94b9b`

| Field | Value |
|---|---|
| SHA-256 | `70c063381ed94b9b0e71aad0e96fa873f4ed8960049b54fcc5abb6539ffa41b5` |
| Family label | `Mirai` |
| File name | `armv6l` |
| File type | `elf` |
| First seen | `2026-12-02 18:33:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `270ff1fa580966cfadbd670f6522bad5` |
| SHA-1 | `a51424896f327731d756e3f5ad6c4eaafdd52734` |
| SHA-256 | `70c063381ed94b9b0e71aad0e96fa873f4ed8960049b54fcc5abb6539ffa41b5` |
| SHA3-384 | `1dd238d89c4044bca62b273280cd635bef71c51bcc0f9290b4ca29eef04ead0a13f26412d084b4f5f2db1be6bda65c06` |
| TLSH | `T1D2342A02A5518B53C1C71B7ABBAF865537336B74D3DB3302AA18BFB42F4669D0E2E111` |
| TELFHASH | `t105813059943c09d9df232c29ac6c6bf35447e52632a6af18ff16ddc0044e429f548d1f` |
| SSDEEP | `6144:J2CZnwFs/Z3D1XiEicraTI//3PbUv8BsCgWc2YA9myjmAF7ZQh6aS6S:J2CZnwaZz1XiuraTInjUv8BBI2Yomyjf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_70c06338
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70c063381ed94b9b0e71aad0e96fa873f4ed8960049b54fcc5abb6539ffa41b5"
    family = "Mirai"
    file_name = "armv6l"
    file_type = "elf"
    first_seen = "2026-12-02 18:33:03"
  condition:
    hash.sha256(0, filesize) == "70c063381ed94b9b0e71aad0e96fa873f4ed8960049b54fcc5abb6539ffa41b5"
}
```

### Sample 45: `e347030291438570`

| Field | Value |
|---|---|
| SHA-256 | `e347030291438570a8e3055ddd858dda6408840347e17a9d03a8592f9ff20a2f` |
| Family label | `Mirai` |
| File name | `armv5l` |
| File type | `elf` |
| First seen | `2026-12-02 18:28:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0e0a6921748945cadbec74977a685a4b` |
| SHA-1 | `1ad0e277d2c653ea47266d5f92b1e77a0d3b4af1` |
| SHA-256 | `e347030291438570a8e3055ddd858dda6408840347e17a9d03a8592f9ff20a2f` |
| SHA3-384 | `09192f631075debd50995a3095aa94c9d8d3b888ac1d92165f77fc8b2e55a989e1a417953b49dbccd36ddc9173f36d0c` |
| TLSH | `T1A964194AFA746768CAF265FAF69402AD725F4FD9D3FA7014CD214FE063C86052A3C216` |
| SSDEEP | `6144:+aYiXpadmlhvv+bXrkaszD3QrzRHosDXxfTAr5/BD6:+aYiXfzH+bXrkasvQrzRHoExTA9Z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_e3470302
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e347030291438570a8e3055ddd858dda6408840347e17a9d03a8592f9ff20a2f"
    family = "Mirai"
    file_name = "armv5l"
    file_type = "elf"
    first_seen = "2026-12-02 18:28:08"
  condition:
    hash.sha256(0, filesize) == "e347030291438570a8e3055ddd858dda6408840347e17a9d03a8592f9ff20a2f"
}
```

### Sample 46: `e297e6f921aa34b7`

| Field | Value |
|---|---|
| SHA-256 | `e297e6f921aa34b703631a294828e088b84bbbe9e6a5c0b8e4024f933b04bd6d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:28:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13589160ddeb26c3c5d847e55ffe8b93` |
| SHA-1 | `b5955b4436f92139c470b8f75a1578a110a062d8` |
| SHA-256 | `e297e6f921aa34b703631a294828e088b84bbbe9e6a5c0b8e4024f933b04bd6d` |
| SHA3-384 | `79e92cd7c6d7ef0bde406da03e3b18c20536724ae2307d2ef9e04e3866d51f453845f3e6a6c054ea01233863de790cd5` |
| TLSH | `T1A6556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSv:SDjxB4m5n8XlaPWi+d+a4TjxQP4F` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_046_e297e6f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e297e6f921aa34b703631a294828e088b84bbbe9e6a5c0b8e4024f933b04bd6d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:28:06"
  condition:
    hash.sha256(0, filesize) == "e297e6f921aa34b703631a294828e088b84bbbe9e6a5c0b8e4024f933b04bd6d"
}
```

### Sample 47: `108f9ffc7f486d72`

| Field | Value |
|---|---|
| SHA-256 | `108f9ffc7f486d721390802e1ec3d1a31b276d033e36cbc44b2d6913fb870348` |
| Family label | `Mirai` |
| File name | `armv4l` |
| File type | `elf` |
| First seen | `2026-12-02 18:28:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5aebff27b80fe11efe0c0870b2e1bc99` |
| SHA-1 | `79bee5c20cc3bb38523c6ee7544a491cf8d48360` |
| SHA-256 | `108f9ffc7f486d721390802e1ec3d1a31b276d033e36cbc44b2d6913fb870348` |
| SHA3-384 | `1dc6f91883e6407714dbd81ae20c5d95d214f3bdfc66e79c1c5b7995a1d7e2a5e15dde97857da15fd930fe1bae5c4e0b` |
| TLSH | `T167340A01B9104F53C5C31BBBB79F429977366728D7EB3302AA19BFB42F4668D1E29211` |
| TELFHASH | `t1b2813049943c09d9ef232c2968ac6bf35857e52632e6bb19ff16dec0144e429f148d1f` |
| SSDEEP | `6144:9rN8GPB3+4nb64SGEJWj9Csb/kcDpRTfXjOWFStFBtoqVe31:pNRPBX64COUsQCRTfXjOWFStFBtoqVel` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_108f9ffc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "108f9ffc7f486d721390802e1ec3d1a31b276d033e36cbc44b2d6913fb870348"
    family = "Mirai"
    file_name = "armv4l"
    file_type = "elf"
    first_seen = "2026-12-02 18:28:03"
  condition:
    hash.sha256(0, filesize) == "108f9ffc7f486d721390802e1ec3d1a31b276d033e36cbc44b2d6913fb870348"
}
```

### Sample 48: `6ad6b5f699ed0c76`

| Field | Value |
|---|---|
| SHA-256 | `6ad6b5f699ed0c76a6f5ac62123e6aed05d224e1796a6a10abd1a8ef151a99a6` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-02 18:24:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2bd95e3afc413669bde1f49003cd83e3` |
| SHA-1 | `46118065dae9cf014da6f8f3f1c188bd0f46e241` |
| SHA-256 | `6ad6b5f699ed0c76a6f5ac62123e6aed05d224e1796a6a10abd1a8ef151a99a6` |
| SHA3-384 | `7ffd655d10c7574d58b7d6b5b63a8902bb468c14bc64bfd40ad8734faf88c06d4e535d256f7bbd141bca7c86ab1d0ada` |
| TLSH | `T1439485AA7A32BF7EE6B8C63007F31BB4C74961C736E1D648E16CC6445E6424C285E7A4` |
| TELFHASH | `t1c741a3180a7817e0a3696c4d05ddef76d6a330da7f136c338f51e86aab69a838d10c0c` |
| SSDEEP | `3072:cS9H7rcXI524KYDSl8MNwNxyyWxFtazjzPIjEK1kv6eVnJdfz7gV9hH9RFJNtJ1L:TaYbgNPutIuV0IYs1ws5HppS2E` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_6ad6b5f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ad6b5f699ed0c76a6f5ac62123e6aed05d224e1796a6a10abd1a8ef151a99a6"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-02 18:24:04"
  condition:
    hash.sha256(0, filesize) == "6ad6b5f699ed0c76a6f5ac62123e6aed05d224e1796a6a10abd1a8ef151a99a6"
}
```

### Sample 49: `e5971a9ff3f3556c`

| Field | Value |
|---|---|
| SHA-256 | `e5971a9ff3f3556c7beee6e5942e2e19a9f43e3619898572b02d6e5dee2a4840` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-02 18:20:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c5da6235e6eb4825671bef5a1488719` |
| SHA-1 | `5b3a9dde494c603188418494d68f3573e0a3a81c` |
| SHA-256 | `e5971a9ff3f3556c7beee6e5942e2e19a9f43e3619898572b02d6e5dee2a4840` |
| SHA3-384 | `18bd00b2251ad2d80200cd22e6a71e48f3ce017e153d3bae6c5f21b3ee5da32ed618a0e398fab616fe93a0779dd2959d` |
| TLSH | `T1CD343B83F905DEB7F40AE77204D307357231FB6249531A36B21B797AAA3A3C4246AF45` |
| TELFHASH | `t1ba813049983c09d9af232c29686c6bf35857e52632e6bf19ff16ddc0144e429f148d1f` |
| SSDEEP | `6144:2Yq4yy3+q0cLZ4+BCrLXR2Ye42VYkJXjdj/3EdPtzr41H1:2i14r2YedVXJXjdj/3EdPtzr41H1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_e5971a9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e5971a9ff3f3556c7beee6e5942e2e19a9f43e3619898572b02d6e5dee2a4840"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-02 18:20:07"
  condition:
    hash.sha256(0, filesize) == "e5971a9ff3f3556c7beee6e5942e2e19a9f43e3619898572b02d6e5dee2a4840"
}
```

### Sample 50: `9e1bdcb613dd1c8c`

| Field | Value |
|---|---|
| SHA-256 | `9e1bdcb613dd1c8cf22b27bdd765454b02464844c7c0289b1150c6c164452308` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-02 18:20:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34f271295a133646c312abfbff47423d` |
| SHA-1 | `7b5cd1a7b3d669e0327a20b4751fcdf063de632a` |
| SHA-256 | `9e1bdcb613dd1c8cf22b27bdd765454b02464844c7c0289b1150c6c164452308` |
| SHA3-384 | `ace2dc21382f07e0839677f8ebbf8fdd8516bf303d25fb50900f373cdff2503d3575264568d5e42c9d6aac31a6b508eb` |
| TLSH | `T11264291772F6A6B7CCD6C07666E647B89C21F4BB0276B04DE3916F98EE18440B92C353` |
| TELFHASH | `t1ce81e0301da13959a2ebc642734fdb1afc390408cada75e9ef9379e9ed075844d71422` |
| SSDEEP | `3072:CRLp/yDgPg9xeCFPQzcU7i1cGGFqTrpnFaUF0muFCT1b17IeSb/RHLjv+Oc6tRdq:XZx8FfYR0eSFWY7n5xgPOo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_9e1bdcb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e1bdcb613dd1c8cf22b27bdd765454b02464844c7c0289b1150c6c164452308"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-02 18:20:04"
  condition:
    hash.sha256(0, filesize) == "9e1bdcb613dd1c8cf22b27bdd765454b02464844c7c0289b1150c6c164452308"
}
```

### Sample 51: `6e6c00bb12689392`

| Field | Value |
|---|---|
| SHA-256 | `6e6c00bb12689392a94ff31016aef6e7c4dcb6d4b62a504bd0c33318b8f98686` |
| Family label | `Mirai` |
| File name | `arm` |
| File type | `elf` |
| First seen | `2026-12-02 18:17:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d9c531a523504daa6e82ef6c46d389c` |
| SHA-1 | `dbabea500ede364567fb46f918eba1958a1b4efa` |
| SHA-256 | `6e6c00bb12689392a94ff31016aef6e7c4dcb6d4b62a504bd0c33318b8f98686` |
| SHA3-384 | `529b6da15c0705d856d73662e760c18b8c0c6d4627d968935628fdaf82b514257c53bbceb19e4186ce8ba2457b3d5c2e` |
| TLSH | `T10E342B05EA418F53C0D32BBAF79F424573339B64E7EB730695186BB43B8679A4F26102` |
| TELFHASH | `t17d41414a547c4a1a5b623c38de6c6bf2100b8b22b3637f31ff15c9c4641e042e858c7b` |
| SSDEEP | `6144:CD1j90/V/EQ/rEb0W7ah3QoYaCLHkainYN7MfWaaV/OQlZeK6mmNo1F+K+:E1j90/xEmAb0W7ah7YaCTinYN7pai/+z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_6e6c00bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e6c00bb12689392a94ff31016aef6e7c4dcb6d4b62a504bd0c33318b8f98686"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-02 18:17:04"
  condition:
    hash.sha256(0, filesize) == "6e6c00bb12689392a94ff31016aef6e7c4dcb6d4b62a504bd0c33318b8f98686"
}
```

### Sample 52: `3296626b26e10ddb`

| Field | Value |
|---|---|
| SHA-256 | `3296626b26e10ddb0ad49baafdc0763233f229cd0640ab4dc9b8eac0f70bace0` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:15:08` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8d1513d2c70022491386b8910d4321e` |
| SHA-1 | `8a9fc830435bd5ee43be896bbbc420c2f36fb91a` |
| SHA-256 | `3296626b26e10ddb0ad49baafdc0763233f229cd0640ab4dc9b8eac0f70bace0` |
| SHA3-384 | `c87e371e993fe0cc18dcf10d512ddff2e6f3fcac5b81e1e052511fa8a4e8b8903eae53f488565adaa3a99129772cc4d3` |
| TLSH | `T1E7556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSe:SDjxB4m5n8XlaPWi+d+a4TjxQP4k` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_052_3296626b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3296626b26e10ddb0ad49baafdc0763233f229cd0640ab4dc9b8eac0f70bace0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:15:08"
  condition:
    hash.sha256(0, filesize) == "3296626b26e10ddb0ad49baafdc0763233f229cd0640ab4dc9b8eac0f70bace0"
}
```

### Sample 53: `cbdf85023662832e`

| Field | Value |
|---|---|
| SHA-256 | `cbdf85023662832ea925fe431819e91c45126db90f3684573133ccf6eed8d670` |
| Family label | `Mirai` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-02 18:15:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c46dab700fa0e0ac87f666d03c2a958` |
| SHA-1 | `19cab721e53e29ad0b69d6c941f40a1f9acbd1ee` |
| SHA-256 | `cbdf85023662832ea925fe431819e91c45126db90f3684573133ccf6eed8d670` |
| SHA3-384 | `6ca2333af49e326b6ff1b2a8ad6e295b8222f9e96903c9a1e774346e5b67a6d741e966a45f52fe06f9a3509598b1167f` |
| TLSH | `T172343A0379D08DFBC4C6CAB41BDB91258923F8291B27630BB794FDA52F4DE986E0D614` |
| TELFHASH | `t1c7814048943c09d9af232c2968ac6bf35957e52a32e6bb19ff16cec0144e429f148d1f` |
| SSDEEP | `6144:l4FR4WGEV4XccOmuAja6g5j0Ja4bGKQzI4GHm:mFOWDVVc7a6g5j0Ja4bGKQzI4GHm` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_cbdf8502
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbdf85023662832ea925fe431819e91c45126db90f3684573133ccf6eed8d670"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-02 18:15:05"
  condition:
    hash.sha256(0, filesize) == "cbdf85023662832ea925fe431819e91c45126db90f3684573133ccf6eed8d670"
}
```

### Sample 54: `401ce39314624a52`

| Field | Value |
|---|---|
| SHA-256 | `401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5` |
| Family label | `Mirai` |
| File name | `spider.x86_64` |
| File type | `elf` |
| First seen | `2026-12-02 18:14:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9066896ae749cb9945087d16a54b2136` |
| SHA-1 | `3079c0f2c574a54e0d04608371e8138cdb383b4f` |
| SHA-256 | `401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5` |
| SHA3-384 | `370d4f6529e8fdfcab11456936b4ac4584852771c307230b957df830dee4680ac0f3047723b016eab12f9fed6f38940d` |
| TLSH | `T1E3E47D03FDC140FEC4D6C1B44BCFA2369AA2F45E2138B24F27D1AE962E59EA0671D751` |
| TELFHASH | `t1513275301c72b86536d385107347eaac6d3619198af835e13e6368e9edde6c48cb3c63` |
| SSDEEP | `12288:/hNNBIh2ffCrAj7mGMfulRPD1VzXYz+51XIYbwit8:/hN/jWAjOmvPD3cK5Xbwi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_401ce393
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5"
    family = "Mirai"
    file_name = "spider.x86_64"
    file_type = "elf"
    first_seen = "2026-12-02 18:14:07"
  condition:
    hash.sha256(0, filesize) == "401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5"
}
```

### Sample 55: `6396e7cf375c5b6c`

| Field | Value |
|---|---|
| SHA-256 | `6396e7cf375c5b6caac3afd9bdd067f8593fd90d4da3a6ba940d247d76f9ddba` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-02 18:14:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8f500c6f39154553273528d6b18f26f3` |
| SHA-1 | `50ed7229eac8bee1ac11a2e568151a6612842f88` |
| SHA-256 | `6396e7cf375c5b6caac3afd9bdd067f8593fd90d4da3a6ba940d247d76f9ddba` |
| SHA3-384 | `5c7b977b007d863b7382112b298cb82338efe551da112f4792a2b8f39e5aa6ded86eb7caad1e6c40d3dfa78a81c3ad35` |
| TLSH | `T185556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS8:SDjxB4m5n8XlaPWi+d+a4TjxQP4y` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_055_6396e7cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6396e7cf375c5b6caac3afd9bdd067f8593fd90d4da3a6ba940d247d76f9ddba"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:14:05"
  condition:
    hash.sha256(0, filesize) == "6396e7cf375c5b6caac3afd9bdd067f8593fd90d4da3a6ba940d247d76f9ddba"
}
```

### Sample 56: `ecfabf073600261f`

| Field | Value |
|---|---|
| SHA-256 | `ecfabf073600261fa89f3a58b2d8827d2b6b9128e4cdab79262611e7f34f2c35` |
| Family label | `Mirai` |
| File name | `armv7l` |
| File type | `elf` |
| First seen | `2026-12-02 18:12:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `605d07e4120cbade95cad7456e44cee4` |
| SHA-1 | `02822fff54e1df233ab40feb7185661d38075967` |
| SHA-256 | `ecfabf073600261fa89f3a58b2d8827d2b6b9128e4cdab79262611e7f34f2c35` |
| SHA3-384 | `d9599263caeb4b852c907c1979e23eedf2e7570f8ab02390444508cd73048fba5bef8d4903ebf5175eb04079540a8254` |
| TLSH | `T1F8641949F9756768CAF661BAF68403AD325F8FD9D3FA7018CD214FE063C86052A3D216` |
| SSDEEP | `6144:keFZf2nCQax9X+ar/shaUD0TEXvND0lrX8rT0/5/ljT6:keFZjQup+ar/shaUYEXvND0dwT0RN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_ecfabf07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ecfabf073600261fa89f3a58b2d8827d2b6b9128e4cdab79262611e7f34f2c35"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-12-02 18:12:05"
  condition:
    hash.sha256(0, filesize) == "ecfabf073600261fa89f3a58b2d8827d2b6b9128e4cdab79262611e7f34f2c35"
}
```

### Sample 57: `1346daa93805e216`

| Field | Value |
|---|---|
| SHA-256 | `1346daa93805e21601362ec7a2853c609f8b10c15c9a4164220cc4c6b9a33b42` |
| Family label | `Mirai` |
| File name | `i686` |
| File type | `elf` |
| First seen | `2026-12-02 18:11:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `66e477309154c5d50d2d80717eba9ec6` |
| SHA-1 | `ece3fc1e1060f437d3a8b23b2146f1bb2a6d5ddb` |
| SHA-256 | `1346daa93805e21601362ec7a2853c609f8b10c15c9a4164220cc4c6b9a33b42` |
| SHA3-384 | `764931d4b7153a2247ea944314b972a2c642d3fa060ad082edc38a6f450e116cfabbf515fed518364036e411fdc2a8ac` |
| TLSH | `T1EC442A4AB3B7E7F1DD9648B52163AFBE4A20E477857BEC4CE7551C80EA04480762C7A3` |
| TELFHASH | `t169a114b62eaa17ec73e0d905c79a2b11ee49d177295034bd06b71bc822f3f527261835` |
| SSDEEP | `3072:g1qnP0MnUIFNy/ZruGWtNvVKruDYGepavI5cIAy72NvFfXCUKzDGz9hSZH5TzOlj:y2JQMGU9Kr37qtfCUK75vOp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_1346daa9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1346daa93805e21601362ec7a2853c609f8b10c15c9a4164220cc4c6b9a33b42"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-02 18:11:04"
  condition:
    hash.sha256(0, filesize) == "1346daa93805e21601362ec7a2853c609f8b10c15c9a4164220cc4c6b9a33b42"
}
```

### Sample 58: `8f5dd8ce9a4be48b`

| Field | Value |
|---|---|
| SHA-256 | `8f5dd8ce9a4be48b9186963229cc9594d4ddf79a9b80161aac6d58bf774f47c2` |
| Family label | `unknown` |
| File name | `zipped_icons.cab` |
| File type | `cab` |
| First seen | `2026-12-02 18:10:11` |
| Reporter | `smica83` |
| Tags | `cab, Protopterus` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `28e8368510a905ce27ef0d3b60e9a49a` |
| SHA-1 | `08440a6428b42d302909bb85376a27f85c02b4dd` |
| SHA-256 | `8f5dd8ce9a4be48b9186963229cc9594d4ddf79a9b80161aac6d58bf774f47c2` |
| SHA3-384 | `2ec508f6d9b947e923343f67e406eeaea77be581dcfae733052c5e6ec4b2fe86009fea74e3708d069ed9c1b7f3dbf991` |
| TLSH | `T1F8030263CC563B30A3ABEF6538555E66007D926EA04E54F188C49561402BFDFD8F23E4` |
| SSDEEP | `768:LB7XnPPJ2pvw21w3NzvPmqXhYCNEABymiv5RuhWyZ9VZWHEoKLYQ:lnnJ2y2edz3Jjiv5oWyLVZ8hNQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `cab`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_8f5dd8ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f5dd8ce9a4be48b9186963229cc9594d4ddf79a9b80161aac6d58bf774f47c2"
    family = "unknown"
    file_name = "zipped_icons.cab"
    file_type = "cab"
    first_seen = "2026-12-02 18:10:11"
  condition:
    hash.sha256(0, filesize) == "8f5dd8ce9a4be48b9186963229cc9594d4ddf79a9b80161aac6d58bf774f47c2"
}
```

### Sample 59: `62f95c6b5070a7d3`

| Field | Value |
|---|---|
| SHA-256 | `62f95c6b5070a7d34054ec4a0e08591ff0d353d58d2f29d86f75a4fce6747fd7` |
| Family label | `unknown` |
| File name | `payload_1.ps1` |
| File type | `ps1` |
| First seen | `2026-12-02 18:08:18` |
| Reporter | `smica83` |
| Tags | `Protopterus, ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `430c1a1861c183dd9e2fd4bd44b76c39` |
| SHA-1 | `1bd40e415f022c12c2d0876e589c6d41025086e8` |
| SHA-256 | `62f95c6b5070a7d34054ec4a0e08591ff0d353d58d2f29d86f75a4fce6747fd7` |
| SHA3-384 | `deb8131e838fd607b0eb8327f26e97d78549ba0f19d9621814152150a163396829bcb56f82cae68bd12b29c273970dab` |
| TLSH | `T15041E609AB4A45088EFB16183A4F5497DB8E14E70E506A70312EFACF2FB9F25C399542` |
| SSDEEP | `48:MlV1P3y0AWUSFZZ3WWKbDpXm91ZL92/z2DXB3kXMl2nallLRVMt1:W3PG/SnZ3Wlo1Z0/qrBiMl2nibM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_62f95c6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62f95c6b5070a7d34054ec4a0e08591ff0d353d58d2f29d86f75a4fce6747fd7"
    family = "unknown"
    file_name = "payload_1.ps1"
    file_type = "ps1"
    first_seen = "2026-12-02 18:08:18"
  condition:
    hash.sha256(0, filesize) == "62f95c6b5070a7d34054ec4a0e08591ff0d353d58d2f29d86f75a4fce6747fd7"
}
```

### Sample 60: `a032704d816630d8`

| Field | Value |
|---|---|
| SHA-256 | `a032704d816630d8f122f648a4d2cd3618ff401993d81eb23849c13a2e32f9cd` |
| Family label | `Mirai` |
| File name | `powerpc` |
| File type | `elf` |
| First seen | `2026-12-02 18:08:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab3d7e9a7074fb935cc643bb7e269f53` |
| SHA-1 | `d4fdc4c3ec9c6ae306dee74d6c13c3ba4cd62daa` |
| SHA-256 | `a032704d816630d8f122f648a4d2cd3618ff401993d81eb23849c13a2e32f9cd` |
| SHA3-384 | `bbf2c04dcb66d09e4e0980e00666b535501806aa529962fcd7933dbd3b2258759094c32bf502237e26299df012a51440` |
| TLSH | `T170245C02731C0E43C1572EF026FB27F183EBE9511AA6A644F61EFE845376AB06549FC6` |
| TELFHASH | `t17e813049983c09d9ef232c2968ac6bf35857e52632e6bb19ff16dec0144e429f148d1f` |
| SSDEEP | `6144:1eTvqmrFm3xCIpNNUUDFAG4mBdXUdj/3EqPtlr4rv1:KHUMAU6F1BdXUdj/3EqPtlr4rv1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_a032704d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a032704d816630d8f122f648a4d2cd3618ff401993d81eb23849c13a2e32f9cd"
    family = "Mirai"
    file_name = "powerpc"
    file_type = "elf"
    first_seen = "2026-12-02 18:08:04"
  condition:
    hash.sha256(0, filesize) == "a032704d816630d8f122f648a4d2cd3618ff401993d81eb23849c13a2e32f9cd"
}
```

### Sample 61: `3e99878c5b0db1c0`

| Field | Value |
|---|---|
| SHA-256 | `3e99878c5b0db1c031a5bafe97986c274e34f207701da934d1a6889d6de6c3ca` |
| Family label | `unknown` |
| File name | `need.exe` |
| File type | `exe` |
| First seen | `2026-12-02 18:05:33` |
| Reporter | `smica83` |
| Tags | `exe, Protopterus` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cfef0d90dd298f946aa109f4f6ae7f1e` |
| SHA-1 | `501a20c26bd4b9522e4ebe8e7a4ad566b71fae33` |
| SHA-256 | `3e99878c5b0db1c031a5bafe97986c274e34f207701da934d1a6889d6de6c3ca` |
| SHA3-384 | `a101a710120aab3fd7ad689c5c4a4608d7a958872ded9db25f5de6032a9a5577968cf1400dfb2f1bc1363a08f30ce21a` |
| IMPHASH | `ec4eb3207eb1dd9c22423311f09d7dab` |
| TLSH | `T140B3C413E20648BCC16A927895DAD63FA270BC791C60BF5E571CBA323F71A605F2D349` |
| SSDEEP | `1536:41MSEkzhFkZzqSC1QVhH43iZ0uzyJ9lns4:rkzhFkklQVKi6GkXs` |
| ICON-DHASH | `36f1dcb49ccc7166` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_3e99878c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e99878c5b0db1c031a5bafe97986c274e34f207701da934d1a6889d6de6c3ca"
    family = "unknown"
    file_name = "need.exe"
    file_type = "exe"
    first_seen = "2026-12-02 18:05:33"
  condition:
    hash.sha256(0, filesize) == "3e99878c5b0db1c031a5bafe97986c274e34f207701da934d1a6889d6de6c3ca"
}
```

### Sample 62: `863281e75bea6b46`

| Field | Value |
|---|---|
| SHA-256 | `863281e75bea6b4651193a796f49d959cea1ab3ac9fe9316afc2045aa74572a6` |
| Family label | `unknown` |
| File name | `defragmentation.exe` |
| File type | `exe` |
| First seen | `2026-12-02 18:05:22` |
| Reporter | `smica83` |
| Tags | `exe, Protopterus` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `53260020896451ae5e6c2a300f24e89d` |
| SHA-1 | `23b8c9789921fe0fb4970946c38b42d1f8820834` |
| SHA-256 | `863281e75bea6b4651193a796f49d959cea1ab3ac9fe9316afc2045aa74572a6` |
| SHA3-384 | `970d38d42661f2f608a5264662ff304bddb80850c2674cf27c8e2af4b28028643292a792e6a05d5667a76ef493d4080a` |
| IMPHASH | `70c0d834237bd6bcdfee06acd12e8264` |
| TLSH | `T166D32212E26220ECC1BAD6395682E13FB9F47D744C24AF198B5DF6327771969AF2D300` |
| SSDEEP | `1536:7YU6HmIuUQiymkonTsYh6tF8FENeXnSHjsO53M38uCk4MOAKMEygIKqO84MOAKMR:Uv/ybW0F8Fd3AsJ38Tg` |
| ICON-DHASH | `36f1dcb49ccc7166` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_863281e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "863281e75bea6b4651193a796f49d959cea1ab3ac9fe9316afc2045aa74572a6"
    family = "unknown"
    file_name = "defragmentation.exe"
    file_type = "exe"
    first_seen = "2026-12-02 18:05:22"
  condition:
    hash.sha256(0, filesize) == "863281e75bea6b4651193a796f49d959cea1ab3ac9fe9316afc2045aa74572a6"
}
```

### Sample 63: `680edd84ea4a29ed`

| Field | Value |
|---|---|
| SHA-256 | `680edd84ea4a29ed582ca28017ec0cb66253efc8e0863d52f4de44fe0aafee09` |
| Family label | `unknown` |
| File name | `680edd84ea4a29ed.bat` |
| File type | `bat` |
| First seen | `2026-12-02 17:25:43` |
| Reporter | `Tuxxin` |
| Tags | `bat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1c942571a235d88071f53736b9cdcf0` |
| SHA-1 | `7a670a217154ecb629f930f52f1368482959a327` |
| SHA-256 | `680edd84ea4a29ed582ca28017ec0cb66253efc8e0863d52f4de44fe0aafee09` |
| SHA3-384 | `9344a876d283db4bfefcd41abf75d5ba2dfb1f70480d9fc15794f0132a68f0579e9a95cd24f58933e31c117971dad8f8` |
| TLSH | `T143E10BAE52532265DD290738EDC838567F1C20AC256216C4BB3D3BFE2A3446695B90FD` |
| SSDEEP | `96:KAKpt18VvS4kGppsucO/Q4/K4lWuRcAvDnTJHK3UqlueTV/i/CDSUXP7B8wpvTPp:ZRZPsLO/Q4xlWoLDnI3dvZ7SyP/eTan` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `bat`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_680edd84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "680edd84ea4a29ed582ca28017ec0cb66253efc8e0863d52f4de44fe0aafee09"
    family = "unknown"
    file_name = "680edd84ea4a29ed.bat"
    file_type = "bat"
    first_seen = "2026-12-02 17:25:43"
  condition:
    hash.sha256(0, filesize) == "680edd84ea4a29ed582ca28017ec0cb66253efc8e0863d52f4de44fe0aafee09"
}
```

### Sample 64: `8a3cc21a4d37c2b3`

| Field | Value |
|---|---|
| SHA-256 | `8a3cc21a4d37c2b3de10d83a20bba9f88de97b43ad1a4c040ef86b738b158830` |
| Family label | `unknown` |
| File name | `8a3cc21a4d37c2b3.js` |
| File type | `js` |
| First seen | `2026-12-02 17:25:39` |
| Reporter | `Tuxxin` |
| Tags | `js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a75a5358ad627c91a347a29ebfea656f` |
| SHA-1 | `534edb7f2cc5efdb841d05d8073fe4f67391be7e` |
| SHA-256 | `8a3cc21a4d37c2b3de10d83a20bba9f88de97b43ad1a4c040ef86b738b158830` |
| SHA3-384 | `56d1ef536f1f725924aa4b924c1bf6b826b25ceedfa01a411a8ca121c861a849de563de3bdf3cac1820d9fb7932dac99` |
| TLSH | `T11D5283EB59E760349163217D0F6F6505B237C523088AECE07E9C8749BFA052A83B6FD5` |
| SSDEEP | `192:Rp12nq1OQDTTdOHv43gRMaD5C3H5FQZi6Qaal9JWXvlAztPA5LKkoF2MRS2i4twy:oAOtA+I2LMoXXx5zHK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_8a3cc21a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a3cc21a4d37c2b3de10d83a20bba9f88de97b43ad1a4c040ef86b738b158830"
    family = "unknown"
    file_name = "8a3cc21a4d37c2b3.js"
    file_type = "js"
    first_seen = "2026-12-02 17:25:39"
  condition:
    hash.sha256(0, filesize) == "8a3cc21a4d37c2b3de10d83a20bba9f88de97b43ad1a4c040ef86b738b158830"
}
```

### Sample 65: `948ac5ccc5ea6727`

| Field | Value |
|---|---|
| SHA-256 | `948ac5ccc5ea6727b8818c65ef79b428e061905f11387e5c022549c317b59f1a` |
| Family label | `unknown` |
| File name | `client-32faffe2.exe` |
| File type | `exe` |
| First seen | `2026-12-02 16:43:59` |
| Reporter | `josie` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `53f0ea79d92a875a80124dce70eb49d0` |
| SHA-1 | `81279f871fec22acd820743ca752ba2f84745aa8` |
| SHA-256 | `948ac5ccc5ea6727b8818c65ef79b428e061905f11387e5c022549c317b59f1a` |
| SHA3-384 | `68097c4d950f9718e986ee5ed7ad7bab824b296d803b0d894e93d77428accb18cdf4486d84211c0aef2cd72375ed16ba` |
| IMPHASH | `504042df2f9c9491aa349084013cb13d` |
| TLSH | `T111F679801EC1D686E038B92DB38E2BA76843272751DDA7C1B943F79B72104B9DD27DC6` |
| SSDEEP | `196608:CRuoo7pAxqrW+0xaPRDZcdBRvswHZcdBRvswHZcdBRvswHZcdBRvs4:CAoo76gCgwPwPwP4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_948ac5cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "948ac5ccc5ea6727b8818c65ef79b428e061905f11387e5c022549c317b59f1a"
    family = "unknown"
    file_name = "client-32faffe2.exe"
    file_type = "exe"
    first_seen = "2026-12-02 16:43:59"
  condition:
    hash.sha256(0, filesize) == "948ac5ccc5ea6727b8818c65ef79b428e061905f11387e5c022549c317b59f1a"
}
```

### Sample 66: `d4749a79135fd8c8`

| Field | Value |
|---|---|
| SHA-256 | `d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769` |
| Family label | `unknown` |
| File name | `d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:41:05` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e6fab5195f4b8332aaf01b6632574b5` |
| SHA-1 | `9633436fb7e7e6f500c7037b1a036f6256c31741` |
| SHA-256 | `d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769` |
| SHA3-384 | `b8566bdad07244ff1ab0e0f4af610248f0d15a391fe4f0ed86fa34b5fe5873daeccb6f8bec043ac345e4662c7a9c4e35` |
| TLSH | `T1D394170AEAA610F1D1BBD138C963651AFD7138AA4370A7CB67944A5B1F33FE0A53D341` |
| SSDEEP | `6144:piAUhfH3FjEz8G2opLjEE0hp5dma6Hcf:p9UBHK8kkCaR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_d4749a79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769"
    family = "unknown"
    file_name = "d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:41:05"
  condition:
    hash.sha256(0, filesize) == "d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769"
}
```

### Sample 67: `8869d7d39889ff72`

| Field | Value |
|---|---|
| SHA-256 | `8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c` |
| Family label | `unknown` |
| File name | `8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:40:59` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa8d060d66e510efe0aa5202952c1500` |
| SHA-1 | `99fb85716e6f8316c56f5116f182b62e1edd16b2` |
| SHA-256 | `8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c` |
| SHA3-384 | `a3bc6f39037c58eec855d8a89384f4a95518b6d0f50582d430cdd40b7af48a4b742d946a79dff9f2cc70be63550085ca` |
| TLSH | `T178358D46B2B900BCD4A7C178CA575607EBB2740513349BDB56E08A6A7F23FE1267E334` |
| SSDEEP | `12288:kTn+ZZdUBr8B1dAJ+GwMObGQS9P5r1bqlhf+YzU9092mbXat:kTn+ZZ+h01O+JdGb9DshWYzKmbat` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_8869d7d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c"
    family = "unknown"
    file_name = "8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:40:59"
  condition:
    hash.sha256(0, filesize) == "8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c"
}
```

### Sample 68: `e0cd6034e19ca957`

| Field | Value |
|---|---|
| SHA-256 | `e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9` |
| Family label | `unknown` |
| File name | `e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:40:23` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63958652f288703ece0ef07b8f036238` |
| SHA-1 | `d059ccc7c48ad0a52838d69d41d3856727318eb4` |
| SHA-256 | `e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9` |
| SHA3-384 | `5bae4ce675c734e66e512705250b745eb00dfbe21cabc28e63afd42d1beacc5e3f9ad9bbc244897067f1c9fb862548a0` |
| TLSH | `T1540279477AE7C8DAC4158A3407B6A1B0F23A7CA88A7273573749373F5B32E849A71D44` |
| SSDEEP | `96:b9aPW5/JMP/nLFtl/gIR03WmQJWXBjjdYIKqmNy3+Myw2EVG7gF:b9aPaRMPP5tlYl2JC5jdYAuMN2Eq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_e0cd6034
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9"
    family = "unknown"
    file_name = "e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:40:23"
  condition:
    hash.sha256(0, filesize) == "e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9"
}
```

### Sample 69: `42e1ec6c815eb42f`

| Field | Value |
|---|---|
| SHA-256 | `42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6` |
| Family label | `unknown` |
| File name | `42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:40:18` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51bdba3c6c72ab04f19e05f7e707353f` |
| SHA-1 | `698b613fa7d579e3a6ef4b733d63648a96f67171` |
| SHA-256 | `42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6` |
| SHA3-384 | `0afbc02ad091c2d013bfec46903a02cd76792cb6181ace030cd4c62b485f803628e09928ebb9156fa48b2a48457b85dc` |
| TLSH | `T1B0F1BC33F9A3C5D9C8599A309BF725F0FA2D7C998A6432163705376E7B71E448BE4804` |
| TELFHASH | `t12a9004534f5d5055c1504403f43454470ddc4d545700c750d0d1f3140f1d7414c014f7` |
| SSDEEP | `192:bIxPXyfjV7qhVdaRbjq/v0O2N+1+3O2IvEwlj6:8xPXk7qhVdEbjqH0O2Ng+3O2I8wd6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_42e1ec6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6"
    family = "unknown"
    file_name = "42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:40:18"
  condition:
    hash.sha256(0, filesize) == "42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6"
}
```

### Sample 70: `5d88e190c9f3df59`

| Field | Value |
|---|---|
| SHA-256 | `5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806` |
| Family label | `unknown` |
| File name | `5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:39:57` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c898e0978adc238f9c86b4ac40f6b3a3` |
| SHA-1 | `7bf307ae02e6a8f8f1835e03147bac02c95d501f` |
| SHA-256 | `5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806` |
| SHA3-384 | `6bec8d726f1674340730fb452bd47b94dfa1079cf1ace012eea509c6551574656099d65efec1e0c88fe032e149ef9e4a` |
| TLSH | `T1C9916C63F6E3C9E9C418DA3426FB61B1B62A7C598D7273133245331FBB71D848AB5850` |
| SSDEEP | `48:bvl/e7/AlNBT5e7u4WANmF613OagJvOl7A+byK:bvl/eTANBT5ebrNiVIbH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_5d88e190
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806"
    family = "unknown"
    file_name = "5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:57"
  condition:
    hash.sha256(0, filesize) == "5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806"
}
```

### Sample 71: `ba7c78f2aaa39454`

| Field | Value |
|---|---|
| SHA-256 | `ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818` |
| Family label | `unknown` |
| File name | `ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:39:53` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `39727b6071aba562961fca4df1c8915d` |
| SHA-1 | `b0b14eb012bbbd4786b7fb58488b3be857f77a92` |
| SHA-256 | `ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818` |
| SHA3-384 | `4ab145d95b2bad56f227eb9d7c7251f40df476dbaf24fcd4cc629da18c391044fca3887791288553c33c6112a012d039` |
| TLSH | `T18C02DE13B9A3C4DDC8584A344BBB61B1F62E6CAE8E7532093B057B2F6771E4897E5C04` |
| TELFHASH | `t1bda002926c1cf4426e8ae51931249b566ed24c540505c9a011e48ac57b5d3c7ad10d36` |
| SSDEEP | `96:bsn3L/c/c4/O/wB/e/A5AGe7emXcQcqCAV2s1cOJaONmmAZVOII:bs3LE1Gkm4de7emXcQWoaOBAu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_ba7c78f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818"
    family = "unknown"
    file_name = "ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:53"
  condition:
    hash.sha256(0, filesize) == "ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818"
}
```

### Sample 72: `6ef1ab1651d39630`

| Field | Value |
|---|---|
| SHA-256 | `6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4` |
| Family label | `unknown` |
| File name | `6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:39:47` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fbd6b390a37bcada86c4c774213f7985` |
| SHA-1 | `772330f21db1304b811d414fa98eceec13d81a54` |
| SHA-256 | `6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4` |
| SHA3-384 | `40ebf994d7f264e5b61aa1796157934da70bdca1010bfdc4fd8d077d6e8414ed613d9669fdd6201304f7846c6709b0b2` |
| TLSH | `T1D9D1A813B6A2C5D9C415DA3547FB22B0E63E3DB49E37730A2205762F6A72FA48670D41` |
| TELFHASH | `t178a0017787b54817c18624ca001b9e5a01a66426865208464eac522d2c18e2e4673831` |
| SSDEEP | `96:bv+MXsl/3V/e/DOi/+R/r/D/c9lA8uGXtC0wjWIzDqj9CrgPwSeS7:bvVsldG7OiGRD7CNXjwSDjUr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_6ef1ab16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4"
    family = "unknown"
    file_name = "6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:47"
  condition:
    hash.sha256(0, filesize) == "6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4"
}
```

### Sample 73: `63aea3a723f20227`

| Field | Value |
|---|---|
| SHA-256 | `63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e` |
| Family label | `unknown` |
| File name | `63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:39:42` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9129949e959726172892c1e8a8d95a73` |
| SHA-1 | `323100d2561e3c3e390c0bec64ebe8920bd8d2bc` |
| SHA-256 | `63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e` |
| SHA3-384 | `f8705877b1c3e48fa7b6645dd99ebb8d78012c85886431876a5d609377fa37d16f2b5d7bd5201c2401f7214d30915a6b` |
| TLSH | `T17C82000BB553CACFC896C7300BEB6194F77D6CA45A72311673067A5EE631B10CB928A5` |
| TELFHASH | `t1ddc08c630880ac268dc2c80802bc398e5b62ca826808e429ab24131ca8b6b440ac75e3` |
| SSDEEP | `384:E8uKBOokJZtfVgEJGS7Sn8gSnlJayHNcIt9dsU4YinH:E8ul1VrJFtcI3+U4Yi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_63aea3a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e"
    family = "unknown"
    file_name = "63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:42"
  condition:
    hash.sha256(0, filesize) == "63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e"
}
```

### Sample 74: `bb939d4dc06bd097`

| Field | Value |
|---|---|
| SHA-256 | `bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04` |
| Family label | `unknown` |
| File name | `bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:39:37` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de1a91af94a1cd9c2b06cd60c2d13eea` |
| SHA-1 | `14bf65f612cb8ab31f47576d3cf9f844c120be46` |
| SHA-256 | `bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04` |
| SHA3-384 | `75e68f79ffc2c564b266287d55a7254df50d7b540dc438523441aeadee17b45e61a1b2ed20dc9452a9cda715ee65a19c` |
| TLSH | `T17D91BF33FAE7C8D8C458A9305AF765B0B2397CA88D7162123305722EBB72D849BF5910` |
| SSDEEP | `48:bdI1toyH70xXwl/kCe9Pwzj/rQlkmQp2iW14uTvI7hT1jB04Amz:b2n/H706/pe9PwzjTwrQ0FTchTBB0A` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_bb939d4d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04"
    family = "unknown"
    file_name = "bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:37"
  condition:
    hash.sha256(0, filesize) == "bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04"
}
```

### Sample 75: `caefd2edd6464775`

| Field | Value |
|---|---|
| SHA-256 | `caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221` |
| Family label | `unknown` |
| File name | `caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:39:28` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `56604f2ecf89063859246910f0be491a` |
| SHA-1 | `12add1a897f6faed993f21da369fbbbed432da6c` |
| SHA-256 | `caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221` |
| SHA3-384 | `f2bbe4ba2a9effbab69e9b90e114904116adbb835398c6b6aef91c7b75a15d850b628ab79eb86eaf567985b7411e114f` |
| TLSH | `T199F37C2B73A950B7F1768679C9935A56E732741107219B9F03A883352F233E19E3EF21` |
| SSDEEP | `3072:8e4aBU7pMtHviEKr8h5Kec18Onk98VxLgZJLVztrx+UP:f4aGOHvixIh5ri8GTub` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_caefd2ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221"
    family = "unknown"
    file_name = "caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:39:28"
  condition:
    hash.sha256(0, filesize) == "caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221"
}
```

### Sample 76: `080be45f4ad3a9d6`

| Field | Value |
|---|---|
| SHA-256 | `080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3` |
| Family label | `unknown` |
| File name | `080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:39:04` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `65fa37b242726f05a4eb68c4a465821d` |
| SHA-1 | `b930fd70fd94a22974bfb9fd3fc35f850189c526` |
| SHA-256 | `080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3` |
| SHA3-384 | `77fa03e8d062f9b62ddda28a72d5f457c9a31a3352672493b93c42e0621002124482aa6930e11204243233dd5a1281b4` |
| TLSH | `T1C9A4CF9E76E408B9D4778238C4878A0BE3723811076596DF47B4CBB62F23BD46739B91` |
| SSDEEP | `6144:+kP939bMP5vbTqt15OClMPiEjDwW4BtfYctfY8tfYttfYEtfYItfYpkDv:+kV39MBvbT61WRZ4/PrYDvbD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_080be45f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3"
    family = "unknown"
    file_name = "080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:39:04"
  condition:
    hash.sha256(0, filesize) == "080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3"
}
```

### Sample 77: `a764d9cfe3b46304`

| Field | Value |
|---|---|
| SHA-256 | `a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e` |
| Family label | `unknown` |
| File name | `a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:38:26` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5c63407c32739591829b3fa7061d0f02` |
| SHA-1 | `0b63303d144f27b54b025bf86cb1551f219f8299` |
| SHA-256 | `a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e` |
| SHA3-384 | `54e58d2689af21945eaa7e28eda9bb1d7cd62ddaedd6b7a771a534da3266e989f6c7b546ff8190a2a7ae86353ed478d9` |
| TLSH | `T175C30A3AEFB3849DC587B2B47ACA58E17974FD684130A19E135506643B4FA788FBD2C0` |
| SSDEEP | `1536:6KxtDjOG/PD2n5/AMWXHdTgAEqgJZcJP5L5j:TxtDaKPD2n5/AD1QJZcJP5L5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_a764d9cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e"
    family = "unknown"
    file_name = "a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:38:26"
  condition:
    hash.sha256(0, filesize) == "a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e"
}
```

### Sample 78: `255bce0bfce92975`

| Field | Value |
|---|---|
| SHA-256 | `255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246` |
| Family label | `unknown` |
| File name | `255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:38:20` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e9b85160ce0d9367c913608505d512b` |
| SHA-1 | `caa97fb03edc041ca15edbffbaf97d689315a4ff` |
| SHA-256 | `255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246` |
| SHA3-384 | `3007df4db0c5dd4c695654781043b104c8e74275f1487417c776c77d651c3c0faddcba96994eea858aefef87be4224b2` |
| TLSH | `T14B74285ABBA554F5D5BBC03C8993561AFBF174620770E78B13A1421B3F23BA06A3DB01` |
| SSDEEP | `3072:nfB8FfHUXT58fPtFQ/C0ZxZAgufeBHktBw25MEAOygl3Ipp/oqRBkL5RNlQ4DgRf:nfViWxZyfeBHCeyMdx/5mlbDAax5VI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_255bce0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246"
    family = "unknown"
    file_name = "255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:38:20"
  condition:
    hash.sha256(0, filesize) == "255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246"
}
```

### Sample 79: `22f7ae219f7b623d`

| Field | Value |
|---|---|
| SHA-256 | `22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac` |
| Family label | `unknown` |
| File name | `22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:38:15` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d80c57c050756eb3886b50e7f0546d5` |
| SHA-1 | `c15690b0c6c781c1cc5628185e496acc10a42c4a` |
| SHA-256 | `22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac` |
| SHA3-384 | `739ba69b5db1db1049d8fa5cd4b3f6eb4a0eda26e74810d6ee8cd17c79189e3a7389cd60d3bcac91bd3405bb6845ed40` |
| TLSH | `T19FF4192BE2620C8AC3D3D170FE6EDA71A735752C43F7187A32468AD17A039607F69E51` |
| SSDEEP | `6144:k5QPazA7e9Gy1+Mb5rASLl8ekFwwNSxnEJebTJxxnXzP8BxqgWEyehSjURIo2k74:k5QPa4eYXE8e5nDWZNcswDgM3Y` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_22f7ae21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac"
    family = "unknown"
    file_name = "22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:38:15"
  condition:
    hash.sha256(0, filesize) == "22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac"
}
```

### Sample 80: `d4b7b64ce352a64e`

| Field | Value |
|---|---|
| SHA-256 | `d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b` |
| Family label | `unknown` |
| File name | `d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:37:36` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e97a2ef5b5efd00ba97a70767d6b7fc` |
| SHA-1 | `c5f6445544d0afd0d693bcd707df304fc12b8c77` |
| SHA-256 | `d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b` |
| SHA3-384 | `c0236657cb791dbae29bd2b9427b1f878f8a5ef1abd5ba9ac13a7bb84a0c8d84f536b5bceb5fc2954ee5e604ae53725b` |
| TLSH | `T1FBA4CF9D7AE418F9E4778238C4978A0AE3727811076496DF43E4CBB61F23BD46739B90` |
| SSDEEP | `6144:68SKUVd1A5PQT1ZzdOCwJX2VtwRT0GtfYctfY8tfYttfYEtfYItfYGzyf:PSKUb1ePQTPh80U0uPrYDvb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_d4b7b64c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b"
    family = "unknown"
    file_name = "d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:37:36"
  condition:
    hash.sha256(0, filesize) == "d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b"
}
```

### Sample 81: `e3b92439bbffba17`

| Field | Value |
|---|---|
| SHA-256 | `e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac` |
| Family label | `unknown` |
| File name | `e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:37:31` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0fc0feb531f9d50032566cadf3fc1f19` |
| SHA-1 | `fe85de16c03ffe9ea70f521b2e4b2a303de9413c` |
| SHA-256 | `e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac` |
| SHA3-384 | `aa7af5405fac5b10c4ccb904950a3f7ae2a7317f92c5a9a821537ff84c283892a78f02e38611fdb03211fa3294f573b9` |
| TLSH | `T14165021BABA5007DE2ABD538CD536C06DB72FC0A57A0A78F039419AD1F737A0853EB51` |
| SSDEEP | `24576:kIlfCbYfNrDmDyzmWFgMyLYdXr5mnujcMRsIgb8P424uhbYnyPm0LPQxpQllcRhq:kIQbgJzj+K3pRsf8w24KhPm0L4xyMRhq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_e3b92439
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac"
    family = "unknown"
    file_name = "e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:37:31"
  condition:
    hash.sha256(0, filesize) == "e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac"
}
```

### Sample 82: `b2715d0c0cca98e1`

| Field | Value |
|---|---|
| SHA-256 | `b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960` |
| Family label | `unknown` |
| File name | `b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:37:25` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `28d2a864dbc3d2e1fb7a2b434bb4f253` |
| SHA-1 | `11e43a4b3ca4ce99f6bc351e6a92574dec2d17db` |
| SHA-256 | `b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960` |
| SHA3-384 | `5c43d1367b690dec4a8592e63ee64a2dbfd357c83b6b46a296deb06ff2b9f148a5ded011d166cfeb4d61409454a46a9f` |
| TLSH | `T13E558D07F2A220EDC45EC2B587475622BA7174054734ADEF9698CB252F63FD02B7DB28` |
| SSDEEP | `24576:2AyBgX4DDdkMdnerSCs/Bt56frfnyNZOa3GynZA+y7uj7NBm:2AyBccDdkMLCmBt5crft0A+y7s7Dm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_b2715d0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960"
    family = "unknown"
    file_name = "b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:37:25"
  condition:
    hash.sha256(0, filesize) == "b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960"
}
```

### Sample 83: `c17d6593ec912f9b`

| Field | Value |
|---|---|
| SHA-256 | `c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790` |
| Family label | `unknown` |
| File name | `c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:37:11` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dbe0b813b17563b45e3e45ef15a2ccce` |
| SHA-1 | `740bf6a5e6be71debb136855b22c74e06dbb6ce5` |
| SHA-256 | `c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790` |
| SHA3-384 | `7f78e26c52361d9f6c06ed63888f849eb076d75bbce6282cebc93b2014e21b086c3f8f96359fbfbf5a8bb7bb5a6ef168` |
| TLSH | `T172C2CB1BB9A3CACBD44ADA7017EB61A0F2397CB48A3671097302772FE731E50CB95954` |
| TELFHASH | `t1bec012d20cc4ed21dbc448884a6a72bdba65d50774306e2c1501516888e35004d45566` |
| SSDEEP | `384:k8Yykuwks997+7sNEei7Ss/r738eG+lamY9d6LXFSP+1:k8YyQL7Msi+s/nMUaPsLXFWu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_c17d6593
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790"
    family = "unknown"
    file_name = "c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:37:11"
  condition:
    hash.sha256(0, filesize) == "c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790"
}
```

### Sample 84: `a800e13006acc54b`

| Field | Value |
|---|---|
| SHA-256 | `a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220` |
| Family label | `MimiKatz` |
| File name | `a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:36:10` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, MimiKatz, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `de1da3fdb2710689b0b9788511f53122` |
| SHA-1 | `afcc52d8980aff9e5124ea65a6b84d1980b6f6cb` |
| SHA-256 | `a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220` |
| SHA3-384 | `ab7e25cb7c9e723ecfc56e6e507fb825a61d78a3664da69e9629b2b19ecb4cd6ba9b50c482c827ea6b61ecbad9c24d11` |
| TLSH | `T11B842701B7E450B9F1B6AA799EF3D515DBB378D60731C20F1268422B2F73B914A29732` |
| SSDEEP | `6144:iLwBIgLmHQNsGdT7vajrpnlarbUrA7EIEko5oAy6pV:i8BIgLZZ7vaf9larArA7XYoo` |

#### Technical Assessment

- The sample is tracked as `MimiKatz` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_MimiKatz_084_a800e130
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220"
    family = "MimiKatz"
    file_name = "a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:36:10"
  condition:
    hash.sha256(0, filesize) == "a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220"
}
```

### Sample 85: `eeef1b52a5f508eb`

| Field | Value |
|---|---|
| SHA-256 | `eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23` |
| Family label | `unknown` |
| File name | `eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:35:56` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c16b5f48d46036b93c0fee209292134` |
| SHA-1 | `c331eff34a3686cdda7a2ecd9e867d0f746fa262` |
| SHA-256 | `eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23` |
| SHA3-384 | `51c5a3b53e96a72f1db9fe6ec14598fd005028a9292b3d18f4fbaa61546fca53465a64a2506e84749e747f132db494eb` |
| TLSH | `T12DE1CD77B5B7C1D9D0A7A47097D362E0F3287CB08D797216A709352EAB36D44D6F0A02` |
| TELFHASH | `t1e5900203484815ad098ecc4cd02956406213543368f07409441200c50006161519e577` |
| SSDEEP | `96:bpJwB/10Ydx/1s/10Bi/10z/10hRBy/Od81ZzbxylKZZ+FNiLs+Dpw:bpwbdxG2iqzzZxJH+FMLs0a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_eeef1b52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23"
    family = "unknown"
    file_name = "eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:35:56"
  condition:
    hash.sha256(0, filesize) == "eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23"
}
```

### Sample 86: `a9a84ce7b15dd37b`

| Field | Value |
|---|---|
| SHA-256 | `a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b` |
| Family label | `unknown` |
| File name | `a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:35:51` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `485c4cdb563eef48fbffc0a403ce60c8` |
| SHA-1 | `6edabbfdef4ac438765d91c8cc97c1ee976cdf0a` |
| SHA-256 | `a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b` |
| SHA3-384 | `33e5856ea87633ffbf65e5081c3c8f9c98b317a89b6f1f03f16e8d5f3e3fff45a7ad9acb6261c5931144b2f84d53c96f` |
| TLSH | `T191D34C2AFFA384EDC16B82B052D7A5635E70BC584428B31F3B90DBD13F15DA05EAD261` |
| SSDEEP | `768:YRUei9vxisz938r5Ebag80X33E8rRQ4Debxea+vGwXAQJP9oFpq8MNdFIJ9Wh7d9:Bei3Z93YBXaHpQ4DyVLmEFplYdF3Q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_a9a84ce7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b"
    family = "unknown"
    file_name = "a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:51"
  condition:
    hash.sha256(0, filesize) == "a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b"
}
```

### Sample 87: `217c63fb2c29c667`

| Field | Value |
|---|---|
| SHA-256 | `217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c` |
| Family label | `unknown` |
| File name | `217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c.bin` |
| File type | `elf` |
| First seen | `2026-12-02 16:35:23` |
| Reporter | `shmulc` |
| Tags | `elf, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `379f62134ec79d0ef5821e007d355e28` |
| SHA-1 | `18f6733be1d2568af7bfe5074cb6fc903881e72c` |
| SHA-256 | `217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c` |
| SHA3-384 | `85538cdbac5acec63a57e09265ccb2e6180e6522625a950ecc8977bbfd74053040924d302a90697f964786b447f344fb` |
| TLSH | `T16BC19C13BAF3C9DAC4098B3016FF61B4F5396DA49E7632023305772FAB72E448BA4954` |
| TELFHASH | `t175b012331fb7003b4c485f54180cc0094531b62f000d70e32f242fb1083150c0e0f607` |
| SSDEEP | `96:bLVdCT19e8DUdzke/zks2TeGmBaAFM1nA:bLrmVJeQ7Ga0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_217c63fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c"
    family = "unknown"
    file_name = "217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:35:23"
  condition:
    hash.sha256(0, filesize) == "217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c"
}
```

### Sample 88: `fb828499dea878f0`

| Field | Value |
|---|---|
| SHA-256 | `fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d` |
| Family label | `unknown` |
| File name | `fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:35:13` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `451038b9a8f9b67945e48207d8aef3f2` |
| SHA-1 | `af74b8baee6ef8b32971e97b0e916b16601efd97` |
| SHA-256 | `fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d` |
| SHA3-384 | `fd48cd092ad4ec30abf7a413a6bbf9af2b505d5bec789cbb850dffb86e5b3a5b574284eb93851e59658f07a8b0e91e22` |
| IMPHASH | `4295fd3a1d3832f748a10b2194238286` |
| TLSH | `T1F1557D1AAA6A94D5F2BBC07582824F56BD3078A64731A6EF02DD02953F33FE45B3D311` |
| SSDEEP | `24576:vzn36eM7qf+fjju3S+K0IB9IAdCRijNWzJhwWYY17BzSoMFtb4kMlu0a:v9KqkjyK02CUjNW5XMlpMU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_fb828499
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d"
    family = "unknown"
    file_name = "fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:13"
  condition:
    hash.sha256(0, filesize) == "fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d"
}
```

### Sample 89: `fa2c531ccbcf075f`

| Field | Value |
|---|---|
| SHA-256 | `fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b` |
| Family label | `unknown` |
| File name | `fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:35:07` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78e261a19713393f2d99b1c65b848762` |
| SHA-1 | `e5891c08bd8b727d5f76c6e7f68d44d5d5b025ea` |
| SHA-256 | `fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b` |
| SHA3-384 | `c6e95ab3a14cdbcabfb96af1ce7fdc5d50e327b1f2e5d4d8fbd19ab799b8e2faf7264ce206e7e6ecf4da9cadf86b4ec1` |
| IMPHASH | `3ed94d02c61db279bbcdcbc8c0751ff8` |
| TLSH | `T110254BB2FD517477EC34913489A3075BB63BB481836186CB1B98292A6E57BD02F37F84` |
| SSDEEP | `12288:AC7oAppx343wPlItnjji7oLAZuZHYz+5Mph0lhSMXlpmNUJJb:AC7o+36mynX9SupYsyh0lhSMXlwC/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_fa2c531c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b"
    family = "unknown"
    file_name = "fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:07"
  condition:
    hash.sha256(0, filesize) == "fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b"
}
```

### Sample 90: `f8ed55e92a636e44`

| Field | Value |
|---|---|
| SHA-256 | `f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579` |
| Family label | `unknown` |
| File name | `f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:35:01` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `444dbdca2478a7a21e5b5b7037eaec39` |
| SHA-1 | `c0fd96717ba2f00805733d526b66b639143b28a0` |
| SHA-256 | `f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579` |
| SHA3-384 | `acd3372a8befc00490f8d0d400c3ca25fe4e21bb8a1fe47ddbfb86b50e209f267f0755cf558db7c8cd017161161430ff` |
| IMPHASH | `a90ae7d72be7906fe1efabfed790ac9c` |
| TLSH | `T135543A5AF6A520F6D1BBC13CC953150BFBF178924761E78B17904A972F23BA09A3E701` |
| SSDEEP | `3072:VhtrvBkjjUyuiqz3crpj3ktC6Q0zbMvVyvBTKZvR3gBZJv6HpBksLvXTLR01irF1:M3k1QEQExKBsyDoGXz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_f8ed55e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579"
    family = "unknown"
    file_name = "f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:01"
  condition:
    hash.sha256(0, filesize) == "f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579"
}
```

### Sample 91: `f795ffe3da685f25`

| Field | Value |
|---|---|
| SHA-256 | `f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866` |
| Family label | `unknown` |
| File name | `f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:55` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b50002217f37ff49f40816032c817cb` |
| SHA-1 | `15d5a604ced4f94a8a1f7fb5a726c3704442d1ff` |
| SHA-256 | `f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866` |
| SHA3-384 | `08adb9b49f8f9651e9683496610983218f74148a03e2a1b22f6a69f988b5d15bfd9280cdc0ae182acad9b56feca54aab` |
| IMPHASH | `1fcf8175f1ed4adbfac1fb2b2d070f8b` |
| TLSH | `T1D8D58EA2E09152E6F476F035D323AA36F9363C2A4B1107A7D1504E262FA77E87F6C744` |
| SSDEEP | `49152:f+rvQ9XlB0zl5hnemwUCaspeytXP7+bjHft:gwXlBOl7nBwbeytXP78HV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_f795ffe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866"
    family = "unknown"
    file_name = "f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:55"
  condition:
    hash.sha256(0, filesize) == "f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866"
}
```

### Sample 92: `f3825606c03ec3df`

| Field | Value |
|---|---|
| SHA-256 | `f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56` |
| Family label | `unknown` |
| File name | `f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:49` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0267fc19a9bed9c63a65d2814ce01321` |
| SHA-1 | `bdc8471e0d368b2259ac97c1e58720d7aaab91bb` |
| SHA-256 | `f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56` |
| SHA3-384 | `7ab1537781f69d87bf222eeb7f7e258a9c585512f439ea83a3288ab8fe57138097eae7448665e3eba9d251b6d17c7745` |
| IMPHASH | `121d072353c50ae43e765d03b0ec2b2f` |
| TLSH | `T1D9956B17E26654EAD57AE07891535A23BB31BC180B2197EBD250492E5E37FEC7E3C308` |
| SSDEEP | `24576:q6XLzeJse1ry+T1UcoQdlaYxFrsuhuVjNfDvdXRh0lhSMXlw/TUWlpjo:qfJXTmQd9xF+j9GAo4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_092_f3825606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56"
    family = "unknown"
    file_name = "f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:49"
  condition:
    hash.sha256(0, filesize) == "f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56"
}
```

### Sample 93: `f074a21f2057412a`

| Field | Value |
|---|---|
| SHA-256 | `f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb` |
| Family label | `unknown` |
| File name | `f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:43` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d57cece8e5e126183b8bdababba46461` |
| SHA-1 | `1214f10cca86328077d522fd2836945622581fd7` |
| SHA-256 | `f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb` |
| SHA3-384 | `dafa9f368edb2cf0bfc65c2070fb1cc43f5490bc5fd4197b118d4c041faa32f6fe84dc9531c061e05c552485a86c11e1` |
| TLSH | `T1D8556D1AAA5454E4F2BBC07982825F56BD3074AA477156EF01EC03A52F37FE49B3E312` |
| SSDEEP | `24576:bW85x0G1PcO0IASLR6tJLc9g95R+Ta/sQI64t68ScJ1Z4YItb+HhI/LEvP:bW8r0O0DSSu9g95RZUVtJGVsqTEH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_f074a21f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb"
    family = "unknown"
    file_name = "f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:43"
  condition:
    hash.sha256(0, filesize) == "f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb"
}
```

### Sample 94: `ed4c3cad66ebfa30`

| Field | Value |
|---|---|
| SHA-256 | `ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34` |
| Family label | `unknown` |
| File name | `ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:37` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e2b62ad1c8080672d2123db3a74384cd` |
| SHA-1 | `62ff33325125b7f743362d7b40ea3052b232a673` |
| SHA-256 | `ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34` |
| SHA3-384 | `04597c5be34f507939d45fb93736b357803759b454b8c73e2e3405cf3c5e6bbf4c09d71f1083f9962aeb7e53cbe07dac` |
| TLSH | `T102556D1AAA5454E4F2BBC07982825F56BD3074AA477156EF01EC03A52F37FE49B3E312` |
| SSDEEP | `24576:bW85x0G1PcO0IASLR6tJLc9g95R+Ta/sQI64t68ScJ1Z4YItb+HhI/LsgP:bW8r0O0DSSu9g95RZUVtJGVsqTs0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_ed4c3cad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34"
    family = "unknown"
    file_name = "ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:37"
  condition:
    hash.sha256(0, filesize) == "ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34"
}
```

### Sample 95: `ec3016ae4dc82726`

| Field | Value |
|---|---|
| SHA-256 | `ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900` |
| Family label | `unknown` |
| File name | `ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900.bin` |
| File type | `dll` |
| First seen | `2026-12-02 16:34:31` |
| Reporter | `shmulc` |
| Tags | `dll, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09157c2735914656af3fa9d685f4fde1` |
| SHA-1 | `20b24b91fb2bf4b88403e98d2ee8217b5477f285` |
| SHA-256 | `ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900` |
| SHA3-384 | `cc88d879f9bc53f65418dc3e62461dc7ee831c86ed04cfba5a4db1e21687fd0ea271f037f88be2b54858b07e9a7f5e13` |
| IMPHASH | `dae02f32a21e03ce65412f6e56942daa` |
| TLSH | `T19335234DB64435EFCEABC4366B646D70EBB12E3B032E5652C0434598AD4E9CBCF091A7` |
| SSDEEP | `24576:kI5tGXKhXARrNr/JGffs2okyZ2gm/4LRWuEIBIn4W8QAhr/aq:kod1mBxA5oBZPRiIBI4W8QAZC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_095_ec3016ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900"
    family = "unknown"
    file_name = "ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900.bin"
    file_type = "dll"
    first_seen = "2026-12-02 16:34:31"
  condition:
    hash.sha256(0, filesize) == "ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900"
}
```

### Sample 96: `ea8bd3a0653caea2`

| Field | Value |
|---|---|
| SHA-256 | `ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5` |
| Family label | `unknown` |
| File name | `ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:25` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3a8c6c99121135dc299a79aa0bc8748` |
| SHA-1 | `44e9392bb7fa455c819914a521165724ae4e25d2` |
| SHA-256 | `ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5` |
| SHA3-384 | `d265676274aa572ad730fb71e1604221fd2ed7f8e3b272550e047070540793731bf9994488272cd9abfd7ac750cfd726` |
| TLSH | `T1DA556D1AAA5454E4F2BBC07982825F56BD3074AA477156EF01EC03A52F37FE49B3E312` |
| SSDEEP | `24576:bW85x0G1PcO0IASLR6tJLc9g95R+Ta/sQI64t68ScJ1Z4YItb+HhI/LrDP:bW8r0O0DSSu9g95RZUVtJGVsqTr7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_ea8bd3a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5"
    family = "unknown"
    file_name = "ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:25"
  condition:
    hash.sha256(0, filesize) == "ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5"
}
```

### Sample 97: `e982cf8f2970e91f`

| Field | Value |
|---|---|
| SHA-256 | `e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed` |
| Family label | `unknown` |
| File name | `e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:19` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9400ea67444f7ae22f78d6f6eff0be73` |
| SHA-1 | `901774e177003d0c547ffb003ea9b60c9735b133` |
| SHA-256 | `e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed` |
| SHA3-384 | `b1cc4e35dd43689899febe50b3edeb9ff74e217baa92b02e367b0af01c3098d25bb9b1686ba851332a68d37f61d5b570` |
| IMPHASH | `121d072353c50ae43e765d03b0ec2b2f` |
| TLSH | `T173C55A17E26A60E9D539E07891535E23BA61BD180B2197EBD250493A1E76FFC7F3C308` |
| SSDEEP | `24576:C6wNgTiGKIl4ktH7FvrU8cw7mUbCKHp3yOXZmxkh0lhSMXl/zAuf6E:CgiwJtbFvfmUbCKHpUxJPzPb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_e982cf8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed"
    family = "unknown"
    file_name = "e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:19"
  condition:
    hash.sha256(0, filesize) == "e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed"
}
```

### Sample 98: `e9660c25ed6fbdf6`

| Field | Value |
|---|---|
| SHA-256 | `e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a` |
| Family label | `unknown` |
| File name | `e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:13` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3fc2d9b569ac3f5ba8b3c770e00c4576` |
| SHA-1 | `be2c3a312498ec56d7f1a79bbc8e3f7e1a99ae10` |
| SHA-256 | `e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a` |
| SHA3-384 | `4ccd05a1600dc71396f35c685d4527847bdd7b4fc319a80517760de41a9d7ea0849c8deaa9595558e0a37364fed5a871` |
| IMPHASH | `02dd07a1a88f3dce7f43a422b39343a0` |
| TLSH | `T10D556C1AAE5890D5F2BBC07582824B56FD3178A647319AEF42DD02952F33FE49B3E311` |
| SSDEEP | `24576:WLHWJfcDplNA9yFDioaJC5GVIwiSGD1vNApeHJozywIfJW9HQDpW2Fb:WL1V4QDioa5VI+02pIomJfJ2Hm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_e9660c25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a"
    family = "unknown"
    file_name = "e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:13"
  condition:
    hash.sha256(0, filesize) == "e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a"
}
```

### Sample 99: `e8155a11b7e99ee2`

| Field | Value |
|---|---|
| SHA-256 | `e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd` |
| Family label | `unknown` |
| File name | `e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:07` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f3e13bf1f2f79c18ddd0769af0608dea` |
| SHA-1 | `2287237d3e35a68a265ff26ca6f906f52d6dad70` |
| SHA-256 | `e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd` |
| SHA3-384 | `a67f6e90200bd8b4c0006ca9a40002296186cb7c255b754d7f8887985c5be06a68177a7b90d5ef29fc30ea512305343f` |
| IMPHASH | `577b48b9409fd89a2fcc1d6ddc9972b3` |
| TLSH | `T17D65021BA7A004BDD1B7C535CD335946EA727C0907B0A74F639049A65F33FA0AA3E762` |
| SSDEEP | `24576:M6w0ot2ZEWKoth4LSDa9MgI6RRCDVEf/elqcpbq1mg6XONox:M6B1MwaLh9/BjC6nstqY9+No` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_099_e8155a11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd"
    family = "unknown"
    file_name = "e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:07"
  condition:
    hash.sha256(0, filesize) == "e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd"
}
```

### Sample 100: `e7e38c9c82c6913e`

| Field | Value |
|---|---|
| SHA-256 | `e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253` |
| Family label | `unknown` |
| File name | `e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253.bin` |
| File type | `exe` |
| First seen | `2026-12-02 16:34:01` |
| Reporter | `shmulc` |
| Tags | `exe, GitDoor, ShadowCloud` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ee2b66d8dda560392b967cfaf53ca61d` |
| SHA-1 | `c28dd53aaefba200e720ec79a7dca71d347c9acd` |
| SHA-256 | `e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253` |
| SHA3-384 | `f691afa6bff290b3efb151f86c9b494aa9bc641fddaa9a4c37323cfc47d2e454e8c0be57a860c6efb6f5ba2dba890d86` |
| TLSH | `T184558E1AAA6894E5F1BBC03986824F97BD3034A50771A6EF01D917692F33FE45B3E311` |
| SSDEEP | `24576:DiCqtGhwJbRvs4++KYF244lzSAuXTpUtSOiy2QPt8O/MCuiCeD:stYiso9X49SAObe29O/HuiCO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_e7e38c9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253"
    family = "unknown"
    file_name = "e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:01"
  condition:
    hash.sha256(0, filesize) == "e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253"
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
 * Generated: 2026-12-02T21:41:45.873974+00:00
 */

rule MalwareBazaar_unknown_001_e875eefd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e875eefd461b7eb4d3bea0118c50480c461a2e797323dacac867dc3b7a1867e0"
    family = "unknown"
    file_name = "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
    file_type = "elf"
    first_seen = "2026-12-02 21:39:17"
  condition:
    hash.sha256(0, filesize) == "e875eefd461b7eb4d3bea0118c50480c461a2e797323dacac867dc3b7a1867e0"
}

rule MalwareBazaar_unknown_002_0eb2c1f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa"
    family = "unknown"
    file_name = "0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa.sh"
    file_type = "sh"
    first_seen = "2026-12-02 21:39:03"
  condition:
    hash.sha256(0, filesize) == "0eb2c1f06f4d12f3d2111cae108a9d17903f0fcf85d4cf3f45be55efe6df90fa"
}

rule MalwareBazaar_unknown_003_3c622224
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
    family = "unknown"
    file_name = "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
    file_type = "elf"
    first_seen = "2026-12-02 21:38:56"
  condition:
    hash.sha256(0, filesize) == "3c622224e957297fc137b7d1cdc6ab99147021736faccee33c4005cd68514f0b"
}

rule MalwareBazaar_unknown_004_85265df7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85265df702d9aa8bd78885c45cfa5c0d35b91cfc319806bd807686f2bec69e7c"
    family = "unknown"
    file_name = "dhcpd"
    file_type = "elf"
    first_seen = "2026-12-02 21:29:50"
  condition:
    hash.sha256(0, filesize) == "85265df702d9aa8bd78885c45cfa5c0d35b91cfc319806bd807686f2bec69e7c"
}

rule MalwareBazaar_Mirai_005_032e7374
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "032e73742c45c02f0d2628290720536638d29b1f8d40fbe9a29f63d520272408"
    family = "Mirai"
    file_name = "psh4"
    file_type = "elf"
    first_seen = "2026-12-02 21:28:03"
  condition:
    hash.sha256(0, filesize) == "032e73742c45c02f0d2628290720536638d29b1f8d40fbe9a29f63d520272408"
}

rule MalwareBazaar_Mirai_006_714a5906
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "714a5906aa61f0229c888f20324949dd4066106cb762f235f4d19b50dac1f84a"
    family = "Mirai"
    file_name = "parm"
    file_type = "elf"
    first_seen = "2026-12-02 21:26:04"
  condition:
    hash.sha256(0, filesize) == "714a5906aa61f0229c888f20324949dd4066106cb762f235f4d19b50dac1f84a"
}

rule MalwareBazaar_Mirai_007_7b2cd478
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb"
    family = "Mirai"
    file_name = "7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb"
    file_type = "sh"
    first_seen = "2026-12-02 21:24:20"
  condition:
    hash.sha256(0, filesize) == "7b2cd47872e08faa69bf863236b7040d2465f72865c49e95c4830f08fad4b7eb"
}

rule MalwareBazaar_Prometei_008_6d014760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d014760fd9d19868e726cd98e2e4850cd9ede609d7a9f93f401bcc7cbf589d0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 21:20:04"
  condition:
    hash.sha256(0, filesize) == "6d014760fd9d19868e726cd98e2e4850cd9ede609d7a9f93f401bcc7cbf589d0"
}

rule MalwareBazaar_unknown_009_d269a9a5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d269a9a561a649a5079154225a31ebed46b4a4b2c0b36cb3424850171aec1a80"
    family = "unknown"
    file_name = "sample"
    file_type = "sh"
    first_seen = "2026-12-02 21:01:25"
  condition:
    hash.sha256(0, filesize) == "d269a9a561a649a5079154225a31ebed46b4a4b2c0b36cb3424850171aec1a80"
}

rule MalwareBazaar_Mirai_010_5115d36a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5115d36a6450ba814c80bf0180c0198ba4845ac2c9a6915af9af326c59ba742d"
    family = "Mirai"
    file_name = "b64"
    file_type = "elf"
    first_seen = "2026-12-02 20:43:03"
  condition:
    hash.sha256(0, filesize) == "5115d36a6450ba814c80bf0180c0198ba4845ac2c9a6915af9af326c59ba742d"
}

rule MalwareBazaar_AgentTesla_011_210fb148
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "210fb148c9352883600ce03037db5bb1a5616d07d6baea29452fb2a3a3e906d7"
    family = "AgentTesla"
    file_name = "f45b853c-c9d3-495e-9acb-d41a4a90029f.exe"
    file_type = "exe"
    first_seen = "2026-12-02 20:29:45"
  condition:
    hash.sha256(0, filesize) == "210fb148c9352883600ce03037db5bb1a5616d07d6baea29452fb2a3a3e906d7"
}

rule MalwareBazaar_unknown_012_978fa30a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750"
    family = "unknown"
    file_name = "978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750.bin"
    file_type = "zip"
    first_seen = "2026-12-02 20:28:56"
  condition:
    hash.sha256(0, filesize) == "978fa30a400882fd9541c2e559aab971c53d521abb76ef987cf39de041a01750"
}

rule MalwareBazaar_AgentTesla_013_886742c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "886742c0572115184351e25e78c4df28085f7ac93ba0d985c2e18388c080acde"
    family = "AgentTesla"
    file_name = "Swift Message Copies.rar"
    file_type = "rar"
    first_seen = "2026-12-02 20:24:49"
  condition:
    hash.sha256(0, filesize) == "886742c0572115184351e25e78c4df28085f7ac93ba0d985c2e18388c080acde"
}

rule MalwareBazaar_unknown_014_8ff8e438
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3"
    family = "unknown"
    file_name = "8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3"
    file_type = "sh"
    first_seen = "2026-12-02 20:13:07"
  condition:
    hash.sha256(0, filesize) == "8ff8e4380c8690272a428d43868afdb2cb0f44b0ca34e0abdb186f58d88907e3"
}

rule MalwareBazaar_unknown_015_b7686859
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b76868591dd8d344f40d6bb8162194acde03110cdf0f7c3decf38e24152c7635"
    family = "unknown"
    file_name = "ll_decoded.bin"
    file_type = "exe"
    first_seen = "2026-12-02 20:07:19"
  condition:
    hash.sha256(0, filesize) == "b76868591dd8d344f40d6bb8162194acde03110cdf0f7c3decf38e24152c7635"
}

rule MalwareBazaar_unknown_016_8f78b24d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f78b24d52a5bc317698ddc9cf23a2bee33b90c7e9e522a3c33145e634684bea"
    family = "unknown"
    file_name = "dhcpd"
    file_type = "elf"
    first_seen = "2026-12-02 20:01:33"
  condition:
    hash.sha256(0, filesize) == "8f78b24d52a5bc317698ddc9cf23a2bee33b90c7e9e522a3c33145e634684bea"
}

rule MalwareBazaar_unknown_017_c5cc30c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2"
    family = "unknown"
    file_name = "systemd-resolved-ijpgrpc20261101p132"
    file_type = "elf"
    first_seen = "2026-12-02 19:58:51"
  condition:
    hash.sha256(0, filesize) == "c5cc30c9e8f965cb0be706627912360f6c4253f52d625e27ce97a2a0bc18eac2"
}

rule MalwareBazaar_unknown_018_163b59c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "163b59c6cc2a437bdfbb8b55db986c7031e7163bda6b417fa7fd6cbb3f235262"
    family = "unknown"
    file_name = "macho_163b59c6cc2a.bin"
    file_type = "macho"
    first_seen = "2026-12-02 19:43:37"
  condition:
    hash.sha256(0, filesize) == "163b59c6cc2a437bdfbb8b55db986c7031e7163bda6b417fa7fd6cbb3f235262"
}

rule MalwareBazaar_unknown_019_712b1294
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "712b1294c19c021ca3b7cd70a9c483c4c3d8bdb972528d2213f56262a7dea51b"
    family = "unknown"
    file_name = "install_router.sh"
    file_type = "sh"
    first_seen = "2026-12-02 19:43:31"
  condition:
    hash.sha256(0, filesize) == "712b1294c19c021ca3b7cd70a9c483c4c3d8bdb972528d2213f56262a7dea51b"
}

rule MalwareBazaar_unknown_020_8b972366
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b97236622525c3e884c66a08170f1e07df672339cd30456b61517c9f6add9f5"
    family = "unknown"
    file_name = "nzr.sh"
    file_type = "sh"
    first_seen = "2026-12-02 19:39:10"
  condition:
    hash.sha256(0, filesize) == "8b97236622525c3e884c66a08170f1e07df672339cd30456b61517c9f6add9f5"
}

rule MalwareBazaar_unknown_021_daaa4475
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "daaa447561717decf4f0a38374959575b5ccf7841bba9b020d20410e269d7004"
    family = "unknown"
    file_name = "BeduUtility.exe"
    file_type = "exe"
    first_seen = "2026-12-02 19:27:35"
  condition:
    hash.sha256(0, filesize) == "daaa447561717decf4f0a38374959575b5ccf7841bba9b020d20410e269d7004"
}

rule MalwareBazaar_unknown_022_1c72496d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c72496d7a2dcbbbc929ba56d40106d8f4eacaead2deb91c733e23344046af0e"
    family = "unknown"
    file_name = "PineComponent.exe"
    file_type = "exe"
    first_seen = "2026-12-02 19:27:32"
  condition:
    hash.sha256(0, filesize) == "1c72496d7a2dcbbbc929ba56d40106d8f4eacaead2deb91c733e23344046af0e"
}

rule MalwareBazaar_unknown_023_2cbc420c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2cbc420ceb9c50f2abe5bb9fb6e2e8a1abfa47cccbf73a3768f99431393717df"
    family = "unknown"
    file_name = "macho_2cbc420ceb9c.bin"
    file_type = "macho"
    first_seen = "2026-12-02 19:06:32"
  condition:
    hash.sha256(0, filesize) == "2cbc420ceb9c50f2abe5bb9fb6e2e8a1abfa47cccbf73a3768f99431393717df"
}

rule MalwareBazaar_unknown_024_9fadf0c4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fadf0c42cea4868037ad25506a84e2724e821e7f2a93f28e9ef603dd7a93fd4"
    family = "unknown"
    file_name = "stage1_9fadf0c42cea.zsh"
    file_type = "zsh"
    first_seen = "2026-12-02 19:06:25"
  condition:
    hash.sha256(0, filesize) == "9fadf0c42cea4868037ad25506a84e2724e821e7f2a93f28e9ef603dd7a93fd4"
}

rule MalwareBazaar_unknown_025_289f8df0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "289f8df01eaa8596726f7614b9c56004a26e5c9ec898906145263092acd83870"
    family = "unknown"
    file_name = "macho_289f8df01eaa.bin"
    file_type = "macho"
    first_seen = "2026-12-02 19:02:47"
  condition:
    hash.sha256(0, filesize) == "289f8df01eaa8596726f7614b9c56004a26e5c9ec898906145263092acd83870"
}

rule MalwareBazaar_unknown_026_456c41a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "456c41a1418663f3bd57dd9d0c7ad273bd72610ab0b9ad06e6eca2419076be27"
    family = "unknown"
    file_name = "op6b_browse-gh-codes.beer_WMIscpu.exe"
    file_type = "exe"
    first_seen = "2026-12-02 18:59:37"
  condition:
    hash.sha256(0, filesize) == "456c41a1418663f3bd57dd9d0c7ad273bd72610ab0b9ad06e6eca2419076be27"
}

rule MalwareBazaar_Mirai_027_1d6fc6f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf"
    family = "Mirai"
    file_name = "sample"
    file_type = "elf"
    first_seen = "2026-12-02 18:58:42"
  condition:
    hash.sha256(0, filesize) == "1d6fc6f53bf5efc9dd7c324e5627d105c84b0dc4132443489a3e3444a9a84edf"
}

rule MalwareBazaar_unknown_028_ec1e985b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec1e985b75bea1307e55a60d3e2fec2dc18bd971fb64ce6eb6312aafacf82522"
    family = "unknown"
    file_name = "windows-x64-package-suite.ps1"
    file_type = "ps1"
    first_seen = "2026-12-02 18:55:41"
  condition:
    hash.sha256(0, filesize) == "ec1e985b75bea1307e55a60d3e2fec2dc18bd971fb64ce6eb6312aafacf82522"
}

rule MalwareBazaar_Prometei_029_d0d89d76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0d89d7625e87cd7b850bf500c8f960f13ca738cf03f477e0b0841e3190bbffe"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:55:07"
  condition:
    hash.sha256(0, filesize) == "d0d89d7625e87cd7b850bf500c8f960f13ca738cf03f477e0b0841e3190bbffe"
}

rule MalwareBazaar_Mirai_030_5be9a3a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5be9a3a87ec1c1a8880cc4f3db5cfc7e07da27290d263830706bdc9bc2d3ae8b"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-02 18:55:05"
  condition:
    hash.sha256(0, filesize) == "5be9a3a87ec1c1a8880cc4f3db5cfc7e07da27290d263830706bdc9bc2d3ae8b"
}

rule MalwareBazaar_unknown_031_465679e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "465679e6681b6a710da93b28792c11dc434908449ea5da99e519680accee8ec8"
    family = "unknown"
    file_name = "RuneWild.jar"
    file_type = "jar"
    first_seen = "2026-12-02 18:54:53"
  condition:
    hash.sha256(0, filesize) == "465679e6681b6a710da93b28792c11dc434908449ea5da99e519680accee8ec8"
}

rule MalwareBazaar_Hajime_032_e245a7be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e245a7be35e4d8ba2a5efacc3c4afbcf33b89b68284578cd353ba0e0d3867a23"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-02 18:54:06"
  condition:
    hash.sha256(0, filesize) == "e245a7be35e4d8ba2a5efacc3c4afbcf33b89b68284578cd353ba0e0d3867a23"
}

rule MalwareBazaar_Mirai_033_bc06832b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bc06832be43cfc829dc5053f539a054e6b25937e8b27b72a58fd8dfe599f9aa3"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-02 18:54:04"
  condition:
    hash.sha256(0, filesize) == "bc06832be43cfc829dc5053f539a054e6b25937e8b27b72a58fd8dfe599f9aa3"
}

rule MalwareBazaar_Prometei_034_0d05d24c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d05d24c8b92f44ebbdd73b5f433dbcbe95013a0f4463b56c6fd7d4886db4875"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:51:04"
  condition:
    hash.sha256(0, filesize) == "0d05d24c8b92f44ebbdd73b5f433dbcbe95013a0f4463b56c6fd7d4886db4875"
}

rule MalwareBazaar_Mirai_035_489bd801
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "489bd801758e0918eda50c9434c2f01914d2809122c9ea7c47d7c45e2d21c8da"
    family = "Mirai"
    file_name = "i586"
    file_type = "elf"
    first_seen = "2026-12-02 18:50:07"
  condition:
    hash.sha256(0, filesize) == "489bd801758e0918eda50c9434c2f01914d2809122c9ea7c47d7c45e2d21c8da"
}

rule MalwareBazaar_Mirai_036_bed1654b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bed1654b0d0c7ed4ae08d29319511322da0ffbee5219865e0ec8c701a7d1e997"
    family = "Mirai"
    file_name = "armv5l"
    file_type = "elf"
    first_seen = "2026-12-02 18:50:04"
  condition:
    hash.sha256(0, filesize) == "bed1654b0d0c7ed4ae08d29319511322da0ffbee5219865e0ec8c701a7d1e997"
}

rule MalwareBazaar_Mirai_037_e0d1e388
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0d1e388f20270ad09c9e41511571df26f75c457f07e0cc88b05b748cf17ec15"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-02 18:48:04"
  condition:
    hash.sha256(0, filesize) == "e0d1e388f20270ad09c9e41511571df26f75c457f07e0cc88b05b748cf17ec15"
}

rule MalwareBazaar_Mirai_038_0e3463fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-02 18:42:03"
  condition:
    hash.sha256(0, filesize) == "0e3463fcff3c9185964f7ebee514a0729b1019b43c70bb8653cf35cc540811f6"
}

rule MalwareBazaar_Prometei_039_73f64bfc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "73f64bfc3fa419511ae6f83369e36b6ea47da161e86a4a5adb5fe06ec71b3c0e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:35:05"
  condition:
    hash.sha256(0, filesize) == "73f64bfc3fa419511ae6f83369e36b6ea47da161e86a4a5adb5fe06ec71b3c0e"
}

rule MalwareBazaar_Prometei_040_68cbe751
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68cbe75134d5a563aeb092971fe421a83898f3fcf32c7905d0e234e7f9eb3e38"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:34:05"
  condition:
    hash.sha256(0, filesize) == "68cbe75134d5a563aeb092971fe421a83898f3fcf32c7905d0e234e7f9eb3e38"
}

rule MalwareBazaar_unknown_041_28d9b48f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "28d9b48fc45e57504a917ffa9e1089fa37112d298a249634a4500846827f80ca"
    family = "unknown"
    file_name = "macho_28d9b48fc45e.bin"
    file_type = "macho"
    first_seen = "2026-12-02 18:33:12"
  condition:
    hash.sha256(0, filesize) == "28d9b48fc45e57504a917ffa9e1089fa37112d298a249634a4500846827f80ca"
}

rule MalwareBazaar_Prometei_042_099c2542
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "099c2542f5a3836abad83a3cc2d010051eb76c92c0045eeed4cfe1e7a12a2db9"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:33:08"
  condition:
    hash.sha256(0, filesize) == "099c2542f5a3836abad83a3cc2d010051eb76c92c0045eeed4cfe1e7a12a2db9"
}

rule MalwareBazaar_Mirai_043_9d724e62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d724e6262c660716ed0e11520975aec5aaf7817c5b79b068dde3da0ef95af92"
    family = "Mirai"
    file_name = "mipsel"
    file_type = "elf"
    first_seen = "2026-12-02 18:33:06"
  condition:
    hash.sha256(0, filesize) == "9d724e6262c660716ed0e11520975aec5aaf7817c5b79b068dde3da0ef95af92"
}

rule MalwareBazaar_Mirai_044_70c06338
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "70c063381ed94b9b0e71aad0e96fa873f4ed8960049b54fcc5abb6539ffa41b5"
    family = "Mirai"
    file_name = "armv6l"
    file_type = "elf"
    first_seen = "2026-12-02 18:33:03"
  condition:
    hash.sha256(0, filesize) == "70c063381ed94b9b0e71aad0e96fa873f4ed8960049b54fcc5abb6539ffa41b5"
}

rule MalwareBazaar_Mirai_045_e3470302
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e347030291438570a8e3055ddd858dda6408840347e17a9d03a8592f9ff20a2f"
    family = "Mirai"
    file_name = "armv5l"
    file_type = "elf"
    first_seen = "2026-12-02 18:28:08"
  condition:
    hash.sha256(0, filesize) == "e347030291438570a8e3055ddd858dda6408840347e17a9d03a8592f9ff20a2f"
}

rule MalwareBazaar_Prometei_046_e297e6f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e297e6f921aa34b703631a294828e088b84bbbe9e6a5c0b8e4024f933b04bd6d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:28:06"
  condition:
    hash.sha256(0, filesize) == "e297e6f921aa34b703631a294828e088b84bbbe9e6a5c0b8e4024f933b04bd6d"
}

rule MalwareBazaar_Mirai_047_108f9ffc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "108f9ffc7f486d721390802e1ec3d1a31b276d033e36cbc44b2d6913fb870348"
    family = "Mirai"
    file_name = "armv4l"
    file_type = "elf"
    first_seen = "2026-12-02 18:28:03"
  condition:
    hash.sha256(0, filesize) == "108f9ffc7f486d721390802e1ec3d1a31b276d033e36cbc44b2d6913fb870348"
}

rule MalwareBazaar_Mirai_048_6ad6b5f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ad6b5f699ed0c76a6f5ac62123e6aed05d224e1796a6a10abd1a8ef151a99a6"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-02 18:24:04"
  condition:
    hash.sha256(0, filesize) == "6ad6b5f699ed0c76a6f5ac62123e6aed05d224e1796a6a10abd1a8ef151a99a6"
}

rule MalwareBazaar_Mirai_049_e5971a9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e5971a9ff3f3556c7beee6e5942e2e19a9f43e3619898572b02d6e5dee2a4840"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-02 18:20:07"
  condition:
    hash.sha256(0, filesize) == "e5971a9ff3f3556c7beee6e5942e2e19a9f43e3619898572b02d6e5dee2a4840"
}

rule MalwareBazaar_Mirai_050_9e1bdcb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e1bdcb613dd1c8cf22b27bdd765454b02464844c7c0289b1150c6c164452308"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-02 18:20:04"
  condition:
    hash.sha256(0, filesize) == "9e1bdcb613dd1c8cf22b27bdd765454b02464844c7c0289b1150c6c164452308"
}

rule MalwareBazaar_Mirai_051_6e6c00bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6e6c00bb12689392a94ff31016aef6e7c4dcb6d4b62a504bd0c33318b8f98686"
    family = "Mirai"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-02 18:17:04"
  condition:
    hash.sha256(0, filesize) == "6e6c00bb12689392a94ff31016aef6e7c4dcb6d4b62a504bd0c33318b8f98686"
}

rule MalwareBazaar_Prometei_052_3296626b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3296626b26e10ddb0ad49baafdc0763233f229cd0640ab4dc9b8eac0f70bace0"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:15:08"
  condition:
    hash.sha256(0, filesize) == "3296626b26e10ddb0ad49baafdc0763233f229cd0640ab4dc9b8eac0f70bace0"
}

rule MalwareBazaar_Mirai_053_cbdf8502
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbdf85023662832ea925fe431819e91c45126db90f3684573133ccf6eed8d670"
    family = "Mirai"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-02 18:15:05"
  condition:
    hash.sha256(0, filesize) == "cbdf85023662832ea925fe431819e91c45126db90f3684573133ccf6eed8d670"
}

rule MalwareBazaar_Mirai_054_401ce393
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5"
    family = "Mirai"
    file_name = "spider.x86_64"
    file_type = "elf"
    first_seen = "2026-12-02 18:14:07"
  condition:
    hash.sha256(0, filesize) == "401ce39314624a526ca32ae5cc43d57e5eb093c4d2361be47042812a6db867e5"
}

rule MalwareBazaar_Prometei_055_6396e7cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6396e7cf375c5b6caac3afd9bdd067f8593fd90d4da3a6ba940d247d76f9ddba"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-02 18:14:05"
  condition:
    hash.sha256(0, filesize) == "6396e7cf375c5b6caac3afd9bdd067f8593fd90d4da3a6ba940d247d76f9ddba"
}

rule MalwareBazaar_Mirai_056_ecfabf07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ecfabf073600261fa89f3a58b2d8827d2b6b9128e4cdab79262611e7f34f2c35"
    family = "Mirai"
    file_name = "armv7l"
    file_type = "elf"
    first_seen = "2026-12-02 18:12:05"
  condition:
    hash.sha256(0, filesize) == "ecfabf073600261fa89f3a58b2d8827d2b6b9128e4cdab79262611e7f34f2c35"
}

rule MalwareBazaar_Mirai_057_1346daa9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1346daa93805e21601362ec7a2853c609f8b10c15c9a4164220cc4c6b9a33b42"
    family = "Mirai"
    file_name = "i686"
    file_type = "elf"
    first_seen = "2026-12-02 18:11:04"
  condition:
    hash.sha256(0, filesize) == "1346daa93805e21601362ec7a2853c609f8b10c15c9a4164220cc4c6b9a33b42"
}

rule MalwareBazaar_unknown_058_8f5dd8ce
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f5dd8ce9a4be48b9186963229cc9594d4ddf79a9b80161aac6d58bf774f47c2"
    family = "unknown"
    file_name = "zipped_icons.cab"
    file_type = "cab"
    first_seen = "2026-12-02 18:10:11"
  condition:
    hash.sha256(0, filesize) == "8f5dd8ce9a4be48b9186963229cc9594d4ddf79a9b80161aac6d58bf774f47c2"
}

rule MalwareBazaar_unknown_059_62f95c6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62f95c6b5070a7d34054ec4a0e08591ff0d353d58d2f29d86f75a4fce6747fd7"
    family = "unknown"
    file_name = "payload_1.ps1"
    file_type = "ps1"
    first_seen = "2026-12-02 18:08:18"
  condition:
    hash.sha256(0, filesize) == "62f95c6b5070a7d34054ec4a0e08591ff0d353d58d2f29d86f75a4fce6747fd7"
}

rule MalwareBazaar_Mirai_060_a032704d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a032704d816630d8f122f648a4d2cd3618ff401993d81eb23849c13a2e32f9cd"
    family = "Mirai"
    file_name = "powerpc"
    file_type = "elf"
    first_seen = "2026-12-02 18:08:04"
  condition:
    hash.sha256(0, filesize) == "a032704d816630d8f122f648a4d2cd3618ff401993d81eb23849c13a2e32f9cd"
}

rule MalwareBazaar_unknown_061_3e99878c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e99878c5b0db1c031a5bafe97986c274e34f207701da934d1a6889d6de6c3ca"
    family = "unknown"
    file_name = "need.exe"
    file_type = "exe"
    first_seen = "2026-12-02 18:05:33"
  condition:
    hash.sha256(0, filesize) == "3e99878c5b0db1c031a5bafe97986c274e34f207701da934d1a6889d6de6c3ca"
}

rule MalwareBazaar_unknown_062_863281e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "863281e75bea6b4651193a796f49d959cea1ab3ac9fe9316afc2045aa74572a6"
    family = "unknown"
    file_name = "defragmentation.exe"
    file_type = "exe"
    first_seen = "2026-12-02 18:05:22"
  condition:
    hash.sha256(0, filesize) == "863281e75bea6b4651193a796f49d959cea1ab3ac9fe9316afc2045aa74572a6"
}

rule MalwareBazaar_unknown_063_680edd84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "680edd84ea4a29ed582ca28017ec0cb66253efc8e0863d52f4de44fe0aafee09"
    family = "unknown"
    file_name = "680edd84ea4a29ed.bat"
    file_type = "bat"
    first_seen = "2026-12-02 17:25:43"
  condition:
    hash.sha256(0, filesize) == "680edd84ea4a29ed582ca28017ec0cb66253efc8e0863d52f4de44fe0aafee09"
}

rule MalwareBazaar_unknown_064_8a3cc21a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8a3cc21a4d37c2b3de10d83a20bba9f88de97b43ad1a4c040ef86b738b158830"
    family = "unknown"
    file_name = "8a3cc21a4d37c2b3.js"
    file_type = "js"
    first_seen = "2026-12-02 17:25:39"
  condition:
    hash.sha256(0, filesize) == "8a3cc21a4d37c2b3de10d83a20bba9f88de97b43ad1a4c040ef86b738b158830"
}

rule MalwareBazaar_unknown_065_948ac5cc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "948ac5ccc5ea6727b8818c65ef79b428e061905f11387e5c022549c317b59f1a"
    family = "unknown"
    file_name = "client-32faffe2.exe"
    file_type = "exe"
    first_seen = "2026-12-02 16:43:59"
  condition:
    hash.sha256(0, filesize) == "948ac5ccc5ea6727b8818c65ef79b428e061905f11387e5c022549c317b59f1a"
}

rule MalwareBazaar_unknown_066_d4749a79
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769"
    family = "unknown"
    file_name = "d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:41:05"
  condition:
    hash.sha256(0, filesize) == "d4749a79135fd8c88c481d793fdd9d52a0ca9d3d43157a37d4247d39e9981769"
}

rule MalwareBazaar_unknown_067_8869d7d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c"
    family = "unknown"
    file_name = "8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:40:59"
  condition:
    hash.sha256(0, filesize) == "8869d7d39889ff729dde57e9984ff6e0de81194fdbb4bd96cd3a3014ad7eef9c"
}

rule MalwareBazaar_unknown_068_e0cd6034
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9"
    family = "unknown"
    file_name = "e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:40:23"
  condition:
    hash.sha256(0, filesize) == "e0cd6034e19ca957f0e406320ac8aeb08b194344fcef70f16ca427198007b0a9"
}

rule MalwareBazaar_unknown_069_42e1ec6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6"
    family = "unknown"
    file_name = "42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:40:18"
  condition:
    hash.sha256(0, filesize) == "42e1ec6c815eb42f5b4b6919573795ae453ea8c1bfcd68c74dbed8552690e4b6"
}

rule MalwareBazaar_unknown_070_5d88e190
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806"
    family = "unknown"
    file_name = "5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:57"
  condition:
    hash.sha256(0, filesize) == "5d88e190c9f3df59ed8239c0853b0f418ca9ab734a7ec09d810bd1c326c4f806"
}

rule MalwareBazaar_unknown_071_ba7c78f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818"
    family = "unknown"
    file_name = "ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:53"
  condition:
    hash.sha256(0, filesize) == "ba7c78f2aaa3945431b68eea301665e13fa60bc4bd88735571820b6ac766d818"
}

rule MalwareBazaar_unknown_072_6ef1ab16
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4"
    family = "unknown"
    file_name = "6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:47"
  condition:
    hash.sha256(0, filesize) == "6ef1ab1651d39630caafdc8c3124c066c4dc335032b36bde19c150b6f59a99b4"
}

rule MalwareBazaar_unknown_073_63aea3a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e"
    family = "unknown"
    file_name = "63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:42"
  condition:
    hash.sha256(0, filesize) == "63aea3a723f20227a34fdfe9bbc70b150a39399dfa0f197e8077dd3e72ddb48e"
}

rule MalwareBazaar_unknown_074_bb939d4d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04"
    family = "unknown"
    file_name = "bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:39:37"
  condition:
    hash.sha256(0, filesize) == "bb939d4dc06bd0977bcfcb7e82df12449305c1322bfa45d516b36f0b94a30d04"
}

rule MalwareBazaar_unknown_075_caefd2ed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221"
    family = "unknown"
    file_name = "caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:39:28"
  condition:
    hash.sha256(0, filesize) == "caefd2edd64647753d6fd828c318135abf832787ab5783414cb85247c4d15221"
}

rule MalwareBazaar_unknown_076_080be45f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3"
    family = "unknown"
    file_name = "080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:39:04"
  condition:
    hash.sha256(0, filesize) == "080be45f4ad3a9d66a6fb3c4ff279100b3bb60fdae62260fa5b9707c5064f6b3"
}

rule MalwareBazaar_unknown_077_a764d9cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e"
    family = "unknown"
    file_name = "a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:38:26"
  condition:
    hash.sha256(0, filesize) == "a764d9cfe3b46304b55074e17a3d1a406a23d4add98643082131826796643d5e"
}

rule MalwareBazaar_unknown_078_255bce0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246"
    family = "unknown"
    file_name = "255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:38:20"
  condition:
    hash.sha256(0, filesize) == "255bce0bfce92975bc4a6b8301ee2a29b9ce1deeb3b873b95dd7dc1cba395246"
}

rule MalwareBazaar_unknown_079_22f7ae21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac"
    family = "unknown"
    file_name = "22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:38:15"
  condition:
    hash.sha256(0, filesize) == "22f7ae219f7b623d7ce6062090135bae976a9e7612bac066ae275b07bbc04bac"
}

rule MalwareBazaar_unknown_080_d4b7b64c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b"
    family = "unknown"
    file_name = "d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:37:36"
  condition:
    hash.sha256(0, filesize) == "d4b7b64ce352a64ebfa8e37609fadfeac1bce8b3006259577ad1634d1b34d17b"
}

rule MalwareBazaar_unknown_081_e3b92439
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac"
    family = "unknown"
    file_name = "e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:37:31"
  condition:
    hash.sha256(0, filesize) == "e3b92439bbffba17f64406d18ae6b80801b0c5d126fa4b376c31ac29c9cfc2ac"
}

rule MalwareBazaar_unknown_082_b2715d0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960"
    family = "unknown"
    file_name = "b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:37:25"
  condition:
    hash.sha256(0, filesize) == "b2715d0c0cca98e19555dcc4bc24c4dca5e5675bf3618a8e7b4da292855fe960"
}

rule MalwareBazaar_unknown_083_c17d6593
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790"
    family = "unknown"
    file_name = "c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:37:11"
  condition:
    hash.sha256(0, filesize) == "c17d6593ec912f9b03931dec169d809657516a15eeac325b627ef0fc4f71e790"
}

rule MalwareBazaar_MimiKatz_084_a800e130
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220"
    family = "MimiKatz"
    file_name = "a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:36:10"
  condition:
    hash.sha256(0, filesize) == "a800e13006acc54b8803ff3c431057356bb78c7d902880f7dd7938f56ee88220"
}

rule MalwareBazaar_unknown_085_eeef1b52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23"
    family = "unknown"
    file_name = "eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:35:56"
  condition:
    hash.sha256(0, filesize) == "eeef1b52a5f508eb1614cdd2638709265f64d234a2812e8d5521c48a78f96d23"
}

rule MalwareBazaar_unknown_086_a9a84ce7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b"
    family = "unknown"
    file_name = "a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:51"
  condition:
    hash.sha256(0, filesize) == "a9a84ce7b15dd37bd12e261ac6bd5a6a3ec011ad462b700b1db5236c9aa1830b"
}

rule MalwareBazaar_unknown_087_217c63fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c"
    family = "unknown"
    file_name = "217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c.bin"
    file_type = "elf"
    first_seen = "2026-12-02 16:35:23"
  condition:
    hash.sha256(0, filesize) == "217c63fb2c29c6678fbcbd5ebb3cbf2fa9e1dbc3b4713e573ca4c093f7bb311c"
}

rule MalwareBazaar_unknown_088_fb828499
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d"
    family = "unknown"
    file_name = "fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:13"
  condition:
    hash.sha256(0, filesize) == "fb828499dea878f0b24f80e6b7e4fa34894f669344a6ace65de1984214cda99d"
}

rule MalwareBazaar_unknown_089_fa2c531c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b"
    family = "unknown"
    file_name = "fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:07"
  condition:
    hash.sha256(0, filesize) == "fa2c531ccbcf075f26e70695a8f50f3dc42becf18cce2e6813f7fccf62c2145b"
}

rule MalwareBazaar_unknown_090_f8ed55e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579"
    family = "unknown"
    file_name = "f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:35:01"
  condition:
    hash.sha256(0, filesize) == "f8ed55e92a636e44f20c8f6777938b44ec5b56c8680adb60120b523e3d9e7579"
}

rule MalwareBazaar_unknown_091_f795ffe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866"
    family = "unknown"
    file_name = "f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:55"
  condition:
    hash.sha256(0, filesize) == "f795ffe3da685f253be809703d821f6b80cc84e4d12d247b10adb39b5d693866"
}

rule MalwareBazaar_unknown_092_f3825606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56"
    family = "unknown"
    file_name = "f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:49"
  condition:
    hash.sha256(0, filesize) == "f3825606c03ec3df0e5cf5288b93dc4fbeabd80abb0bad02694fe7deaa09aa56"
}

rule MalwareBazaar_unknown_093_f074a21f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb"
    family = "unknown"
    file_name = "f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:43"
  condition:
    hash.sha256(0, filesize) == "f074a21f2057412a9628e0382aec62a524194b940482fa96295324f94d40f8eb"
}

rule MalwareBazaar_unknown_094_ed4c3cad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34"
    family = "unknown"
    file_name = "ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:37"
  condition:
    hash.sha256(0, filesize) == "ed4c3cad66ebfa303af7c7b2098750197ce717596b67ef8461589c0817aa6e34"
}

rule MalwareBazaar_unknown_095_ec3016ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900"
    family = "unknown"
    file_name = "ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900.bin"
    file_type = "dll"
    first_seen = "2026-12-02 16:34:31"
  condition:
    hash.sha256(0, filesize) == "ec3016ae4dc82726e1c4cd6125accb7394b1c78ad6c01e8eabb26929bd066900"
}

rule MalwareBazaar_unknown_096_ea8bd3a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5"
    family = "unknown"
    file_name = "ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:25"
  condition:
    hash.sha256(0, filesize) == "ea8bd3a0653caea29dbfea21a57867b1d81f5800e41a559359ac48545d0111c5"
}

rule MalwareBazaar_unknown_097_e982cf8f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed"
    family = "unknown"
    file_name = "e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:19"
  condition:
    hash.sha256(0, filesize) == "e982cf8f2970e91fb8ed256a1403695eba0ad6c43f959df3cb72d9b36507bbed"
}

rule MalwareBazaar_unknown_098_e9660c25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a"
    family = "unknown"
    file_name = "e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:13"
  condition:
    hash.sha256(0, filesize) == "e9660c25ed6fbdf6b57c2370c23fc8459105ae6d6e406f0b9911aaa87ae3297a"
}

rule MalwareBazaar_unknown_099_e8155a11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd"
    family = "unknown"
    file_name = "e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:07"
  condition:
    hash.sha256(0, filesize) == "e8155a11b7e99ee280f9a947bfa4a88f11499750ae2caa4bef76123987ff02fd"
}

rule MalwareBazaar_unknown_100_e7e38c9c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253"
    family = "unknown"
    file_name = "e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253.bin"
    file_type = "exe"
    first_seen = "2026-12-02 16:34:01"
  condition:
    hash.sha256(0, filesize) == "e7e38c9c82c6913e954feae03c0d48eac60ae149bc1c49a2380766f93814b253"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
