# MalwareBazaar Sample-by-Sample Technical Analysis - 2027-01-02

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 653 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 653 |
| Unique family labels | 8 |
| Unique file types | 5 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 78 |
| Mirai | 11 |
| Prometei | 5 |
| Hajime | 2 |
| Rekoobe | 1 |
| RemusStealer | 1 |
| Sliver | 1 |
| Meterpreter | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| apk | 37 |
| elf | 28 |
| exe | 26 |
| sh | 7 |
| macho | 2 |

## Per-Sample Analysis

### Sample 1: `4e89a63d404ff308`

| Field | Value |
|---|---|
| SHA-256 | `4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1` |
| Family label | `unknown` |
| File name | `4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1` |
| File type | `sh` |
| First seen | `2027-01-02 06:44:03` |
| Reporter | `Portfwd` |
| Tags | `honeypot, next-stage, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8bb820681df22453c6f25d4055f96f00` |
| SHA-1 | `5acbf2e43ba206c71d31a19b7cfb556a9706aeb7` |
| SHA-256 | `4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1` |
| SHA3-384 | `ae295f5a8cabd7ebf946a4ad9cf057d0644e164809c753e589cb527a75c50088f1f2558abef12aa8af9987460dbba58f` |
| TLSH | `T12ED3A4E2FCA5D97136BC407C758E54246BCB0E2B05B9B810B05EB95C6F3C215B0B9B7A` |
| SSDEEP | `3072:a8MjMaoV6ITI7dUAna+N1jhw7A+kozsaaQsUX7PLlxIj:/V6Is73naQh+k4sZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_4e89a63d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1"
    family = "unknown"
    file_name = "4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1"
    file_type = "sh"
    first_seen = "2027-01-02 06:44:03"
  condition:
    hash.sha256(0, filesize) == "4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1"
}
```

### Sample 2: `01d68418b5385fe5`

| Field | Value |
|---|---|
| SHA-256 | `01d68418b5385fe5a3c90d4b30eeb8047b7d62552059c91585be67420114a41f` |
| Family label | `unknown` |
| File name | `b_arm5` |
| File type | `elf` |
| First seen | `2027-01-02 06:28:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42ebb9002106a876586e1381745c65e1` |
| SHA-1 | `83e411ebf66ec34978901b7d545fa7dd996ddbcd` |
| SHA-256 | `01d68418b5385fe5a3c90d4b30eeb8047b7d62552059c91585be67420114a41f` |
| SHA3-384 | `763916b41d91a1ed9c389692e5125affc0ed2526193764a96ebaa59f04789e84770b885973be9a014ca64435b92236c6` |
| TLSH | `T177661997B9C24943C5E8367BB8BE81C433631EBA9B8652565D05FE383EBE1D90E34704` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:51uTpuWhaqUFU4oRbYVt/apf05Bgj0OJ+Iq+Dc5EeY:60WhRiUJbYVt/bu+rEeY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_01d68418
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01d68418b5385fe5a3c90d4b30eeb8047b7d62552059c91585be67420114a41f"
    family = "unknown"
    file_name = "b_arm5"
    file_type = "elf"
    first_seen = "2027-01-02 06:28:05"
  condition:
    hash.sha256(0, filesize) == "01d68418b5385fe5a3c90d4b30eeb8047b7d62552059c91585be67420114a41f"
}
```

### Sample 3: `8cbf9e6b6a760073`

| Field | Value |
|---|---|
| SHA-256 | `8cbf9e6b6a7600733a4bf9156504417c3b7f472b43ba2a879609f5075a455058` |
| Family label | `unknown` |
| File name | `8cbf9e6b6a760073.bin` |
| File type | `exe` |
| First seen | `2027-01-02 06:24:49` |
| Reporter | `Tuxxin` |
| Tags | `crimson, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5949dcd4aa312647cfef6e47427244e5` |
| SHA-1 | `f520aab72fe8d03a418ba0b0674709f7158911e2` |
| SHA-256 | `8cbf9e6b6a7600733a4bf9156504417c3b7f472b43ba2a879609f5075a455058` |
| SHA3-384 | `6dbfd6977385b3422972bf632f4c7a6525744d586d5cefa77b929fd20d561cb4149deb6fc4ee8e82bbaa1b6078614a3b` |
| IMPHASH | `bf5a4aa99e5b160f8521cadd6bfe73b8` |
| TLSH | `T16F05E1173F49C53BC0D63CB597FAC816566BA2780FA74643ADF12E2D5E727E83622084` |
| SSDEEP | `24576:Mk70TrcwL3cnE0b68k1xvMkvarncJ7WZuYsdE9+Vb:MkQTAqEB68kXzvazcMZuYsdEIVb` |
| ICON-DHASH | `96337969e96971b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_8cbf9e6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8cbf9e6b6a7600733a4bf9156504417c3b7f472b43ba2a879609f5075a455058"
    family = "unknown"
    file_name = "8cbf9e6b6a760073.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:49"
  condition:
    hash.sha256(0, filesize) == "8cbf9e6b6a7600733a4bf9156504417c3b7f472b43ba2a879609f5075a455058"
}
```

### Sample 4: `dd867b25369bed12`

| Field | Value |
|---|---|
| SHA-256 | `dd867b25369bed126c1e9ea29dd6aefd215660a9fcd95a57ff555e2aa675201c` |
| Family label | `unknown` |
| File name | `dd867b25369bed12.bin` |
| File type | `exe` |
| First seen | `2027-01-02 06:24:41` |
| Reporter | `Tuxxin` |
| Tags | `crimson, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a2fbd51006402fd55be9a00b2b04d8b` |
| SHA-1 | `f8ddcd700e551a37d6cd252c9f4da8f92bcf2ea4` |
| SHA-256 | `dd867b25369bed126c1e9ea29dd6aefd215660a9fcd95a57ff555e2aa675201c` |
| SHA3-384 | `ac4971b537628cb155f5ba813250a759e47fa7d6a0c38073225b4353edb3fb53e779f8a4d4a22cd858ba281fc442b685` |
| IMPHASH | `bf5a4aa99e5b160f8521cadd6bfe73b8` |
| TLSH | `T16B15F0173F49C937C4D27C7493F9C91A562B62740FA70553EEE22E6D6E327E87A22084` |
| SSDEEP | `24576:+k70TrcfL3cnEOg5IsjUsAj6J7PkfJ8iUJgG5mC/SEDY:+kQTAbEnoyj6JoW/Jge/SkY` |
| ICON-DHASH | `96337969e96971b2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_dd867b25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd867b25369bed126c1e9ea29dd6aefd215660a9fcd95a57ff555e2aa675201c"
    family = "unknown"
    file_name = "dd867b25369bed12.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:41"
  condition:
    hash.sha256(0, filesize) == "dd867b25369bed126c1e9ea29dd6aefd215660a9fcd95a57ff555e2aa675201c"
}
```

### Sample 5: `9c864476454a1cbb`

| Field | Value |
|---|---|
| SHA-256 | `9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a` |
| Family label | `unknown` |
| File name | `9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a.apk` |
| File type | `apk` |
| First seen | `2027-01-02 06:24:40` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2fda7697750f1a2824ac95578aaf346c` |
| SHA-1 | `782b7acde30c6735c8830bee6ec5c26b6818aabf` |
| SHA-256 | `9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a` |
| SHA3-384 | `c4407c6504b18a51ef6ddaa1893a2b2d715dcd9d35a66198eca9dc8d0bd749ee839dfaff372e449c0884f8d2be8de6bb` |
| TLSH | `T11917338630C64538CD1AB8FCB65EB9E11DB78516078F18B77A4C3100AF6375AA7A37D2` |
| SSDEEP | `393216:n3+rb8kGA3RvGpHZDGGhgVDw3hpr8lS2SEVnWTvZghSBTHV3l0Ew:20M+sigVk3hq7tQZzBTHV38` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_9c864476
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a"
    family = "unknown"
    file_name = "9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a.apk"
    file_type = "apk"
    first_seen = "2027-01-02 06:24:40"
  condition:
    hash.sha256(0, filesize) == "9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a"
}
```

### Sample 6: `fdeb478aae72b702`

| Field | Value |
|---|---|
| SHA-256 | `fdeb478aae72b70210564b663ea31eba92c20141e108c3ebf82e6dbcd0367ec0` |
| Family label | `unknown` |
| File name | `fdeb478aae72b702.bin` |
| File type | `exe` |
| First seen | `2027-01-02 06:24:33` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3bb9d84dc8c2266a4ae5b0c537ef5e1` |
| SHA-1 | `137ddd4616ddbcf6e53d5a895cf66c454aa2f245` |
| SHA-256 | `fdeb478aae72b70210564b663ea31eba92c20141e108c3ebf82e6dbcd0367ec0` |
| SHA3-384 | `149f712fe01debaccad5ad05dd0385c56a7927a962c5aa389cd7ea33b1a1ef9d28f7014e660eda944a49f05bfd0b7753` |
| IMPHASH | `33435dcc776924760c0ba24a7f039c1c` |
| TLSH | `T1D9A63397F60966ACFC02C174D844218EBEE291912CE2755F7D8CDECB7B5316F8A027A4` |
| SSDEEP | `196608:KtsgoOguHoRxtTDeuZzi7J8AcxIuwqvoiwwvvSY:LhOpEzzYWxUqvVwl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_fdeb478a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdeb478aae72b70210564b663ea31eba92c20141e108c3ebf82e6dbcd0367ec0"
    family = "unknown"
    file_name = "fdeb478aae72b702.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:33"
  condition:
    hash.sha256(0, filesize) == "fdeb478aae72b70210564b663ea31eba92c20141e108c3ebf82e6dbcd0367ec0"
}
```

### Sample 7: `32d2e0113095c0b5`

| Field | Value |
|---|---|
| SHA-256 | `32d2e0113095c0b53288ee00fc3197a550e13a914434dbaa88b4a8ce57f4c7ae` |
| Family label | `unknown` |
| File name | `32d2e0113095c0b5.bin` |
| File type | `elf` |
| First seen | `2027-01-02 06:24:23` |
| Reporter | `Tuxxin` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c46988dc22e785589268c6b409b908bc` |
| SHA-1 | `6b94379b3b42b8975bb23b644613ef900a7cbe47` |
| SHA-256 | `32d2e0113095c0b53288ee00fc3197a550e13a914434dbaa88b4a8ce57f4c7ae` |
| SHA3-384 | `a993dd93cb6d79e1f20a897c0d7531aebc9288e15030dfc3dc27873a847562606351106697d46d65cd2d64c619695258` |
| TLSH | `T1497617136B18EB0EC62821341DB1DAE4677A1C8A42DB9517B385F31DE9F20BC596ECF1` |
| TELFHASH | `t1caa0022304a9558d65681ab45d2cf718aef1dc13e1381c1cbe142dc7041c456225c46a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:oogEBEgrSQyiPFaufcSNO3PnU5LznEjEQ:ooSgrSQyiPFaufcSNO3PnU5nnfQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_32d2e011
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32d2e0113095c0b53288ee00fc3197a550e13a914434dbaa88b4a8ce57f4c7ae"
    family = "unknown"
    file_name = "32d2e0113095c0b5.bin"
    file_type = "elf"
    first_seen = "2027-01-02 06:24:23"
  condition:
    hash.sha256(0, filesize) == "32d2e0113095c0b53288ee00fc3197a550e13a914434dbaa88b4a8ce57f4c7ae"
}
```

### Sample 8: `9e2cc1d8e0549b36`

| Field | Value |
|---|---|
| SHA-256 | `9e2cc1d8e0549b36140ddf7d41d3acaa8318a87eb341834016d763f14adf0eb5` |
| Family label | `unknown` |
| File name | `9e2cc1d8e0549b36.bin` |
| File type | `exe` |
| First seen | `2027-01-02 06:24:14` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95ee08d3ea230b46b87fc87ac32f3915` |
| SHA-1 | `01d30c0510a96cd57f790ee5357435a72d5d56a0` |
| SHA-256 | `9e2cc1d8e0549b36140ddf7d41d3acaa8318a87eb341834016d763f14adf0eb5` |
| SHA3-384 | `1760027c19b7fa2ea9a2b18a84d55c3443c6dc6df9b36c9c7525be2022d0c2277127fb47a2301725e1574a5ae4f50bf2` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T16E24BD3C6EC95136D1BAD6BAC5F10ADBF961B0033502AE0E98C717990C53F972EC295E` |
| SSDEEP | `3072:MNWbyuu7zYUv2U5wd88BlXiqeX48IAIBPqJZG2/1+V51O+db19pMs9vHi:MYby9+Q4B8vX4TBPElti1H5/H` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_9e2cc1d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e2cc1d8e0549b36140ddf7d41d3acaa8318a87eb341834016d763f14adf0eb5"
    family = "unknown"
    file_name = "9e2cc1d8e0549b36.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:14"
  condition:
    hash.sha256(0, filesize) == "9e2cc1d8e0549b36140ddf7d41d3acaa8318a87eb341834016d763f14adf0eb5"
}
```

### Sample 9: `bd7af96025a5e3ee`

| Field | Value |
|---|---|
| SHA-256 | `bd7af96025a5e3ee3b3ec782f3e81ec26940a52eb1db46ef72b1e73c61a56ab6` |
| Family label | `unknown` |
| File name | `loader.sh` |
| File type | `sh` |
| First seen | `2027-01-02 06:16:05` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `99a56a265f01aafe1cc920fe6e9c3d75` |
| SHA-1 | `28550b59b222e4de607566bd7743489dab3e9c84` |
| SHA-256 | `bd7af96025a5e3ee3b3ec782f3e81ec26940a52eb1db46ef72b1e73c61a56ab6` |
| SHA3-384 | `f7a689ddcd8a1f80fefd184ad4042be449d3b6087335f37a188e92f07bfbf6f65d0d888a745cea9d6a2c118462fde79c` |
| TLSH | `T18353D7E7F5D99A3031B840785BCBF954674A2D2785AE38A4F08CB5683F3C614F0752BA` |
| SSDEEP | `768:g1KGz0eg2jVpMzeW+0ddFbOUZuCOARXQZM:gAHZ5+0dfOUofAl8M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_bd7af960
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd7af96025a5e3ee3b3ec782f3e81ec26940a52eb1db46ef72b1e73c61a56ab6"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2027-01-02 06:16:05"
  condition:
    hash.sha256(0, filesize) == "bd7af96025a5e3ee3b3ec782f3e81ec26940a52eb1db46ef72b1e73c61a56ab6"
}
```

### Sample 10: `c7225d00356f0db0`

| Field | Value |
|---|---|
| SHA-256 | `c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c` |
| Family label | `unknown` |
| File name | `c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c.apk` |
| File type | `apk` |
| First seen | `2027-01-02 06:13:07` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `11452435a499095850b2c91064db3dba` |
| SHA-1 | `aa61046a6598f04a7a87325daa4dbb6161165b23` |
| SHA-256 | `c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c` |
| SHA3-384 | `3e0b21b5830e4f566171e9698c50d73f37338dc7b6947a52bd12647bed1e311e809d3199f95f4ec12130dfce2dfdcf56` |
| TLSH | `T12217333B9E10C761F3B10BF5C3F4D58299A8813C091999ADB36D9B39CB88F2BD553648` |
| SSDEEP | `393216:9FkGPYWEtRkpl8mWxoi3bAkBuauSsW50HF6Faq/lfK43B/wSaWleEo:9FkGPjEteH8hxPxaSsW55aqI43BddI` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_c7225d00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c"
    family = "unknown"
    file_name = "c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c.apk"
    file_type = "apk"
    first_seen = "2027-01-02 06:13:07"
  condition:
    hash.sha256(0, filesize) == "c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c"
}
```

### Sample 11: `bd44c7f11a93e660`

| Field | Value |
|---|---|
| SHA-256 | `bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39` |
| Family label | `unknown` |
| File name | `bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39.apk` |
| File type | `apk` |
| First seen | `2027-01-02 06:12:15` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1962c7d3741edfe729980044574b4419` |
| SHA-1 | `b0146fafca8394e0b0a6825e8367055a45502923` |
| SHA-256 | `bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39` |
| SHA3-384 | `6533cb1c5dba3e29a5797f79f701143a7f39f008f6406794e9c984648e644386a55873e62aa1af7fb7f517c2dff540b6` |
| TLSH | `T17417330E52620212ED5B417B24C3B052E278F2CF5C1BEB537D9D1E726F5B85BACAB484` |
| SSDEEP | `393216:imkeYhjTuJAB+goBSmf3AhPd+UvDZliIYMSr41kOYtt2E1:imkeYTuqBYSmQIU7PiImMRYx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_bd44c7f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39"
    family = "unknown"
    file_name = "bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39.apk"
    file_type = "apk"
    first_seen = "2027-01-02 06:12:15"
  condition:
    hash.sha256(0, filesize) == "bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39"
}
```

### Sample 12: `390ade6502eb97e4`

| Field | Value |
|---|---|
| SHA-256 | `390ade6502eb97e44f7b2408f5d22fc89e4c257b768fa4d27a7b25f6b75f2ac3` |
| Family label | `unknown` |
| File name | `a` |
| File type | `sh` |
| First seen | `2027-01-02 06:11:05` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af37c4f91c1d835f8bbb8c91a70aebaa` |
| SHA-1 | `5e8fce89de40457723bc8fcb598a187d51f9eaec` |
| SHA-256 | `390ade6502eb97e44f7b2408f5d22fc89e4c257b768fa4d27a7b25f6b75f2ac3` |
| SHA3-384 | `be1d1b4fca5b288288bd264900ccbd8b0034e954068a57059588108313def249110f5a45dcfe7fb685505a6dfab02164` |
| TLSH | `T1245131F1FAB4CD31B49D087CAE8E611C29CB1B6B06247E4D70DDAD001B9C78EA059F65` |
| SSDEEP | `48:Om8tNpX3SnIQcJZ8Zm6Yeg46JbezGe3dTFd3ApqN2VyNYnQv:4tNOGJZPte16JbeSe3d3B2Vy+Qv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_390ade65
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "390ade6502eb97e44f7b2408f5d22fc89e4c257b768fa4d27a7b25f6b75f2ac3"
    family = "unknown"
    file_name = "a"
    file_type = "sh"
    first_seen = "2027-01-02 06:11:05"
  condition:
    hash.sha256(0, filesize) == "390ade6502eb97e44f7b2408f5d22fc89e4c257b768fa4d27a7b25f6b75f2ac3"
}
```

### Sample 13: `c1cf2b91eb70356f`

| Field | Value |
|---|---|
| SHA-256 | `c1cf2b91eb70356f6ca00e35bbb8afa6ca344715bf3abe899c75e32e6e2ff3d7` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-02 06:02:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2becb5dbe753ac778a4d3ba743ce36d4` |
| SHA-1 | `42f3340f9bf2e6bd4f813c6019fe4d5c4c301794` |
| SHA-256 | `c1cf2b91eb70356f6ca00e35bbb8afa6ca344715bf3abe899c75e32e6e2ff3d7` |
| SHA3-384 | `095702ebca1cee133fb114b8ef5720171b88fb0fcd6b543dde1e2a69af5075b831e97e19179287fab5dc6f6e54400eb9` |
| TLSH | `T153556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSE:SDjxB4m5n8XlaPWi+d+a4TjxQP4O` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_013_c1cf2b91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1cf2b91eb70356f6ca00e35bbb8afa6ca344715bf3abe899c75e32e6e2ff3d7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 06:02:03"
  condition:
    hash.sha256(0, filesize) == "c1cf2b91eb70356f6ca00e35bbb8afa6ca344715bf3abe899c75e32e6e2ff3d7"
}
```

### Sample 14: `7dec9e23f10a52cc`

| Field | Value |
|---|---|
| SHA-256 | `7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95` |
| Family label | `unknown` |
| File name | `7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:59:20` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `db99f672be33d40244e5a1fc54627fc4` |
| SHA-1 | `308848f69560ef3317ec08a33b192761ad5f0e44` |
| SHA-256 | `7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95` |
| SHA3-384 | `efc21d72930335165bdb289ea9b66d7e119517218645064970f519215bf2f858256b01b9f62d735d22ab69c4c5796a7a` |
| TLSH | `T11F1733940F83823FD85BACFD16BB9050028C68674FEE75367FBEA5378B624019356B85` |
| SSDEEP | `393216:fxRIKYjpU7HEO/Mu2zYGrF8ojeuVQ/ylKK2Jd9HKmGZcz3MEd:/5YjpU7HEMMBlrgEQ/y8r9HKLm3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_7dec9e23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95"
    family = "unknown"
    file_name = "7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:59:20"
  condition:
    hash.sha256(0, filesize) == "7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95"
}
```

### Sample 15: `22063a6bbf7941db`

| Field | Value |
|---|---|
| SHA-256 | `22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41` |
| Family label | `unknown` |
| File name | `22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:58:55` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6735c726e013abc62a57544e63f1c418` |
| SHA-1 | `d50644e445144b67f876502f79479dae8c05b99f` |
| SHA-256 | `22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41` |
| SHA3-384 | `7e8bd5d047f4e9a5c5ddaec02bcb6f1197663d8d7ecb7e72a20235de2ab6d96b190090ea935a31c6b9a4a2fd66f9fa34` |
| TLSH | `T1C51733825C5B850BDB62133B714CA6871B86B02F19365D75F29F319D4BF33A48EC4BA8` |
| SSDEEP | `393216:y6JMKX39RjhWhQ4w6ocPZBFyaCk9e0xrG3nKx0wiiZ5gEB:y6j39RNlDWBMahe0xrG3nK5j` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_22063a6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41"
    family = "unknown"
    file_name = "22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:58:55"
  condition:
    hash.sha256(0, filesize) == "22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41"
}
```

### Sample 16: `dc6180b720133fba`

| Field | Value |
|---|---|
| SHA-256 | `dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11` |
| Family label | `unknown` |
| File name | `dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:58:27` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f420def9e52c6d3a6912c1a1bd54e78d` |
| SHA-1 | `217854f23891592137aca1eb9f5d8b0dec965226` |
| SHA-256 | `dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11` |
| SHA3-384 | `768bc49f2471e45ff16264d8662f554231d91f01d3e0494ed8cbbccfc5f47da68cfbde29551b352af3a8ebf3408abc99` |
| TLSH | `T1F5173389C77A2800EF33607D0706DEDAC1F0D05A94418B7DBE5C5926BFA638EC95662F` |
| SSDEEP | `393216:4ynpTUdJlqNENpNu/7QEDFuTTztIPVzdihVYdZk7xr3qvPqJTKOWEV:4ynp4dJqENXuTQ1TTzMdihCCxraKJTKQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_dc6180b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11"
    family = "unknown"
    file_name = "dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:58:27"
  condition:
    hash.sha256(0, filesize) == "dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11"
}
```

### Sample 17: `d501856fcc6a49c3`

| Field | Value |
|---|---|
| SHA-256 | `d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4` |
| Family label | `unknown` |
| File name | `d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:58:02` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cfff8c275b10bb823d50a5de4c934028` |
| SHA-1 | `663e1b87bb12b076ef5aa87374e4f8aca407e028` |
| SHA-256 | `d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4` |
| SHA3-384 | `2cb34c58c6ea115dafe42a79f38ab95a333703f7dbefb41bd7826c41de3f35f9c506432f96084cce167237ba91d81e88` |
| TLSH | `T108072267FF88A97AC4F2833549726725654B9C318B53D2CB9914323C78B32E41E89ECD` |
| SSDEEP | `393216:vPfGZTg8nXWAPFLxoNrCTEhcjcD5zwgEEf1tzICTxFlR+lpO:vPfGtgIGAdUmTErD58gEEttzvT6q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_d501856f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4"
    family = "unknown"
    file_name = "d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:58:02"
  condition:
    hash.sha256(0, filesize) == "d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4"
}
```

### Sample 18: `88c6c16b3bb1bb80`

| Field | Value |
|---|---|
| SHA-256 | `88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591` |
| Family label | `unknown` |
| File name | `88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:57:40` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d836ab8ea9941ca48db96557e80b12c` |
| SHA-1 | `5115e0c7ca5d984ef704051a3f774043623e40fb` |
| SHA-256 | `88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591` |
| SHA3-384 | `1b03446dc953222324cbe7f1b79043a7b16f52a90690df5a146620e0b2009c74e936d32f7274ff19f9c5938db8c041c0` |
| TLSH | `T1E717338811601B48FC31C07E34BA5683A473EE6166835D633E5CD7985FA33EAF8D479A` |
| SSDEEP | `393216:8sJYxRLZljUlTf4GdpUkokkyPBHhl3KYVZLRWaLl/Yd+LnCjpfn1E/:P6TLXj20GzfrkyZBBVZgGAkLnCRM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_88c6c16b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591"
    family = "unknown"
    file_name = "88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:57:40"
  condition:
    hash.sha256(0, filesize) == "88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591"
}
```

### Sample 19: `120b1790f0890334`

| Field | Value |
|---|---|
| SHA-256 | `120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb` |
| Family label | `Hajime` |
| File name | `120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb` |
| File type | `elf` |
| First seen | `2027-01-02 05:50:57` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d42063ba7dc6b70b8297c60c93b2b007` |
| SHA-1 | `3c1ae633e047e499c56a0bf8b7e873ff2183802f` |
| SHA-256 | `120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb` |
| SHA3-384 | `1d123e063aae4444c8f627958055f0092d351961b5dd96aecb48d0ed10e781be4dee4015790acc8c5ba09730d9efd51f` |
| TLSH | `T126F020F85BD45E57D9F421BDD46D43712712C755D55BF757D014441C0C030A4AF5E6D0` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqAuSZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqAuSsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_019_120b1790
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb"
    family = "Hajime"
    file_name = "120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb"
    file_type = "elf"
    first_seen = "2027-01-02 05:50:57"
  condition:
    hash.sha256(0, filesize) == "120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb"
}
```

### Sample 20: `04e97dbee05b1614`

| Field | Value |
|---|---|
| SHA-256 | `04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd` |
| Family label | `unknown` |
| File name | `04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:46:26` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `244d5ed0f7f60d4fa220099613516325` |
| SHA-1 | `6801a127e896e53f38939d23ba8f6cae25e20f56` |
| SHA-256 | `04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd` |
| SHA3-384 | `74fb25539727b26b0a94689184cdcc1a4b50140c0db8146c561aeee6683e3db1970c445323946d60cc336a274d56e108` |
| TLSH | `T1111733B2185D2421FFD76C7BC13AB06C6A69AD3116A2BBB1F75E01349FC622348B5C47` |
| SSDEEP | `393216:8N+86ZzfCCpwShoi4kudglLxHHbWp8ZV/3J28lgHgBohInPLgKk1vEb:8gffHii+dglVHHbOoVfj46pPLL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_04e97dbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd"
    family = "unknown"
    file_name = "04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:46:26"
  condition:
    hash.sha256(0, filesize) == "04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd"
}
```

### Sample 21: `f5c03a3edd809081`

| Field | Value |
|---|---|
| SHA-256 | `f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f` |
| Family label | `unknown` |
| File name | `f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:45:47` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d79c4c2c648d7a0c23615daee6809831` |
| SHA-1 | `61ef69505c370b2b5cb2852097d8e4d8eed572e3` |
| SHA-256 | `f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f` |
| SHA3-384 | `6e2af0b2d4afac623531dbec103fbfa4972418c71b9c666d8b8ad3da9afa99ed97b89ee74dbdb1664ee941f3bc806610` |
| TLSH | `T1C9173352332C7733DE1BF232AEFB651655C8519B13908614349E253A8F21A5A1FAFFC8` |
| SSDEEP | `393216:RUQJy/e/zvJlU5bACd6dEoEhKTlU97ZlEASEK:RWe7kld6CVW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_f5c03a3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f"
    family = "unknown"
    file_name = "f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:45:47"
  condition:
    hash.sha256(0, filesize) == "f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f"
}
```

### Sample 22: `a4241a6d90bbab13`

| Field | Value |
|---|---|
| SHA-256 | `a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570` |
| Family label | `unknown` |
| File name | `a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:44:40` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a02c1fbddb5cfb8a864803f7bbd4ddfc` |
| SHA-1 | `00a9601a49df49bf9a48eb86054dc5d503f61c0b` |
| SHA-256 | `a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570` |
| SHA3-384 | `6b9a2b7dfd2934b5108a682f8a69b83309a0b2b437866a918d052033896e4f567df7f52914190fe659df18faa6d6cba4` |
| TLSH | `T11F173327A5F4AFAEF96045380BDB6D0718DB52011D1366B9B8DC3B986F13E4AE1C3721` |
| SSDEEP | `393216:DidAhQGPIS5b8QaLvFRhOJWS8Mo50ZgC8dqgP6gUEY:2cQGPIwwQEvFCJWSU0q7O` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_a4241a6d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570"
    family = "unknown"
    file_name = "a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:44:40"
  condition:
    hash.sha256(0, filesize) == "a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570"
}
```

### Sample 23: `97f8919a232ee848`

| Field | Value |
|---|---|
| SHA-256 | `97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308` |
| Family label | `unknown` |
| File name | `97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:42:27` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `24b02195b02a28ef62f4c79cee3ba03b` |
| SHA-1 | `93cb5701ecef64e7061d7bf2dbe86f46b5bad8e6` |
| SHA-256 | `97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308` |
| SHA3-384 | `0cea62f81e18500efbbf8e021b25f140f2853948187b3bf842fa4b8f64987a8fcb33b44f3635815930b890d4c6817efd` |
| TLSH | `T1C11733833035C639C75775BF048638589B0D858F49970EAF3D6E58F64B9BEAA8B07E40` |
| SSDEEP | `393216:xS8pzzbtcRmPjPFeBfaLJdIW/VyHbksYXGprHz8Wivubf4x2vakgWn6qPkaEr:dzzbtcujP0B+vIWtyHKWprH4YK2vakgH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_97f8919a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308"
    family = "unknown"
    file_name = "97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:42:27"
  condition:
    hash.sha256(0, filesize) == "97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308"
}
```

### Sample 24: `88b878c7a4213a17`

| Field | Value |
|---|---|
| SHA-256 | `88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510` |
| Family label | `unknown` |
| File name | `88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:41:28` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9eabc1ee6c9bd99f7fe96749c9de97b5` |
| SHA-1 | `2ff838be62e0a146ccc66eb552444da9b77560b9` |
| SHA-256 | `88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510` |
| SHA3-384 | `de8dc57833136f5b4174c2195e99a5f2e61dddd7fdf894de5c71d8163824d1de6cfa3e7c2e3e433f5521dd951b174cba` |
| TLSH | `T1415723A7FB85A97AC4F3833609366721694B8C318B5396C79914723C78F36D11E89ECC` |
| SSDEEP | `393216:DN3LM9u4Mu1lxM79cpQxON1TQnpMF83CcJZsmhVeOmo8Ws5ljvUaf2x3:DS9u4nPkUhaScJHMOmxLvWx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_88b878c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510"
    family = "unknown"
    file_name = "88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:41:28"
  condition:
    hash.sha256(0, filesize) == "88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510"
}
```

### Sample 25: `48a3c6697b6619e2`

| Field | Value |
|---|---|
| SHA-256 | `48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0` |
| Family label | `unknown` |
| File name | `48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:29:30` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a12e9433c4a776bc40a7e46b89841002` |
| SHA-1 | `c4391d48ab814a95abb1fe14ac6ed331bbddb0e6` |
| SHA-256 | `48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0` |
| SHA3-384 | `c8810c331ffae5c31867f3ca809c4a61947f3b826cdb2555964cfdc843f665988cc1f482c4cf3e41d7cb392b7250af6f` |
| TLSH | `T1F8672317EBC5AD6AF4F6C3321835A625E557DC358B53A28B9900363838F36D05F89EC8` |
| SSDEEP | `393216:COaMj0+PfTgNLc1ELiLKDDRxgrZD2foz4/qgG9ToRYGjrMInXHzC9B4aY1U0BKI:CSQ6TYLcSLcK3+cRP1jnwBY1z7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_48a3c669
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0"
    family = "unknown"
    file_name = "48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:29:30"
  condition:
    hash.sha256(0, filesize) == "48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0"
}
```

### Sample 26: `2b8163e9d17da597`

| Field | Value |
|---|---|
| SHA-256 | `2b8163e9d17da597701aea94f58f318340a853191f2b7c17d8c41a4560f3d2b6` |
| Family label | `unknown` |
| File name | `macho_2b8163e9d17d.bin` |
| File type | `macho` |
| First seen | `2027-01-02 05:27:36` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `98c6f4a21e97c3219fa468ee424c0ffb` |
| SHA-1 | `e3936e164a249695a46a743e81b4e31f2e259d6d` |
| SHA-256 | `2b8163e9d17da597701aea94f58f318340a853191f2b7c17d8c41a4560f3d2b6` |
| SHA3-384 | `bd36fd3729b81c054bf67fbd15f02ece1a51b852d9f98610929e2184c2f8b3e2eaf2a77ae0b37d93813366fe6cd1d802` |
| TLSH | `T14FF52300BB351562D9C6443BDF3A9F8960507EE79F00FEFD17208B4AAD326D36962726` |
| SSDEEP | `49152:RrGpgMKJgQqYp9fXAADcvl0O+vNn9Y+SrMYHKQuYzT1ngQDC:Rrevvl0O+vNnEG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_2b8163e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b8163e9d17da597701aea94f58f318340a853191f2b7c17d8c41a4560f3d2b6"
    family = "unknown"
    file_name = "macho_2b8163e9d17d.bin"
    file_type = "macho"
    first_seen = "2027-01-02 05:27:36"
  condition:
    hash.sha256(0, filesize) == "2b8163e9d17da597701aea94f58f318340a853191f2b7c17d8c41a4560f3d2b6"
}
```

### Sample 27: `12908f4a170e1694`

| Field | Value |
|---|---|
| SHA-256 | `12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055` |
| Family label | `unknown` |
| File name | `12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:26:42` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `050e4510a155b34766f6f693ae2a0c33` |
| SHA-1 | `3655d0eda63149044655d9fb0e230cac0c044c24` |
| SHA-256 | `12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055` |
| SHA3-384 | `787d35e970686a45886e012808b16e04e2bdbc6fb2e65a59075e78e15ba8a79a08ba06ffbbd5ccdd4a47f15c9194a670` |
| TLSH | `T15F67235BEB85697AD5F6873504722321284B8C25CB6382CB9A14727C78F76C41FCAECD` |
| SSDEEP | `393216:Mo/V+fIuKY4DBppwt+TWiMI4AAzPxMu30xn953xeiII9XJwvxidW3M27DD4:Mo/VwbKPli/9P2NxnleNIAvxKW3M27DE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_12908f4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055"
    family = "unknown"
    file_name = "12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:26:42"
  condition:
    hash.sha256(0, filesize) == "12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055"
}
```

### Sample 28: `18b75e074644f4ce`

| Field | Value |
|---|---|
| SHA-256 | `18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f` |
| Family label | `unknown` |
| File name | `18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f.bin` |
| File type | `exe` |
| First seen | `2027-01-02 05:26:37` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc7cade58abe4f642df1df347dd4ab82` |
| SHA-1 | `53aa272178b55b3710568d0944fc81d092e312f8` |
| SHA-256 | `18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f` |
| SHA3-384 | `56e65622c5319d87c59535ea4a758f2025a752bfbfea9342964108e1dcbff030fea33cf259a8f84bdd3fa51a43577874` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1AD183307FE9545A6C496D735C8B75122AB71BC0CAB3233E32E90B6782FB17C168B5B14` |
| SSDEEP | `1572864:wFx+rGlkl1Gsp1IzRiYK5ihEddoSwMCm8FkGciHLEPNy9lP8cndyoI:wFITf/jIiYK5COxYm0yiY1mt8Y3I` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_18b75e07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f"
    family = "unknown"
    file_name = "18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:26:37"
  condition:
    hash.sha256(0, filesize) == "18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f"
}
```

### Sample 29: `3d86e4debf432281`

| Field | Value |
|---|---|
| SHA-256 | `3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73` |
| Family label | `unknown` |
| File name | `3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73.bin` |
| File type | `exe` |
| First seen | `2027-01-02 05:26:29` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c91b6f91e2d160f3ec90e3fe2567324c` |
| SHA-1 | `23956d600b3a016fcab4e96372d99118e7274fea` |
| SHA-256 | `3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73` |
| SHA3-384 | `d331bd1e1e4218cae97ba42a20ce561fa2400fb2369c4e93fd54a99819cb54fef88e669a67fa5ca55c5a22a0a3ccd891` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T10D283307BE9155EAC4D6D731C9AB5612AB31BC4CB73233D32E90A6B82F717C168B5B10` |
| SSDEEP | `1572864:8HxMybyL2q8sM22NeqVLstAoNQ/07oYwVEXo4I/mh0Q4m0+7:cxjm7aIeLpoEebBXo4Bmfm0+7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_3d86e4de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73"
    family = "unknown"
    file_name = "3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:26:29"
  condition:
    hash.sha256(0, filesize) == "3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73"
}
```

### Sample 30: `387d91d1e1b05ffe`

| Field | Value |
|---|---|
| SHA-256 | `387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c` |
| Family label | `unknown` |
| File name | `387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:25:12` |
| Reporter | `tajapps` |
| Tags | `apk, BTMOBRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83e7cf96381ec8f61ae104e11558068f` |
| SHA-1 | `dfec3cbb6eaded212ea3623737e98591c22e41ea` |
| SHA-256 | `387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c` |
| SHA3-384 | `b56232ff7fbf89d9f12bde5d2986d2a9ba7fc4751bf01a922fce761a43d7748d8621956f23fab62e0fa771b0585d37c5` |
| TLSH | `T156A60157FB88697AF4F6833248756326E9478C318B5392879914323C78B76D42F89ECC` |
| SSDEEP | `196608:w2iYDU9WuqhxFwjFXGUKW3mg04S9CUpNRWNg9dGtvl:41ZFWs3m+l8jxvGNl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_387d91d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c"
    family = "unknown"
    file_name = "387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:25:12"
  condition:
    hash.sha256(0, filesize) == "387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c"
}
```

### Sample 31: `861b17742e49e1eb`

| Field | Value |
|---|---|
| SHA-256 | `861b17742e49e1eb5ea7822fdd10c48b771f96c96e4e7cce3f4fe31a39c46ab8` |
| Family label | `unknown` |
| File name | `861b17742e49e1eb.bin` |
| File type | `exe` |
| First seen | `2027-01-02 05:24:50` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18719fe6a43c471bf52bfe74122d7211` |
| SHA-1 | `697877e3e2a3f232efad220f5bd5e9adf438a370` |
| SHA-256 | `861b17742e49e1eb5ea7822fdd10c48b771f96c96e4e7cce3f4fe31a39c46ab8` |
| SHA3-384 | `83bd2ec746f32a7900c9b87a00ec320cf5d51b30d97f1a8b97cc823467619a4bafc623f4a496d1771f12e2d28f7a3e70` |
| IMPHASH | `3f0253b6367e85d06f3cff31ea84db75` |
| TLSH | `T10092088EB31368EDC155D53881EB9B35EE70FC1149E15F6D4278CA322E90A513A3AF46` |
| SSDEEP | `384:D7G0Evb49HqPnfQbYysNRlhaqlxl499pw3KA:DK0pqfQbDsfLtlxl4fpM7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_861b1774
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "861b17742e49e1eb5ea7822fdd10c48b771f96c96e4e7cce3f4fe31a39c46ab8"
    family = "unknown"
    file_name = "861b17742e49e1eb.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:24:50"
  condition:
    hash.sha256(0, filesize) == "861b17742e49e1eb5ea7822fdd10c48b771f96c96e4e7cce3f4fe31a39c46ab8"
}
```

### Sample 32: `e7907d95432bbf66`

| Field | Value |
|---|---|
| SHA-256 | `e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4` |
| Family label | `unknown` |
| File name | `e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:24:44` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5f9b1ff184ffe17f17282dbd9d565ef5` |
| SHA-1 | `014ef7bb2fa73c8e3e595ada3ab55a5d1df4e264` |
| SHA-256 | `e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4` |
| SHA3-384 | `b1bf3a116125483b693f27793051151e86c37ef702ab2e13706012a3319f7a7aa5fcc77c0837d4eff901f422b4237266` |
| TLSH | `T12217332D42D22F52DA5F423D19D76D58C22ED00B030BC636BC7E156CDBE72E929BC686` |
| SSDEEP | `393216:bPw4sYRgXSTHGMRLe9p1pi1xgwJbIGMwfcDyYd6yGWX0gQMzOKQptZbRUfEy:/xuaGM497cLzKGRYwyLhzBOY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_e7907d95
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4"
    family = "unknown"
    file_name = "e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:24:44"
  condition:
    hash.sha256(0, filesize) == "e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4"
}
```

### Sample 33: `a2610e3a285d486b`

| Field | Value |
|---|---|
| SHA-256 | `a2610e3a285d486b0cf1c1b0e2946a1a20b5178aa84af69cf17620fddb2fb854` |
| Family label | `unknown` |
| File name | `a2610e3a285d486b.bin` |
| File type | `exe` |
| First seen | `2027-01-02 05:24:43` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `24af7d77b4d8116fc6f9d9296433cad1` |
| SHA-1 | `245fbe8c352dd249c095ceb784e5413e959099bc` |
| SHA-256 | `a2610e3a285d486b0cf1c1b0e2946a1a20b5178aa84af69cf17620fddb2fb854` |
| SHA3-384 | `d081b5b138b7179262c338cc520a83ecfe38f026f8018732f93ba8b91d095bcd825ac64513d6fedadd5857e0d570d692` |
| IMPHASH | `bab91104c81f09d574810fa4029f6044` |
| TLSH | `T1C6F25C47FA5240DCE829C736866BA233E431B01553B4B5EF579C0A24BE60FD15E38BC6` |
| SSDEEP | `768:qEq+ragkQTVTX+iAUTdk9XV2bxZ/VkBbbg8ndCdA:qQra6X+iAUTdowZ9kbIdA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_a2610e3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2610e3a285d486b0cf1c1b0e2946a1a20b5178aa84af69cf17620fddb2fb854"
    family = "unknown"
    file_name = "a2610e3a285d486b.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:24:43"
  condition:
    hash.sha256(0, filesize) == "a2610e3a285d486b0cf1c1b0e2946a1a20b5178aa84af69cf17620fddb2fb854"
}
```

### Sample 34: `ef9cda196b2a081f`

| Field | Value |
|---|---|
| SHA-256 | `ef9cda196b2a081f88adeef48c60886e6c36564c57335ef12f40613e01ee3521` |
| Family label | `Rekoobe` |
| File name | `ef9cda196b2a081f.bin` |
| File type | `elf` |
| First seen | `2027-01-02 05:24:36` |
| Reporter | `Tuxxin` |
| Tags | `elf, rekoobe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3fecd119f6344c09c47d92434f727bb` |
| SHA-1 | `a4cfae6a298493bf8abde04ab4203d5f0a1161fe` |
| SHA-256 | `ef9cda196b2a081f88adeef48c60886e6c36564c57335ef12f40613e01ee3521` |
| SHA3-384 | `f5f74baebfa5581d4d174363937674b84d67e6ae3fd25bc4874c4d6eb6ba77e804320643432365690ac9226fe23b78fe` |
| TLSH | `T16F836C43B6668DBEC859C2304F0FA436A873BD58EF66321B34405B64392FB193F29765` |
| TELFHASH | `t116019e47d93d479449961d24dcac13e38143d21ad0669b04ff24cdc004ae40af218c4f` |
| SSDEEP | `1536:rV3T+Q0YNuV8NnUTnhhW+LUlP7oqHekyN/1H5xuM8VS:rVqxWUTnhhW+LOoq+xN/1Zx2o` |

#### Technical Assessment

- The sample is tracked as `Rekoobe` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Rekoobe_034_ef9cda19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef9cda196b2a081f88adeef48c60886e6c36564c57335ef12f40613e01ee3521"
    family = "Rekoobe"
    file_name = "ef9cda196b2a081f.bin"
    file_type = "elf"
    first_seen = "2027-01-02 05:24:36"
  condition:
    hash.sha256(0, filesize) == "ef9cda196b2a081f88adeef48c60886e6c36564c57335ef12f40613e01ee3521"
}
```

### Sample 35: `5bdac8e7c84b10ab`

| Field | Value |
|---|---|
| SHA-256 | `5bdac8e7c84b10abf00332139308c01ebe54328ff8ecb14171c31e1ba1c0311d` |
| Family label | `unknown` |
| File name | `5bdac8e7c84b10ab.bin` |
| File type | `exe` |
| First seen | `2027-01-02 05:24:28` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `919f182a000676839ee9ddd8b7e976f4` |
| SHA-1 | `4d7355df5cb291fbd562ed512fad02c5b313d0e3` |
| SHA-256 | `5bdac8e7c84b10abf00332139308c01ebe54328ff8ecb14171c31e1ba1c0311d` |
| SHA3-384 | `e5e9dc0c1d5fd3c05c84c2ec45549d41b03b9672d429a348a476cab02837d12c3ff083aa543cca9eab5e2f3d105de70e` |
| IMPHASH | `c29044e58cf902dee8f1339a071b3a70` |
| TLSH | `T1C2D25A82ED6650D9E801C73B416AA627F87079270B64B6FF57410A3A3E50FE31E386D6` |
| SSDEEP | `384:dRWPMlkN5hGQJkfUc9bdGzmINLFLBkI4m3EMg3AggsgbTAIoZb1SU7nctmDlKyQr:dynh3JkfUcB6HktYkcsZb7ndMdr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_5bdac8e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bdac8e7c84b10abf00332139308c01ebe54328ff8ecb14171c31e1ba1c0311d"
    family = "unknown"
    file_name = "5bdac8e7c84b10ab.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:24:28"
  condition:
    hash.sha256(0, filesize) == "5bdac8e7c84b10abf00332139308c01ebe54328ff8ecb14171c31e1ba1c0311d"
}
```

### Sample 36: `6b668420a0e4773a`

| Field | Value |
|---|---|
| SHA-256 | `6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492` |
| Family label | `unknown` |
| File name | `6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:23:46` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d6b52276f527f2ba614c2930efe50f0` |
| SHA-1 | `668f5ef999d049c2880ff62ae8550733733415b3` |
| SHA-256 | `6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492` |
| SHA3-384 | `39264c4a3afffae7b289813cb1fada6eddfe57ad170e0f0786e23d2710639d0172ac01565a58845b33823138cdc90385` |
| TLSH | `T1DF17333946394033DDD3867DA01D7A21AFA7D85BE6A1DF0CB70DFA280F815A962436C7` |
| SSDEEP | `393216:JQB7RzBL1k6qNEVtfifAuKMKrNQWG5tjsMijZrXlRnAKIRSuoEu:JQB9zk6q8tfVN1G5CbArSu8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_6b668420
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492"
    family = "unknown"
    file_name = "6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:23:46"
  condition:
    hash.sha256(0, filesize) == "6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492"
}
```

### Sample 37: `ebfe0fba7ef319f4`

| Field | Value |
|---|---|
| SHA-256 | `ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4` |
| Family label | `Mirai` |
| File name | `sample-ebfe0fba7ef3` |
| File type | `elf` |
| First seen | `2027-01-02 05:19:12` |
| Reporter | `TheScriptGuy` |
| Tags | `Aisuru, arm, elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `372dfe48956662257134b7d404bdb66b` |
| SHA-1 | `82701b22300171984e290e24e4258f5c043f741f` |
| SHA-256 | `ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4` |
| SHA3-384 | `f6df754436ecdb054af67c3178c0e8d8bb4a22c600e1276a0e1128b65b0cad8282ac2da5a32bc3ed1792f71269b32418` |
| TLSH | `T148840761B880CA81C2D42A79B75D8388331F2B78D6EEB215DD11FF34579AC478E6ED42` |
| SSDEEP | `6144:rXoN3G9YJkVKX6xXkaV3tlalq0qeQedg8/Y3OLaUnmN5AXNNKsiUr0:k2OiKgXznodZZgAY3amNeXNN9r0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_ebfe0fba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4"
    family = "Mirai"
    file_name = "sample-ebfe0fba7ef3"
    file_type = "elf"
    first_seen = "2027-01-02 05:19:12"
  condition:
    hash.sha256(0, filesize) == "ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4"
}
```

### Sample 38: `b384e3f4720acde6`

| Field | Value |
|---|---|
| SHA-256 | `b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e` |
| Family label | `unknown` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2027-01-02 05:19:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb25baf7932f909a360378f37e80a59a` |
| SHA-1 | `dcfc7e70b0676dff1e839b968d3a8a1349bc60ba` |
| SHA-256 | `b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e` |
| SHA3-384 | `8bbd212a637de1f3befe257f80809b1a921acaf18d239312e2f57b08aa5b592c2b1cfd1ca9b6f9e47577c6543f493476` |
| TLSH | `T1BCE3CF94F480CE64CAD020BEFF6D468C73434F2DF6E97202DA117A7975AB9664F3A502` |
| SSDEEP | `3072:CUiBI4ckMWFifvyNyQeGdZFtxRWkbFnMDm4d4rIwqewqodNbdyF5Ul:Chhckbin0yhw1vJnMqTIHewqodNbMF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_b384e3f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e"
    family = "unknown"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2027-01-02 05:19:04"
  condition:
    hash.sha256(0, filesize) == "b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e"
}
```

### Sample 39: `d02ef4c31b49870a`

| Field | Value |
|---|---|
| SHA-256 | `d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a` |
| Family label | `Mirai` |
| File name | `sample-d02ef4c31b49` |
| File type | `elf` |
| First seen | `2027-01-02 05:18:10` |
| Reporter | `TheScriptGuy` |
| Tags | `Aisuru, arm, elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8ba6364f0d2acde52ac730287f6f639` |
| SHA-1 | `031a65f73924cbe55144eeeb89f65cc1518a5f36` |
| SHA-256 | `d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a` |
| SHA3-384 | `d1b66b511fa2686e2780bdabeb45f246171456dc116a6de3769f62e8061cedf7abb8c1cc9a5b99cf5d95a72ee3e4fae3` |
| TLSH | `T15C444A42E840D951E7DF0A78BA7D118C731A236CDBEF33219D504B2437BBC5A5A6E9C2` |
| SSDEEP | `3072:xSNsWAKJNOayc/oHrUi3OgXGibKiuIysl92x7ZR6Ejm64Am3VHFUXomtPveTjQOP:sNxTJNnBKX3ysva6Ejm3jVXjTl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_039_d02ef4c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a"
    family = "Mirai"
    file_name = "sample-d02ef4c31b49"
    file_type = "elf"
    first_seen = "2027-01-02 05:18:10"
  condition:
    hash.sha256(0, filesize) == "d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a"
}
```

### Sample 40: `5f93b316bef4ebf8`

| Field | Value |
|---|---|
| SHA-256 | `5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913` |
| Family label | `unknown` |
| File name | `5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:10:47` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `453e793a6689a109388ba5fb759d0ffe` |
| SHA-1 | `34e77ed94dcd652710042c22111c4a8dbff2e935` |
| SHA-256 | `5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913` |
| SHA3-384 | `bdf47aa0c6dc3b71641bcee8f39e713c5d04f8cff9146ba61292b305f672ad7e3604666292e3977fd5c081a7bb74ce89` |
| TLSH | `T1DE1733A523309D30D7277D3755CD602AB0B88E53B6025D2A35EEE22A0F86D9AD773D0D` |
| SSDEEP | `393216:+5URNiUNsAs9NzcBwDCiS1fggQgmeN1UeKJzODh0ay3ysF46fqR713tVDEG:WUniUB4zekC1fnQcNCBzYhRmlfY13t1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_5f93b316
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913"
    family = "unknown"
    file_name = "5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:10:47"
  condition:
    hash.sha256(0, filesize) == "5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913"
}
```

### Sample 41: `d7a48b322e289def`

| Field | Value |
|---|---|
| SHA-256 | `d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e` |
| Family label | `unknown` |
| File name | `d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:09:59` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8123cc23890a4c0369e8a50b54bd6c1e` |
| SHA-1 | `fcffb85d0a87c66a6dddaaf97e0ed2feee0ad6c5` |
| SHA-256 | `d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e` |
| SHA3-384 | `e6020e3156d4f32c4155c1afc98ed587c587f9bfd4a20390267202bfbb0e3953eeb9756b7544863c2465a1dac2f01daa` |
| TLSH | `T1C31733BC271B1C98EB13B37D72E5019487B6F135928553EA3A5C30829B4FE98F206ED5` |
| SSDEEP | `393216:S6ZKtY6PJDLOLWe83fxIPN5U/qR9oeOlbWCDA64uNUET:/KtPJDL/e83Zd3jDhj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_d7a48b32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e"
    family = "unknown"
    file_name = "d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:09:59"
  condition:
    hash.sha256(0, filesize) == "d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e"
}
```

### Sample 42: `1e9ee83e49517ac1`

| Field | Value |
|---|---|
| SHA-256 | `1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df` |
| Family label | `unknown` |
| File name | `1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:09:11` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c5ec6f4de7959a403b4d246ac35a9db` |
| SHA-1 | `934770cf6fbb47da7c9b7686856c681f86f5a6ac` |
| SHA-256 | `1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df` |
| SHA3-384 | `4ef19ed147346287bdcc44e6c9909b3ea696ba8bfea67fd869fa4fc7155b706cd60226519e45d2777ffef1a1bd3feeec` |
| TLSH | `T18C1733B9A53529D8CF293AB341B9FAC6B7A58646E20643F43D7D1DE7CF56848E040F02` |
| SSDEEP | `393216:yDUCikkR1FwFH9Y3H327kvZTvi5afiW5ZsjEEv:y5Q1eTYXkoT7Kgaj5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_1e9ee83e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df"
    family = "unknown"
    file_name = "1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:09:11"
  condition:
    hash.sha256(0, filesize) == "1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df"
}
```

### Sample 43: `e9d33bb2d64fdf96`

| Field | Value |
|---|---|
| SHA-256 | `e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95` |
| Family label | `unknown` |
| File name | `e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:08:32` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf4674fff6b8c1c41782a50c3b6dfe2b` |
| SHA-1 | `974c7e330527d22083c44588435ce1605830d7d8` |
| SHA-256 | `e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95` |
| SHA3-384 | `656d4221d4963c37e4adeec2bfb7fd4dcdcb792ab42e8e9a3bf2d9bad2a4e6f92ca3ad82d1797d82cb82107928387b18` |
| TLSH | `T1E11733EB93464F98D62A5E7B1F9FFD274F228C5297024A187F0E18CB8B6C6518FC1449` |
| SSDEEP | `393216:3lxozXbrV61bPTVRtEVQZXHUyu56spLpHfLEREG:VyvR6RPBRx/sFpDEl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_e9d33bb2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95"
    family = "unknown"
    file_name = "e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:08:32"
  condition:
    hash.sha256(0, filesize) == "e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95"
}
```

### Sample 44: `654ae74faacec45f`

| Field | Value |
|---|---|
| SHA-256 | `654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb` |
| Family label | `unknown` |
| File name | `654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb.apk` |
| File type | `apk` |
| First seen | `2027-01-02 05:07:44` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `23952aa95d59dbc62460d6e77966f696` |
| SHA-1 | `3c9437644fc4f4a8ae2c77bdca0f130a4d4d4e7d` |
| SHA-256 | `654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb` |
| SHA3-384 | `20a4b5c33acc36dfe091fd3361bce31299bf6e0f7dd45745bd524d6acfb2a9f189832b151097d4b2bb738eccca23048a` |
| TLSH | `T1AD67236BFB84A97AC4FAC33508356311A81F8C358F5386C79904733978B76D85E99ACC` |
| SSDEEP | `393216:tZfsC6bPHT79JsmviZRKTe1yNcjN8c/jCpV7S3SYzjCFf7Xkwfrjm7MedF4dXEIV:tJ+HTYRL82x27SdzjCFfowjj3doGb5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_654ae74f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb"
    family = "unknown"
    file_name = "654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:07:44"
  condition:
    hash.sha256(0, filesize) == "654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb"
}
```

### Sample 45: `3147b5382eb185bf`

| Field | Value |
|---|---|
| SHA-256 | `3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1` |
| Family label | `unknown` |
| File name | `3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:56:10` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddc65cd53e812e2ef7f1caef7809b30a` |
| SHA-1 | `d86b8fbe00adfd6a0b27cc3f523b15ba10d1b5a9` |
| SHA-256 | `3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1` |
| SHA3-384 | `c1b861635a96d1c45cd607878eab5eefaff191d28d3066b216f172f575f11e2e09839cd73ebbd59e22b12d7d3f3fb8a6` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T11F183307BE9155E6D495A731C8AB5222B731BC0CB73233E36E90B6782FB57D068B5B10` |
| SSDEEP | `1572864:8k6AhCUbcqX6ekBfL89qYiGOcykXshu+m4srnrcL78Qfn+nA+r+guw:V0ZpeOLbrRm5rvQfn+A+r3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_3147b538
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1"
    family = "unknown"
    file_name = "3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:56:10"
  condition:
    hash.sha256(0, filesize) == "3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1"
}
```

### Sample 46: `06e3ac8ba61b1fa9`

| Field | Value |
|---|---|
| SHA-256 | `06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e` |
| Family label | `unknown` |
| File name | `06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:55:58` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4983e2fe6533887c64d6490c313e37f` |
| SHA-1 | `34547c391baee5dbfa62663cf4f3aea39465d649` |
| SHA-256 | `06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e` |
| SHA3-384 | `6bdebea71289e6b7fabed200a28637fc7c3eca61e691ff250c6f285fd7dd4ec82961296b1c43a3d3c4396f5caa09dc10` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T115183307FE9155ABC496D731C4AB5222AB357C0CBB3233D35A90B6782FB67D168B5B00` |
| SSDEEP | `1572864:8ozgM6bd0STrHtR8NzmA9oNEQlR2aqS4S0+La2nN++lXAZ03W3bL:AbdX338NzhuNEK5oWRBd2hLL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_06e3ac8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e"
    family = "unknown"
    file_name = "06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:58"
  condition:
    hash.sha256(0, filesize) == "06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e"
}
```

### Sample 47: `767ed76524628075`

| Field | Value |
|---|---|
| SHA-256 | `767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea` |
| Family label | `unknown` |
| File name | `767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:55:48` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c4dedc8d5291ca96ba0493243ed0829d` |
| SHA-1 | `7ef7886cf0e04982c1f5e72fbd5df977322a666a` |
| SHA-256 | `767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea` |
| SHA3-384 | `cbae9420baa1dcbfa4ae2cd549f12aa48478d0237b46c9b9f2507a899d40032d53480851c219ae087b2ea0ea12574a9f` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T161183307FE9115E6C492A731C8BB5222AB317C4CB73273E72A50B6782FB57D169B5B00` |
| SSDEEP | `1572864:8hoNxCVqqOfAo9rxiPoV7TZu4dbBLz24fXMbHRwVvTTaJ7q2BK+FNrBcrhaF1Sa:tqsrxTV/Zu4dbBG4fMbHRwKFNrC43B` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_767ed765
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea"
    family = "unknown"
    file_name = "767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:48"
  condition:
    hash.sha256(0, filesize) == "767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea"
}
```

### Sample 48: `09b79819868785e7`

| Field | Value |
|---|---|
| SHA-256 | `09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6` |
| Family label | `unknown` |
| File name | `09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:55:40` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5418deb6ff8af09f0eefc5eab78d41cc` |
| SHA-1 | `cb6f1e9788e4a430b4bf667cb02981ea7faa6995` |
| SHA-256 | `09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6` |
| SHA3-384 | `03547abfa9d64733893c913ffef7683b5696585cfbdec5eb26a5af6ed099c8294b6b5654d8a6749692243324f5568de5` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1A0283307BE9115A6C496E635C8BB5622BB757C4CB73273E31E90B2782F717D068B8B10` |
| SSDEEP | `1572864:8Wmu3l7UgFCXJtgy6o15JZ5r0AOFY1RypYR/TKgoXE/Uh6hmE1j0OjhWTAY1yZVi:eq7R0ko159ROW1EpYlTfoXEcgh119NWz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_09b79819
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6"
    family = "unknown"
    file_name = "09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:40"
  condition:
    hash.sha256(0, filesize) == "09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6"
}
```

### Sample 49: `8b9389c7b8125007`

| Field | Value |
|---|---|
| SHA-256 | `8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21` |
| Family label | `unknown` |
| File name | `8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:55:28` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `372a5419624458c4c1ec438d2a397875` |
| SHA-1 | `8db5b8f57899a2d4a4c9b2ee2ec85a9b3c47369b` |
| SHA-256 | `8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21` |
| SHA3-384 | `aa43e88e66a49b9c601019f218e908578a098a56a991fb430c8bb72c290eb06d1d4c72ec7c951e3412cd0ad8894c5609` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T105183307FE9115AAC496DB31C4AB1222AB71BC4CB73133D76E90B6382F767C069B5B44` |
| SSDEEP | `1572864:8fVgG57jiNvdUu9kIaL1MxUhFBaJCTJx96QeLNlCdYSsS3PfnmUBFLjWyHNM:AVgG5yHUuZOhFOeB2l2JfnmUv7Hi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_8b9389c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21"
    family = "unknown"
    file_name = "8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:28"
  condition:
    hash.sha256(0, filesize) == "8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21"
}
```

### Sample 50: `5fa151417303bbd6`

| Field | Value |
|---|---|
| SHA-256 | `5fa151417303bbd67bfff853f55143d9f55fa09ecb28ccce30d28676f727a092` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-02 04:45:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b0f77ad3281c4d06f35aefd31694b84` |
| SHA-1 | `99c5c91c077d908e2200c253425bc9cde71871d6` |
| SHA-256 | `5fa151417303bbd67bfff853f55143d9f55fa09ecb28ccce30d28676f727a092` |
| SHA3-384 | `74f28f842bb090bc4dc17ff5827a6b7069be9d668d2cb783dc8e0a244bc027a00b1d2826c2b61657f6e062f03cc3527a` |
| TLSH | `T1E6556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSe:SDjxB4m5n8XlaPWi+d+a4TjxQP4M` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_050_5fa15141
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fa151417303bbd67bfff853f55143d9f55fa09ecb28ccce30d28676f727a092"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 04:45:04"
  condition:
    hash.sha256(0, filesize) == "5fa151417303bbd67bfff853f55143d9f55fa09ecb28ccce30d28676f727a092"
}
```

### Sample 51: `dd422ec987ec7d75`

| Field | Value |
|---|---|
| SHA-256 | `dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e` |
| Family label | `unknown` |
| File name | `dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:41:29` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eceeb401db6fae6fcd9b13f61faf74b0` |
| SHA-1 | `5271606d53b149cc035849d0cedc288024b10f96` |
| SHA-256 | `dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e` |
| SHA3-384 | `3e600bf12e78f0ef85ccc694441d640e0d1debd9fe354c6aa139cc5255760934ec947a58a0f535bbf3a0ab133ff72962` |
| TLSH | `T1CA1733D99E1334FAFFD658B721B626311C11A07E486164D8B78DA2B0EF474F7A6307A0` |
| SSDEEP | `393216:nx53OStoElv8ZRVJRNKZynKmEHyZxffVLSSJAJoWqiJE7:n33zNEZvZnKhOfVLOJnQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_dd422ec9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e"
    family = "unknown"
    file_name = "dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:41:29"
  condition:
    hash.sha256(0, filesize) == "dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e"
}
```

### Sample 52: `881c223aaecade61`

| Field | Value |
|---|---|
| SHA-256 | `881c223aaecade6120549a493a719e4c3b1f4a422ac7ad669edd463c52c06673` |
| Family label | `RemusStealer` |
| File name | `loader.exe` |
| File type | `exe` |
| First seen | `2027-01-02 04:36:36` |
| Reporter | `offse7` |
| Tags | `dropper, Electron, exe, NSIS, Remus, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9bcb18039c20c1190f721f11b09c183e` |
| SHA-1 | `30e3aa729881cc87fb6103714af6e52c2360c021` |
| SHA-256 | `881c223aaecade6120549a493a719e4c3b1f4a422ac7ad669edd463c52c06673` |
| SHA3-384 | `92d563a4c647c5e029786ea1634d965d2af084d25ae7b9d4a233a2e11d0e3e808f0d242f3f09802c975fda764650078f` |
| IMPHASH | `b34f154ec913d2d2c435cbd644e91687` |
| TLSH | `T1B338339E7E71E12FE413E473D41442F9A1AAF145D7338BE2213B598DFCF2601A6489E2` |
| SSDEEP | `3145728:mYTm4vHgS663hFt98239NYJo+sUifljLcs22/:9C4oSN19NYJoxZ` |
| ICON-DHASH | `0028645468300000` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_052_881c223a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "881c223aaecade6120549a493a719e4c3b1f4a422ac7ad669edd463c52c06673"
    family = "RemusStealer"
    file_name = "loader.exe"
    file_type = "exe"
    first_seen = "2027-01-02 04:36:36"
  condition:
    hash.sha256(0, filesize) == "881c223aaecade6120549a493a719e4c3b1f4a422ac7ad669edd463c52c06673"
}
```

### Sample 53: `3c95fd4ccd7fbda5`

| Field | Value |
|---|---|
| SHA-256 | `3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822` |
| Family label | `unknown` |
| File name | `3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:35:49` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f79cada4c2d5aeb1ca3b3556c5ad448a` |
| SHA-1 | `8da701b7eff58f48ee8e09dc3f28af29a9091449` |
| SHA-256 | `3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822` |
| SHA3-384 | `1ad8abba0642dd7934e49a70a29e1068b68141d5f84029d27a0b1211cb4c50b265843339a5b3c5d73c95a5d014937b86` |
| TLSH | `T19F173324866AFD20CF2D6B35C8DA70D01591D3822E4AF1BF7D2E11B71F9656A4C82CDD` |
| SSDEEP | `393216:0jZbI4QWw/SAeA4ZrKdmlC8qiTS48YXbjOUwy46tn2HE9:aAWySeolvq7YXbjOo7n28` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_3c95fd4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822"
    family = "unknown"
    file_name = "3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:35:49"
  condition:
    hash.sha256(0, filesize) == "3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822"
}
```

### Sample 54: `1e385542bd52f023`

| Field | Value |
|---|---|
| SHA-256 | `1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558` |
| Family label | `unknown` |
| File name | `1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:34:36` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3745ad10ed2d9c771d6b98aefd86aaaa` |
| SHA-1 | `5a73aa91789985c3248ff6798d4717cdb0e7157f` |
| SHA-256 | `1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558` |
| SHA3-384 | `47ca6dd10bf6b7cd0e99c9810b0199983a1a12f37a02bf11ac64f21f888d0b81c2173222b7258846a34f3710cff1af11` |
| TLSH | `T10DC622A1B270555AD1F4357978FB8A40F72DADBCD1CA6A02070C32B56DFA2F07DA12C6` |
| SSDEEP | `196608:ihRkPY45v6d8QR9i2sGsqk/x9ia8rbziby2c/XwmpAXS82dWz:iYPZI8Q5sVzia8rPnQDz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_1e385542
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558"
    family = "unknown"
    file_name = "1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:34:36"
  condition:
    hash.sha256(0, filesize) == "1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558"
}
```

### Sample 55: `c26e109aa815d9b4`

| Field | Value |
|---|---|
| SHA-256 | `c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907` |
| Family label | `unknown` |
| File name | `c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:33:28` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a41baeffafbb47881361280cd2529475` |
| SHA-1 | `2102894f4002df196bf2daf27905d6c46a55cf4c` |
| SHA-256 | `c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907` |
| SHA3-384 | `74797cdfd2c82ca1e6708ee260830256dc80ff42770afa61faf360a4a75acaac882ec681b66b3cc9e2d853f4edb6b4a7` |
| TLSH | `T17017331A35B54421F91298BF30C5DE0EF1509097851451E2BF2FBB628FECBE9E18B6B4` |
| SSDEEP | `393216:YhKYiTa7NwO6RNDFM1xLAikvJIrtiS6uAZsUL/iEw4A5S3Znk54i8OiEX:YCa7NwrRtvikCiHu+XBwdXZ8Y` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_c26e109a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907"
    family = "unknown"
    file_name = "c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:33:28"
  condition:
    hash.sha256(0, filesize) == "c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907"
}
```

### Sample 56: `a1b9ab96491639ab`

| Field | Value |
|---|---|
| SHA-256 | `a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738` |
| Family label | `unknown` |
| File name | `a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:25:10` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6737035902481fa28650627362cbed1a` |
| SHA-1 | `c50dffff02a3763b5ae18ca345bb19bb8ea8e48f` |
| SHA-256 | `a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738` |
| SHA3-384 | `6681d7d28361e160bfc92de23fd3f8e3b302eb177feca6e43d8e998544acb0c424550d443fe712bd2aa136ac9c8429d9` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T154183317BEA084E1D0AADB3985AA5256B721BC4D8B3137D32E506B387F773D02D75B08` |
| SSDEEP | `1572864:4GM0BQlChY34zefhu+MlBkkIAhaky13iWDd+zAOhbj6of5NbFb1Pzw:4GkCaCSizkOapLd+fTBNbJ1Pzw` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_a1b9ab96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738"
    family = "unknown"
    file_name = "a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:25:10"
  condition:
    hash.sha256(0, filesize) == "a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738"
}
```

### Sample 57: `1d6b6cafd59988ed`

| Field | Value |
|---|---|
| SHA-256 | `1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c` |
| Family label | `Sliver` |
| File name | `1d6b6cafd59988ed.bin` |
| File type | `exe` |
| First seen | `2027-01-02 04:23:36` |
| Reporter | `Tuxxin` |
| Tags | `exe, sliver` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d65018bae19a687e2b843141ed227c4c` |
| SHA-1 | `4eacaefc05dd012aa24761cfaff53841ab3ce164` |
| SHA-256 | `1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c` |
| SHA3-384 | `55bdf37729065b1463946cc35dc7512e689e86f735d6281697890550d7b5297409a4f5f4b596c9fe66539f7d8aee562d` |
| IMPHASH | `c6fb30ad4dce883317a7260ffcbc1a17` |
| TLSH | `T19CE61815FE8B61F5EA0B88301197726F67301E058B38CFD7EB447A65F9372A2293A315` |
| SSDEEP | `196608:gNhDZ6KcLexjQNgs3rLJPFkBevR6ypM5yW:gFGLAjQNtLJPFkBNuM5yW` |

#### Technical Assessment

- The sample is tracked as `Sliver` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Sliver_057_1d6b6caf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c"
    family = "Sliver"
    file_name = "1d6b6cafd59988ed.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:23:36"
  condition:
    hash.sha256(0, filesize) == "1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c"
}
```

### Sample 58: `0894f25742f62024`

| Field | Value |
|---|---|
| SHA-256 | `0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79` |
| Family label | `Mirai` |
| File name | `mirai.x86` |
| File type | `elf` |
| First seen | `2027-01-02 04:06:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e90efd9a0292cd8910d277ccdced7e5` |
| SHA-1 | `9ab97387989a03ef034a99cd4a9b2558f88a1d6d` |
| SHA-256 | `0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79` |
| SHA3-384 | `70aa53a8ada93ef2f81c7d74309421323a0411947a94ee57dda68c2b6523983b7a1edb97493a2acbb7b326b15520fd1d` |
| TLSH | `T10B334BC4E543DAF2D8520630207BFF339A76E6FA2114F947D3A89933BD46602A426E5D` |
| TELFHASH | `t19711c6771e320cfcf3d26894c31e66e2495bd577966173a49171d41427a1fc1a0b9c3d` |
| SSDEEP | `1536:KfjEDpevUolkbk+zvaL3wtSDiIxPMcxOo8o7CxyYx+g:KfjEDpevupnOiIGc98cVYx+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_0894f257
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79"
    family = "Mirai"
    file_name = "mirai.x86"
    file_type = "elf"
    first_seen = "2027-01-02 04:06:04"
  condition:
    hash.sha256(0, filesize) == "0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79"
}
```

### Sample 59: `cddf461f2491e2d1`

| Field | Value |
|---|---|
| SHA-256 | `cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7` |
| Family label | `unknown` |
| File name | `cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:03:56` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e70d15175a1b13d7e1c1850301e974a` |
| SHA-1 | `844133ca2c01f2dfe868650d63c42e123863fc14` |
| SHA-256 | `cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7` |
| SHA3-384 | `18edf852a400b6d20d6603c4b71bbd19a4b82b14b526ff6001b55d0eff6a3f107c07955f314595e47b1bade3960f4601` |
| TLSH | `T14C672357FBC49CBAC8F283350876672565879C21DB53E6CB9954323828B73D02ECADD8` |
| SSDEEP | `393216:Ku+B/4WQq4h+DmdjN2V8SDWYpHFX1+ldscbimKOGshjdEbM/WyMGsMgDIdMPkLeg:Ku6/4WQ1EDmbm8splwimbHsMg0eWmy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_cddf461f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7"
    family = "unknown"
    file_name = "cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:03:56"
  condition:
    hash.sha256(0, filesize) == "cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7"
}
```

### Sample 60: `8b1f2aac7857b9da`

| Field | Value |
|---|---|
| SHA-256 | `8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa` |
| Family label | `unknown` |
| File name | `8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:01:59` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0f63734e1a27728be0b0fe5ae312bb80` |
| SHA-1 | `eb435d83b1ca65bf0c0c19ca6bcba3cf0bbca8a8` |
| SHA-256 | `8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa` |
| SHA3-384 | `28e1cf565ee76e14fbd0127fb794bbbea1f9c0e9812f12f3a85192a803d28ab40e35426e34420590f45622d6e61717db` |
| TLSH | `T1DD173325279CCA48CCD5253D11C2A5D7F3A8E1270C8163267EBC696AEBA6C0DD77CDE0` |
| SSDEEP | `393216:ldpWI1sIVMn2TlV1NmA09GQRayMJf93JkQefUxkFGwJs//C2E9:TII13VvTlV1pVJfFKQmUxg9s/u` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_8b1f2aac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa"
    family = "unknown"
    file_name = "8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:01:59"
  condition:
    hash.sha256(0, filesize) == "8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa"
}
```

### Sample 61: `4d5eb62f42ab639d`

| Field | Value |
|---|---|
| SHA-256 | `4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1` |
| Family label | `unknown` |
| File name | `4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1.apk` |
| File type | `apk` |
| First seen | `2027-01-02 04:00:49` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba8143424bb23ce70aa80cd682965a78` |
| SHA-1 | `09e6de9a62415c475253af5183f9a788ea960b81` |
| SHA-256 | `4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1` |
| SHA3-384 | `96ef90cd7ca3d79ea56b805eeb96b975e2a24174340d36303ec52559ce91a3f5e88e684534be884c72cd4c969cf2ffdd` |
| TLSH | `T13967239BFB85997AF4F2973149712632EA5B8C358BA3D2479904323878F72D04F859CC` |
| SSDEEP | `786432:Atq5Rbf8dLdKttzR9F1Xlg59RDGW9G5Vs:Akv0ZdolXlgd9WS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_4d5eb62f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1"
    family = "unknown"
    file_name = "4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:00:49"
  condition:
    hash.sha256(0, filesize) == "4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1"
}
```

### Sample 62: `412957d92b1253df`

| Field | Value |
|---|---|
| SHA-256 | `412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7` |
| Family label | `unknown` |
| File name | `412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:58:58` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `89c37d0e55e2e0f55641d9cc5b6da752` |
| SHA-1 | `fbb251c9ec6d4b7836ef98d009ba67d2bb68eb16` |
| SHA-256 | `412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7` |
| SHA3-384 | `cc4e340155f66bfb2a35442f7a3dd3a4f86e8d40bd88cec7a78141430db9ef3287ddf10e80d365a64be480f1ca11df00` |
| TLSH | `T1F51733623572DA30CB876AF5ABF13A6054D25D07400AF3783A8D97564FAF4E6E1F4322` |
| SSDEEP | `393216:jPlrvGcc3i05D83u1cuTnJKDykGKLlEllqYT2poEWutEeoKUyI0/hEN:j9r7YiMw3fuTK3GKLakpHo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_412957d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7"
    family = "unknown"
    file_name = "412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:58:58"
  condition:
    hash.sha256(0, filesize) == "412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7"
}
```

### Sample 63: `6dd9d87e4e306c10`

| Field | Value |
|---|---|
| SHA-256 | `6dd9d87e4e306c10e7035ceb98d4ea825e38011b35cdee589999f399571fbf88` |
| Family label | `unknown` |
| File name | `gdxzzm` |
| File type | `elf` |
| First seen | `2027-01-02 03:58:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a0fd068481ae22c0d541cdace52fd14` |
| SHA-1 | `56ba903f49e680ae8a19100e4d3cc79449064407` |
| SHA-256 | `6dd9d87e4e306c10e7035ceb98d4ea825e38011b35cdee589999f399571fbf88` |
| SHA3-384 | `b55b34951cd49236248b999d822e53816dc1d685e5648dc50fc041b62367dfbc3d53dd04f42230938fca2251679cdd37` |
| TLSH | `T10736D657E8B950E8C0EED579C776E613BEA13889433833E75FA19A101F16FE0A1B9710` |
| TELFHASH | `t129529a714abc35b5f2a6d911f363b5f492372ca162f834b01067a985ffc1e801caa877` |
| SSDEEP | `49152:RM/ZqsMB37fh/zrsuV8jEt05EFoBp3i9PY0QAejeT5qkiPZ37E8YVLH4t6uJTQe+:RMsssGGNqPhEf0TQe8xKRQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_6dd9d87e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6dd9d87e4e306c10e7035ceb98d4ea825e38011b35cdee589999f399571fbf88"
    family = "unknown"
    file_name = "gdxzzm"
    file_type = "elf"
    first_seen = "2027-01-02 03:58:03"
  condition:
    hash.sha256(0, filesize) == "6dd9d87e4e306c10e7035ceb98d4ea825e38011b35cdee589999f399571fbf88"
}
```

### Sample 64: `616b632bb21fe5b9`

| Field | Value |
|---|---|
| SHA-256 | `616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a` |
| Family label | `unknown` |
| File name | `616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:54:18` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e12173a008e9884a7eb6ae2fe083bada` |
| SHA-1 | `0dd72b1d06696c0a21df9bff29793865fcf46603` |
| SHA-256 | `616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a` |
| SHA3-384 | `085fefc8326274aa18f16b9e7e2c0fb521b6c0d5a833de9bc00075f8d31c6cd9ceccc6b9d17a0ed80a96d893c8a96c29` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T18B183307BDA045F1D0ADE63A85AA521ABB21BC4C9B3137E71D606B743F763D0687AF04` |
| SSDEEP | `1572864:m2lpPLFTdNP5fMsKWeC0TUzi2vAoaZvqSfq2lXAzoSxiaLDa0DxuvEj89D:xDPHNxMsKHyiEaZbQTioad9D` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_616b632b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a"
    family = "unknown"
    file_name = "616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:54:18"
  condition:
    hash.sha256(0, filesize) == "616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a"
}
```

### Sample 65: `e52ee6f2e4c7cc02`

| Field | Value |
|---|---|
| SHA-256 | `e52ee6f2e4c7cc02a236e276c270f58b82f4b1dc977147efad1efd5b04b8e55a` |
| Family label | `unknown` |
| File name | `launcher-x64.exe` |
| File type | `exe` |
| First seen | `2027-01-02 03:51:53` |
| Reporter | `josie` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3faeaf81aeda86b288e2be988319bd1` |
| SHA-1 | `31b247f5750520e8d37abe1e5dee3f39f715fb2e` |
| SHA-256 | `e52ee6f2e4c7cc02a236e276c270f58b82f4b1dc977147efad1efd5b04b8e55a` |
| SHA3-384 | `0967af9eaf67f5caafd0fbda249f5b19e913e26b5caaa8632683f9c3219727091eaa9f7c6f53472c0dc9cc65f5398f55` |
| IMPHASH | `e424f518899821440aee8b4fd9c6b8d8` |
| TLSH | `T12207CFFBF7B5F1DE76643B60595110604B2A8F0AD9363FBE6077E0C89246A872BD180D` |
| SSDEEP | `49152:UXTpRXmhkHr++g2xPPv3Grkh0dGe2s3BjZzuiuNMLTsW/knPr:yuGPWNZzuXNMns4gP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_e52ee6f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e52ee6f2e4c7cc02a236e276c270f58b82f4b1dc977147efad1efd5b04b8e55a"
    family = "unknown"
    file_name = "launcher-x64.exe"
    file_type = "exe"
    first_seen = "2027-01-02 03:51:53"
  condition:
    hash.sha256(0, filesize) == "e52ee6f2e4c7cc02a236e276c270f58b82f4b1dc977147efad1efd5b04b8e55a"
}
```

### Sample 66: `0d46d79bd04e0506`

| Field | Value |
|---|---|
| SHA-256 | `0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2027-01-02 03:37:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b47428ab15baa329a6be1ef1fa536c8` |
| SHA-1 | `d2e895911cf153e52efec8d143baae700efe49f5` |
| SHA-256 | `0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1` |
| SHA3-384 | `fea57bacab35d348d61f518a8cf0de101e5110430dabd5ffd9f3264223863496f4f0319e1441b19df2811002e33f77d5` |
| TLSH | `T17FA35BD7F400DD7DF80ADB4B8993490A7274E3614A831F36626B7967ED7A0A40873EC6` |
| SSDEEP | `1536:xrBZiV1FHRHm7RQ5NwR9LLgNVSBjRDWHmdu8hpqhE0Xi+Ltmqws7vClIsrpYb:oX5mRqNSRDWHmdDlAEqZw4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_0d46d79b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2027-01-02 03:37:03"
  condition:
    hash.sha256(0, filesize) == "0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1"
}
```

### Sample 67: `bd16bf11790bac88`

| Field | Value |
|---|---|
| SHA-256 | `bd16bf11790bac886da7c60b99c18c3294ee6d1bc978ab02bf59652153a2a4a1` |
| Family label | `unknown` |
| File name | `loader.sh` |
| File type | `sh` |
| First seen | `2027-01-02 03:32:05` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c091a160d59b97a3e76b66506a1f0cf` |
| SHA-1 | `8166a84071a9b8da454d56daddef9a427ac67fcc` |
| SHA-256 | `bd16bf11790bac886da7c60b99c18c3294ee6d1bc978ab02bf59652153a2a4a1` |
| SHA3-384 | `d5ff6c4eac573a622db5a7823905b68f02902e4d9b1a62fe7197df1e7461acf71d3be02ca3ccb6787364e8da48fb1670` |
| TLSH | `T1AA43D7E7F5D99A3031B840785BCBB9146B4A2D2785AE39A4F08CB5683F3C614F07537A` |
| SSDEEP | `768:g1KGz0eIbPPpKABUA3KddFbOUZuCOARXQZM:gA3LOCKdfOUofAl8M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_bd16bf11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd16bf11790bac886da7c60b99c18c3294ee6d1bc978ab02bf59652153a2a4a1"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2027-01-02 03:32:05"
  condition:
    hash.sha256(0, filesize) == "bd16bf11790bac886da7c60b99c18c3294ee6d1bc978ab02bf59652153a2a4a1"
}
```

### Sample 68: `896d066f95ed0983`

| Field | Value |
|---|---|
| SHA-256 | `896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99` |
| Family label | `unknown` |
| File name | `896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:29:34` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c187d2be26870919c3a020dc0b497589` |
| SHA-1 | `be091019566f83566af9f388efbeac65a8a3cfc4` |
| SHA-256 | `896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99` |
| SHA3-384 | `3ff2301db1eb4f24d4bdab6ac45719f3268da0c59c303b42830de1f748abe48bcb3b24449a5453dc735f2a62fa10121a` |
| TLSH | `T1CE1733AA3216C8B6D23732F951E6DC8315C9419EAF23337E753F0845EF46E88E854B91` |
| SSDEEP | `393216:LNWa5THibfkH87FalbkkEW1bxW17aV7ITSx12IclaLYZ31rEn:oibiIH8Ilgkz1bQ12V7KSklaM3E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_896d066f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99"
    family = "unknown"
    file_name = "896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:29:34"
  condition:
    hash.sha256(0, filesize) == "896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99"
}
```

### Sample 69: `24440622301ddd4d`

| Field | Value |
|---|---|
| SHA-256 | `24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31` |
| Family label | `unknown` |
| File name | `24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:28:39` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `481a6603a26dad11640da9db99ceedec` |
| SHA-1 | `2f58e9fae5615106103fc5915f405cab33e05502` |
| SHA-256 | `24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31` |
| SHA3-384 | `43809472308b7eb5d6a03a1e297912f32aae51c340a22f36d2440fa21060f141a9b2b5bc12784ba323b6ba9ca82d3aa8` |
| TLSH | `T1E017334E6007C39AEE3F113200959944650B474F16AE9192B6EFDF2FAFCFA1532E95C8` |
| SSDEEP | `393216:a3B4f4uvXQFPA5qM/AvOKWdFKcswPNtI1dJjY7Eq:UBFuvXH5qMoOrVTNtI5jYT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_24440622
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31"
    family = "unknown"
    file_name = "24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:28:39"
  condition:
    hash.sha256(0, filesize) == "24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31"
}
```

### Sample 70: `a5d2e99cd8416eca`

| Field | Value |
|---|---|
| SHA-256 | `a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23` |
| Family label | `Mirai` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2027-01-02 03:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81632e7877b7741113890ad8aab1f7e5` |
| SHA-1 | `e7b225b4e6a5f521485471c81165e4c142a09884` |
| SHA-256 | `a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23` |
| SHA3-384 | `8bffdd5e7ded5b0aab16c6562a54567aab52872b071d4bab0177e9b1c4dca104e9241b14d6a4fb0ae5b28efda3569613` |
| TLSH | `T1826429673750DFB1D325C23046B383A776F925A126D28545E26DDE093E6038EA82FFD8` |
| TELFHASH | `t1c3717419e63cc9ab94f113909ea52250c587d262b4613b11ef70ce8c867941b6842eff` |
| SSDEEP | `6144:hJYPFS0f4Kzc/EL5faWXnDZuC2kvdjZCuY6m35A5/0505TY9:APFXf4KosLR5XddEXpmyqT0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_a5d2e99c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2027-01-02 03:28:04"
  condition:
    hash.sha256(0, filesize) == "a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23"
}
```

### Sample 71: `127f2eca547ce159`

| Field | Value |
|---|---|
| SHA-256 | `127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a` |
| Family label | `unknown` |
| File name | `127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:27:32` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `281169626447367f8c80bb9f83aa7702` |
| SHA-1 | `559a0c4d17e59243e3e5064ff392894ac3779118` |
| SHA-256 | `127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a` |
| SHA3-384 | `6e60f58e53af6fe545cc31ff1403822ae7a056dc75cac2a7f5dc4f7ea10ea045d705f6a0ac39768b8e38457a2932c251` |
| TLSH | `T11017335800618E1FEDBF09BB67D0DFA74962A32E53010927748F1031FFAA7E69F505A6` |
| SSDEEP | `393216:yJBRzhYqepvWII4zsTpsT8KLDh4poCQ8cozK33AcRjREEp:yHRFtQP/ITOHL14pbtcog3HRjR` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_127f2eca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a"
    family = "unknown"
    file_name = "127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:27:32"
  condition:
    hash.sha256(0, filesize) == "127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a"
}
```

### Sample 72: `a2b66e8d25036372`

| Field | Value |
|---|---|
| SHA-256 | `a2b66e8d25036372086d10066121553500380ab1d1f43c31fb4045e41e78e084` |
| Family label | `unknown` |
| File name | `macho_a2b66e8d2503.bin` |
| File type | `macho` |
| First seen | `2027-01-02 03:27:20` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d45f5d4601fd8443aacc2d9f0982216` |
| SHA-1 | `bca834b5e45eeee33b01b57714c45bdabcfa97a9` |
| SHA-256 | `a2b66e8d25036372086d10066121553500380ab1d1f43c31fb4045e41e78e084` |
| SHA3-384 | `74f7d91cffc5c541c80a435669ad3e68960a1013963f1b8dc92804fd09f97ebcdbac8351324028fa285d01f295076cdb` |
| TLSH | `T1BC2612304B5B6462F04501336DCA4F990A703AB0CD4EE9E64B52E3669F373E372665BB` |
| SSDEEP | `49152:oiWhppD4FjIuu9yWA0IckbcM9SnfWdtQcubAYyGsyYTcM5h:sp1tnf0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_a2b66e8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2b66e8d25036372086d10066121553500380ab1d1f43c31fb4045e41e78e084"
    family = "unknown"
    file_name = "macho_a2b66e8d2503.bin"
    file_type = "macho"
    first_seen = "2027-01-02 03:27:20"
  condition:
    hash.sha256(0, filesize) == "a2b66e8d25036372086d10066121553500380ab1d1f43c31fb4045e41e78e084"
}
```

### Sample 73: `dbdd37a4cfe995bb`

| Field | Value |
|---|---|
| SHA-256 | `dbdd37a4cfe995bbbcfc04df1ee845ebe99f165aa9afd7f648e59f68a07c2619` |
| Family label | `unknown` |
| File name | `dbdd37a4cfe995bb.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:52` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `104ce137c76a19144c3c951ba766da08` |
| SHA-1 | `4a4a064fdc64c9e729c552e3a80d64776cb8dd5c` |
| SHA-256 | `dbdd37a4cfe995bbbcfc04df1ee845ebe99f165aa9afd7f648e59f68a07c2619` |
| SHA3-384 | `f12ad2ed22f474b938865490cbf968581d6fbabc4a340203cd38fd01d63bb491d5d161d5f9015126dfe020ef37d894f7` |
| IMPHASH | `6a60bd9638bdc5cd96410537755aad7e` |
| TLSH | `T12E73E11A72FB6DDDD261EA7080D2EB368B76BD104950072A82B5CB344E703697DB3F49` |
| SSDEEP | `1536:xsdjejIBsRiAs54h/DmX4wQLcW12SheEiZuYQyWIOJJJo:KdqIBMfscyMcW5heayWIOJJJo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_dbdd37a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dbdd37a4cfe995bbbcfc04df1ee845ebe99f165aa9afd7f648e59f68a07c2619"
    family = "unknown"
    file_name = "dbdd37a4cfe995bb.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:52"
  condition:
    hash.sha256(0, filesize) == "dbdd37a4cfe995bbbcfc04df1ee845ebe99f165aa9afd7f648e59f68a07c2619"
}
```

### Sample 74: `ae586cf664d4bb20`

| Field | Value |
|---|---|
| SHA-256 | `ae586cf664d4bb2082dfb6caa3eefdb691628fb56f5c5ad01d148fe1c05e6c9a` |
| Family label | `unknown` |
| File name | `ae586cf664d4bb20.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:46` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fb084dfe71d79cae05a90e111e29b4df` |
| SHA-1 | `f462b6a9778073b503e8111affe46674a511ea46` |
| SHA-256 | `ae586cf664d4bb2082dfb6caa3eefdb691628fb56f5c5ad01d148fe1c05e6c9a` |
| SHA3-384 | `841c556bc5505738bcdd93f9a2acdd66d113cdaa9263c6bd5f95686e853869e53f057e348d80ae03708a8abcb3c0c8dc` |
| IMPHASH | `e333f6c9936353450c150cb0021dd2e9` |
| TLSH | `T194D25A82FE1640D8E415C73A4266A227E47278220B35F4EFD7821E397D60FD29E346D7` |
| SSDEEP | `384:V4jFg3W6PTYLeGkYC8ewHLy3Fpyhg+UJYEteggoKr0saPbn1f0nctmNoKyQCn:V1337JGkY5e6hR7gpsaPb6ndNdg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_ae586cf6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae586cf664d4bb2082dfb6caa3eefdb691628fb56f5c5ad01d148fe1c05e6c9a"
    family = "unknown"
    file_name = "ae586cf664d4bb20.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:46"
  condition:
    hash.sha256(0, filesize) == "ae586cf664d4bb2082dfb6caa3eefdb691628fb56f5c5ad01d148fe1c05e6c9a"
}
```

### Sample 75: `7d27747a43b301ec`

| Field | Value |
|---|---|
| SHA-256 | `7d27747a43b301ec76a1e391335d273b4cf5abb147d89fa72f731e45991735aa` |
| Family label | `unknown` |
| File name | `7d27747a43b301ec.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:39` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba0d5c4baf3a8804116ca6e2b601765e` |
| SHA-1 | `8c0a6267c09c8a4d2afe5d730271061c48855931` |
| SHA-256 | `7d27747a43b301ec76a1e391335d273b4cf5abb147d89fa72f731e45991735aa` |
| SHA3-384 | `7ef5d80bb1a7264b02df79833d25daa926e6de8119304f2f23b138b2dc36600361ea2b44fce03f3eb7a95eaa79dab86e` |
| IMPHASH | `bae6e36cdc63338cc4c1d61d1b5b1a71` |
| TLSH | `T10E050242F69443F8DC68C53C8E725922E1767C054B61AEFFA398261A5E37BE14D3EB04` |
| SSDEEP | `12288:stX126kjTEimVTNaF4HFOR+d8B0tMdbJ8arRkgfVH/st2Z8SLkF+6lWA2+wz6vW5:sO6AEhRgy0gtMdvHktnb++wzGMKS` |
| ICON-DHASH | `2809696969692004` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_7d27747a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d27747a43b301ec76a1e391335d273b4cf5abb147d89fa72f731e45991735aa"
    family = "unknown"
    file_name = "7d27747a43b301ec.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:39"
  condition:
    hash.sha256(0, filesize) == "7d27747a43b301ec76a1e391335d273b4cf5abb147d89fa72f731e45991735aa"
}
```

### Sample 76: `cf5b7985561687c1`

| Field | Value |
|---|---|
| SHA-256 | `cf5b7985561687c13dbee6a467229dda7a2d472bc0ce8f54ebd3d3bc3bebd0c7` |
| Family label | `Meterpreter` |
| File name | `cf5b7985561687c1.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:24` |
| Reporter | `Tuxxin` |
| Tags | `exe, meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `84bae5526cb84a345bb94f37d5c38a28` |
| SHA-1 | `a5e1d509d89076bf8502fc624743ac2dec4cffe1` |
| SHA-256 | `cf5b7985561687c13dbee6a467229dda7a2d472bc0ce8f54ebd3d3bc3bebd0c7` |
| SHA3-384 | `27abfc097bf3f806a23b75291a3fa4fbf9fd429ab66087e776c7d9242a5959c3b99604286da04438d8e7ef6b0f4bc9ff` |
| IMPHASH | `a1bf23d2873e09bc84f44c621351223b` |
| TLSH | `T114447D5A37A408B9EAB7823ECA435A0AE7F178460351D7CF076447AB6F13BD1653E321` |
| SSDEEP | `3072:N8hKaLJW6+oDbuLWCWm44vq1DBKCgbgeuaTzCIwB0dL5AHBfyONqz3xDMLFcOb+5:NGK+tKRTuDBUKHBfvkz3CLmiuSsTP` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_076_cf5b7985
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf5b7985561687c13dbee6a467229dda7a2d472bc0ce8f54ebd3d3bc3bebd0c7"
    family = "Meterpreter"
    file_name = "cf5b7985561687c1.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:24"
  condition:
    hash.sha256(0, filesize) == "cf5b7985561687c13dbee6a467229dda7a2d472bc0ce8f54ebd3d3bc3bebd0c7"
}
```

### Sample 77: `8bf6480a4002b8ff`

| Field | Value |
|---|---|
| SHA-256 | `8bf6480a4002b8ff82818c1bfe8e4a7962ed88ed39c5b1c0d3cdfc6733349b91` |
| Family label | `unknown` |
| File name | `8bf6480a4002b8ff.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:16` |
| Reporter | `Tuxxin` |
| Tags | `exe, rozena` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1817a65b01131affe6c78f33cf7634f3` |
| SHA-1 | `c744eb4b43311e8a9b05a650f423365f2ca32034` |
| SHA-256 | `8bf6480a4002b8ff82818c1bfe8e4a7962ed88ed39c5b1c0d3cdfc6733349b91` |
| SHA3-384 | `97e04939fce093fb3fe149681aa7b7dc469ce6334361a59531f181c43d52fa76a859de60a714f422ad5cb7668d9893d8` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T1F291B6C5F757E6B2EC1C07F500A3B9A4C4682E1882BC9B574FA16F0C3C111AA3D3EA52` |
| SSDEEP | `48:6I7lwe7Xi08ShJdSR1Ig9TPe1YpV1ZsSZIXxhxhwcRaK:Pl1m09rq1Ig9T2Enwp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_8bf6480a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bf6480a4002b8ff82818c1bfe8e4a7962ed88ed39c5b1c0d3cdfc6733349b91"
    family = "unknown"
    file_name = "8bf6480a4002b8ff.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:16"
  condition:
    hash.sha256(0, filesize) == "8bf6480a4002b8ff82818c1bfe8e4a7962ed88ed39c5b1c0d3cdfc6733349b91"
}
```

### Sample 78: `0202d914a865f255`

| Field | Value |
|---|---|
| SHA-256 | `0202d914a865f25523e42dbfe179450b757838af96716c96406df399650d873c` |
| Family label | `unknown` |
| File name | `0202d914a865f255.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:09` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d97b584d0aba97206a9f619266c86bf` |
| SHA-1 | `8d220ced88d15b2bd65ae37f6de3674a6d4a643b` |
| SHA-256 | `0202d914a865f25523e42dbfe179450b757838af96716c96406df399650d873c` |
| SHA3-384 | `7338ef4335c4e2cda6063b9a629ddd9b1aaa678f9eceb4bf9c0d8a914f78e675b5a2baf3494aeb69d85596bf0a7bc3f8` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T11EF162D6A6315DB3EDB907BB8217E2D1A5FEB92083AB0B69150200092482524BA7AE47` |
| SSDEEP | `24:ev1GSkiiljEhljdpFMknehtht6dp5XKy5FQLHtP5IT/BVBQWso1sXpbs7Nf625Wp:qkfjuld5nehthEdfFHaHrWBi2sZY7U2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_0202d914
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0202d914a865f25523e42dbfe179450b757838af96716c96406df399650d873c"
    family = "unknown"
    file_name = "0202d914a865f255.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:09"
  condition:
    hash.sha256(0, filesize) == "0202d914a865f25523e42dbfe179450b757838af96716c96406df399650d873c"
}
```

### Sample 79: `17951b085ae24efc`

| Field | Value |
|---|---|
| SHA-256 | `17951b085ae24efc9a2f5c6d565a9e25c4f6a24de88ffc65f5da476876800ed2` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-02 03:24:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `caa5a3b48d1daed00bcf3b9431c27694` |
| SHA-1 | `4118efd3ea117fc15ecf3b38f5e1305267ad23e3` |
| SHA-256 | `17951b085ae24efc9a2f5c6d565a9e25c4f6a24de88ffc65f5da476876800ed2` |
| SHA3-384 | `ef40068ceb96917f0b52a1d2d3fadc0fa82f4b7bea52010ed62086baef0c353689b9c939a651dbd25921a5127826d2b1` |
| TLSH | `T16C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSO:SDjxB4m5n8XlaPWi+d+a4TjxQP4M` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_079_17951b08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17951b085ae24efc9a2f5c6d565a9e25c4f6a24de88ffc65f5da476876800ed2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 03:24:07"
  condition:
    hash.sha256(0, filesize) == "17951b085ae24efc9a2f5c6d565a9e25c4f6a24de88ffc65f5da476876800ed2"
}
```

### Sample 80: `0ad0b3c920450d75`

| Field | Value |
|---|---|
| SHA-256 | `0ad0b3c920450d758e93c06d29c606ddd6e1810c1d555fe50248d20c8190389d` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-02 03:24:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6278619826d61af6656edf2a92310e20` |
| SHA-1 | `b0dbf7109ae8b1984d51c43e6c5698115758d518` |
| SHA-256 | `0ad0b3c920450d758e93c06d29c606ddd6e1810c1d555fe50248d20c8190389d` |
| SHA3-384 | `8f1fe108679f342d0e2b25f83d2122efee7e486dad819f40bf7635727e2f73b9397cbc242f331958eb697665cedcd192` |
| TLSH | `T1DE556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS3:SDjxB4m5n8XlaPWi+d+a4TjxQP4h` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_080_0ad0b3c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ad0b3c920450d758e93c06d29c606ddd6e1810c1d555fe50248d20c8190389d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 03:24:04"
  condition:
    hash.sha256(0, filesize) == "0ad0b3c920450d758e93c06d29c606ddd6e1810c1d555fe50248d20c8190389d"
}
```

### Sample 81: `76ac7d6017852634`

| Field | Value |
|---|---|
| SHA-256 | `76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be` |
| Family label | `unknown` |
| File name | `76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be.bin` |
| File type | `exe` |
| First seen | `2027-01-02 03:24:00` |
| Reporter | `anonymous` |
| Tags | `exe, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8ba14019068b14bf18ec3916f5574d0e` |
| SHA-1 | `1ec04dc248f0506aaf8f08ddc7c5262ea31177b6` |
| SHA-256 | `76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be` |
| SHA3-384 | `f928d24ed6efa57c77f8715919a03f3a453f9cc3699177d54ce344c4a0ee78281ced5a1fb633943571b7fddcc95964fb` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T17E283317BEA044B2D0AAEA39C4AA1316B721BC4C9B3533D31E606B743F767D06979F14` |
| SSDEEP | `1572864:mM74uGLv9uMrGPYqAGI9j9fTm0S4+WJH7PHZgkpgL0TEPMA5TiBqUvREFGIu4zAO:hRU9Ac9jk0UWd7xgaEPMA5TiBPvRXocO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_76ac7d60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be"
    family = "unknown"
    file_name = "76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:00"
  condition:
    hash.sha256(0, filesize) == "76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be"
}
```

### Sample 82: `2d13fddcc85640e8`

| Field | Value |
|---|---|
| SHA-256 | `2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935` |
| Family label | `Mirai` |
| File name | `MOTH.arc` |
| File type | `elf` |
| First seen | `2027-01-02 03:22:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9a700bafffc29bd322b6dcbc636543a3` |
| SHA-1 | `0a8eb2abbe30ce934b4e84f91169a16fbfbb3b69` |
| SHA-256 | `2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935` |
| SHA3-384 | `6ca41ebc328931f46859ade69a9cfe85c3f85ce5091b591c256432a67652c204da0b6617cafb765552f119f520b6c529` |
| TLSH | `T14014AFB3B3470DE1C94201FC1B939BDE2E2363479DABC8E26C591D795D650CE362A391` |
| SSDEEP | `3072:RoSnpdVk82HNagn+HLgp480CWJf0zLNs4d5Q4gtFueq:RddVkFHNvnYe480CvzLm4gvq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_2d13fddc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935"
    family = "Mirai"
    file_name = "MOTH.arc"
    file_type = "elf"
    first_seen = "2027-01-02 03:22:04"
  condition:
    hash.sha256(0, filesize) == "2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935"
}
```

### Sample 83: `6c684d88bb5ec2a6`

| Field | Value |
|---|---|
| SHA-256 | `6c684d88bb5ec2a620a2daaef000f23d308f20ee249a172f610fea19f7544faa` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2027-01-02 03:21:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2a2243603933e22de0d9df8477de52b` |
| SHA-1 | `1acd0d81780b11edaeb82eff80d82656d56a335d` |
| SHA-256 | `6c684d88bb5ec2a620a2daaef000f23d308f20ee249a172f610fea19f7544faa` |
| SHA3-384 | `1bcd2e102fd2c38aa40ef6dd62b5a61dc5e90c9e686e1c38cf1ce187670448a23db5ff537ca8bb314a0a2f8c83244ef0` |
| TLSH | `T145556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSe:SDjxB4m5n8XlaPWi+d+a4TjxQP4w` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_083_6c684d88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c684d88bb5ec2a620a2daaef000f23d308f20ee249a172f610fea19f7544faa"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 03:21:04"
  condition:
    hash.sha256(0, filesize) == "6c684d88bb5ec2a620a2daaef000f23d308f20ee249a172f610fea19f7544faa"
}
```

### Sample 84: `717e0c03ced1a3f8`

| Field | Value |
|---|---|
| SHA-256 | `717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962` |
| Family label | `unknown` |
| File name | `717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962` |
| File type | `elf` |
| First seen | `2027-01-02 03:19:16` |
| Reporter | `Portfwd` |
| Tags | `elf, honeypot, next-stage` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e66763366a1ad8e62c303fc9a58d0bf2` |
| SHA-1 | `4b7d8daf8916b54e232dd749119c244c8d5fcbb7` |
| SHA-256 | `717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962` |
| SHA3-384 | `0095bce806b61a2b731274a80d47f7a92027ea745f0a9ed21b0a42bb3f3d6f9d419fc7770c696ffd72b0f238431497c1` |
| TLSH | `T183666B13FCA555E9C0AE96308A729653BB717C491B3123D32B50F3282F77BD0AAB9744` |
| TELFHASH | `t1715267754ebd35b5a6a6da10f3a2b4f456371ca562f834f01063a885ffc1e8018eac77` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:cKlw43TOz2/lyav3jPCgqh2fDCTgsknnKD+9uvUtz3pPVFB6h2OuWshWAUrHKPKA:cKP3azF0u+MuTpPVk3HKhqyFaET` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_717e0c03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962"
    family = "unknown"
    file_name = "717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962"
    file_type = "elf"
    first_seen = "2027-01-02 03:19:16"
  condition:
    hash.sha256(0, filesize) == "717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962"
}
```

### Sample 85: `18757845b14651b7`

| Field | Value |
|---|---|
| SHA-256 | `18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5` |
| Family label | `unknown` |
| File name | `18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5` |
| File type | `elf` |
| First seen | `2027-01-02 03:17:44` |
| Reporter | `Portfwd` |
| Tags | `elf, honeypot, next-stage` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17892525ce28e2ef21d67429eed2156c` |
| SHA-1 | `66af8f3038a1f66a0897df952421b9398dfcc62a` |
| SHA-256 | `18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5` |
| SHA3-384 | `2945537d1a7f9ff1be49175ed884a2dc03e64aa65b77c052e64e1d4f27b196e898107c6c47c1331d7a5d6fea669194d9` |
| TLSH | `T1D5664A47FC6925E9C1AE9631CA729653BB717C490B3123D32B90F3292F72BD0A979740` |
| TELFHASH | `t12732457149bc35b5b696da10b363b4f496371ca562f838b11063ad94ffc2e805ce287b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:vciEOcLeL4ZSrcoDlB0GjOJVGcH4BEh2IdoiGz5maZnczJS0Zqa45po45JclIoon:vc1qcJJoU4n8SOIh81Er` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_18757845
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5"
    family = "unknown"
    file_name = "18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5"
    file_type = "elf"
    first_seen = "2027-01-02 03:17:44"
  condition:
    hash.sha256(0, filesize) == "18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5"
}
```

### Sample 86: `a5a689e4258b3312`

| Field | Value |
|---|---|
| SHA-256 | `a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb` |
| Family label | `Hajime` |
| File name | `a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb` |
| File type | `elf` |
| First seen | `2027-01-02 03:17:22` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea00d3b461fd970b7f5d42cd42126dbb` |
| SHA-1 | `ad10c94aa1b09f915cfdfbfc4d8ac791759fabd9` |
| SHA-256 | `a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb` |
| SHA3-384 | `041dccbb41db0aeeb5d767819ab1b28e62a4073e8ab69ebb73e2228f1525f14a9fe8da3d49e1c8eded42b93a9f3d7c1d` |
| TLSH | `T197F020F85BD45E67D9F421BED46D43712702C755D55BF757D01440181C07064AF5E6D0` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqlkAZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqfsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_086_a5a689e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb"
    family = "Hajime"
    file_name = "a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb"
    file_type = "elf"
    first_seen = "2027-01-02 03:17:22"
  condition:
    hash.sha256(0, filesize) == "a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb"
}
```

### Sample 87: `017ecda96eb72b9b`

| Field | Value |
|---|---|
| SHA-256 | `017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2027-01-02 03:16:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88c06124482717f1c3aee4bd2fd8732b` |
| SHA-1 | `8770f7a9a63043730d5d52cb29a8e650490daacd` |
| SHA-256 | `017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3` |
| SHA3-384 | `2c420a9697a26ec201699acadf389e06e00c8e51af8808971d8e68529e45d5bd93ffd8fda6b9a971f0fc706f165dcd8c` |
| TLSH | `T164A34AC5D7CBD2F9E8450A70103AF737A632E63A0124DE97D764ED36EC72602964AB4C` |
| TELFHASH | `t139414cb8ae7608e4b7d06906b20d5772cd3d7b7b256476e309f22a2036d741253bbd38` |
| SSDEEP | `1536:/ibiPVeanyeuAM2Am/Hnk9SjaTPSSYEEwJx/IhmFWzCfQ7lAXfcZaETok5J6hPSZ:/iJQHQS+T6lEEwzwmWzWXfLETl5J6Cj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_017ecda9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2027-01-02 03:16:03"
  condition:
    hash.sha256(0, filesize) == "017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3"
}
```

### Sample 88: `af3522372191cfd4`

| Field | Value |
|---|---|
| SHA-256 | `af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2` |
| Family label | `unknown` |
| File name | `af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2` |
| File type | `elf` |
| First seen | `2027-01-02 03:15:47` |
| Reporter | `Portfwd` |
| Tags | `elf, honeypot, next-stage` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af5f01c67c129663728dce1ff466055a` |
| SHA-1 | `19cadaafda99f8549346eec77c20392a38df8e46` |
| SHA-256 | `af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2` |
| SHA3-384 | `9d02c146531728e7d4efabcbb100ade81654978619b6f3f6591789cc94d343e042075742f44b1aad562becb1f0a6402d` |
| TLSH | `T133665C13ECA925E9C0AED5308AB296537B717C890B3123D32B50F6293F77BD069B9744` |
| TELFHASH | `t1355269754abc35b5b2a6da10f362b4f492371c7522f438b11063ad95ffc1e805ce686b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:b0ngw+x2qbNZVA2/ONGGcEjWj/3tUawTNRHuyzYnwJ4aF5EJy6INUrI+1KlK1Kcz:b062Qn/vyzyw8xIwliBQ4fbEP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_af352237
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2"
    family = "unknown"
    file_name = "af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2"
    file_type = "elf"
    first_seen = "2027-01-02 03:15:47"
  condition:
    hash.sha256(0, filesize) == "af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2"
}
```

### Sample 89: `8ebc5b3b19578af4`

| Field | Value |
|---|---|
| SHA-256 | `8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c` |
| Family label | `unknown` |
| File name | `8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:14:49` |
| Reporter | `tajapps` |
| Tags | `apk, RatHat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `57335a36c582ac80f5aae12526358aed` |
| SHA-1 | `e296b371f81e303c71d06d10b4edc6649cd49443` |
| SHA-256 | `8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c` |
| SHA3-384 | `3d3cc2eb84c920f4f45580e568b2a55941db590f76d5a4a1bcfb55bf1bdc767b1ff2b303ea227a4abbbb51e5d71cf0e5` |
| TLSH | `T1BB672357FF84A8BAD4F29336447AA72165479C208B53D2CB9A14723C28F76D12EC5ECC` |
| SSDEEP | `786432:6IB43ZM5BCaeqmrf3qfyl2zbh8fytSwLVMM:6VpWBCaeVvPl2zbh8fytrJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_8ebc5b3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c"
    family = "unknown"
    file_name = "8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:14:49"
  condition:
    hash.sha256(0, filesize) == "8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c"
}
```

### Sample 90: `ee7e3c158c7320e2`

| Field | Value |
|---|---|
| SHA-256 | `ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3` |
| Family label | `unknown` |
| File name | `ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3` |
| File type | `sh` |
| First seen | `2027-01-02 03:14:30` |
| Reporter | `Portfwd` |
| Tags | `honeypot, next-stage, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5fe457196196a2f1982dd6d04bbf10f5` |
| SHA-1 | `8d2b1f4df9b1c35e653d68e55cfb84c4e5284d5d` |
| SHA-256 | `ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3` |
| SHA3-384 | `631cf0f9b2cd0f092292953af1d84b7cc2ebde5cd3109ce86a27900e39013da34ca07ff7d235669d72e2eedcfb391bed` |
| TLSH | `T1620296E2F674AA3330D5005CAE4849296F8F4E3A16B86C72F185BD14BA7C035B039FB5` |
| SSDEEP | `192:bzlX/4PQZHtaN366a8+e/FJ++XmPcbspOWlqOfoWDSeTij38FCy72c:bYgIFJ+XPceqOgWZxXac` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_ee7e3c15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3"
    family = "unknown"
    file_name = "ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3"
    file_type = "sh"
    first_seen = "2027-01-02 03:14:30"
  condition:
    hash.sha256(0, filesize) == "ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3"
}
```

### Sample 91: `29a894b41297d0fe`

| Field | Value |
|---|---|
| SHA-256 | `29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50` |
| Family label | `unknown` |
| File name | `29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50` |
| File type | `sh` |
| First seen | `2027-01-02 03:13:22` |
| Reporter | `Portfwd` |
| Tags | `honeypot, next-stage, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `527556716bd0939275277756ba72fae5` |
| SHA-1 | `0906b09037ba89d1b2e01932adb6d4ba0cb35dfc` |
| SHA-256 | `29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50` |
| SHA3-384 | `3de0872a3dc16cd01d6a208cb4586fd258c631b81850a2165a9ffaa121406801a48ca1ab52e190a3d72eee139a5c7b62` |
| TLSH | `T1841295F2F6A46A3331E5105CAE4859196F8B0B3616BC7C62F186B904BB7D035B035FB5` |
| SSDEEP | `192:xzEXVMa84nwZHtaN36jax+e/FJ++XmPcbspOWlqOfoWDSeTij3F:xMgiFJ+XPceqOgWZu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_29a894b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50"
    family = "unknown"
    file_name = "29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50"
    file_type = "sh"
    first_seen = "2027-01-02 03:13:22"
  condition:
    hash.sha256(0, filesize) == "29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50"
}
```

### Sample 92: `dd8aa749bdfd9474`

| Field | Value |
|---|---|
| SHA-256 | `dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb` |
| Family label | `Mirai` |
| File name | `dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb` |
| File type | `elf` |
| First seen | `2027-01-02 03:12:55` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `093b13f00bd6b80e795a62d25f22774d` |
| SHA-1 | `e1f722cd595a2d269dc9b2761af36a60137b181f` |
| SHA-256 | `dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb` |
| SHA3-384 | `98acbc50b619f02515a19908b180e34f78904c958bfb9d2a8d7fc76fd2bdc8939ccf31d5b9ac4f20d5d1352604403126` |
| TLSH | `T179C3124AFF329C1A8F502DB32ADB5E8E9C2D7A5B41DBF4A878C1D18F47901CD7A52214` |
| SSDEEP | `3072:phNlHuBafLeBtfCzpta8xlBIOdVo3/4sxLJ1s:p3lOYoaja8xzx/0wsxzs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_dd8aa749
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb"
    family = "Mirai"
    file_name = "dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb"
    file_type = "elf"
    first_seen = "2027-01-02 03:12:55"
  condition:
    hash.sha256(0, filesize) == "dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb"
}
```

### Sample 93: `7734c89fcc5db6b5`

| Field | Value |
|---|---|
| SHA-256 | `7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc` |
| Family label | `unknown` |
| File name | `7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:12:53` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35a004587e86d28a95169fd18f120fd4` |
| SHA-1 | `f79b4ecffeba5b54ceaaa67108dc8f1e3dc9826a` |
| SHA-256 | `7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc` |
| SHA3-384 | `1ca4169635e7f1425e1bc04e935bd17fa2670048b6888e284a0d31701eed201d9691a98ccaaa5945edcd3f1035774a7e` |
| TLSH | `T1AB1733590E3B2275FC9A20BD67FEA46555C2408F0B539B743F6EE22BCFB28B09675500` |
| SSDEEP | `393216:NssBBKeYLKkHo5iCb1+tMv1qifopdy/NtcUxEm:qYB0ukHoUC4tM9qaEyFtcq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_7734c89f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc"
    family = "unknown"
    file_name = "7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:12:53"
  condition:
    hash.sha256(0, filesize) == "7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc"
}
```

### Sample 94: `e2c70a2aa229d0a8`

| Field | Value |
|---|---|
| SHA-256 | `e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288` |
| Family label | `Mirai` |
| File name | `arm64_legacy` |
| File type | `elf` |
| First seen | `2027-01-02 03:12:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `77916b6b186e9d81c52413d10feba67b` |
| SHA-1 | `39924c58e42ca13e4d19a17f1d0416da1c00d309` |
| SHA-256 | `e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288` |
| SHA3-384 | `4e21890e20d0d67a0b43d184f6c81a75b77813dfaf697cf0f057c30c4a8d124699592aa6501250218e6790ff411d16de` |
| TLSH | `T1DBA37CA8690F7C42D2C7E37DBD9A4FB270273CF88721C1F26A01524DD1E9EE49959923` |
| SSDEEP | `1536:/pXBzRSrh2sD0OU4Gpk2Kv/Cf7hEJ2O6acDobIFhPOv3eKauqXIrZR:lI90OT5v6Th4/S+3eKP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_e2c70a2a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288"
    family = "Mirai"
    file_name = "arm64_legacy"
    file_type = "elf"
    first_seen = "2027-01-02 03:12:06"
  condition:
    hash.sha256(0, filesize) == "e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288"
}
```

### Sample 95: `4c2de036e09ba579`

| Field | Value |
|---|---|
| SHA-256 | `4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36` |
| Family label | `Mirai` |
| File name | `MOTH.arm7` |
| File type | `elf` |
| First seen | `2027-01-02 03:12:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0bd89fb0585ad9550476a7d9cff9a43c` |
| SHA-1 | `1884755292bbfaa8032d1aaf15da6dc4425f1219` |
| SHA-256 | `4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36` |
| SHA3-384 | `79862d2767209527017c365c622a6da1c7a6be2454fa3087dea212bcf2b5d24a6e533ec46635b8c443807efd6032b873` |
| TLSH | `T1D8445D46B9808E13C5D127BAF6AF41493332A7A4D3E7B206CD185FB4378B66E4E77205` |
| TELFHASH | `t1e9419ca10e67553a1b25debc84d83399499cb352d681df22ef1c846c613589be8ecf0f` |
| SSDEEP | `6144:O/juziOXKByoC/29/2TpapWZNDv/q4gK2YPKJM/9iEmfNdzm3E:O/6iSKByoCg/2TpapWZNDv/qFze/dmfH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_4c2de036
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36"
    family = "Mirai"
    file_name = "MOTH.arm7"
    file_type = "elf"
    first_seen = "2027-01-02 03:12:04"
  condition:
    hash.sha256(0, filesize) == "4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36"
}
```

### Sample 96: `5d664a572a4ea142`

| Field | Value |
|---|---|
| SHA-256 | `5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8` |
| Family label | `unknown` |
| File name | `5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8.apk` |
| File type | `apk` |
| First seen | `2027-01-02 03:11:11` |
| Reporter | `tajapps` |
| Tags | `apk, GhostBatRAT, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33e79db2ad6861eed11dc27bd4dfe573` |
| SHA-1 | `dc395222e2fb5f2c20de6654e2738847efd3f8c4` |
| SHA-256 | `5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8` |
| SHA3-384 | `526bb4a1c80ae600df291962fa8d5ee257f2325df95b1f1b5da8c1d41690d553f96c8599ef5faba50aaf77ff24b01879` |
| TLSH | `T16E1733AC60D42670F17E74BD27ABD3A25B65C0004A1275FE31AE72244FD2C7963973EA` |
| SSDEEP | `393216:1x13DBTl0t9M8kXmu4ARVwVr++ZjYng+3PyRoitssGoI68ZDYEx:1xNKbWmu4hS+ZYg+aRTssGoncDn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_5d664a57
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8"
    family = "unknown"
    file_name = "5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:11:11"
  condition:
    hash.sha256(0, filesize) == "5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8"
}
```

### Sample 97: `e4dff46c32bb3605`

| Field | Value |
|---|---|
| SHA-256 | `e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313` |
| Family label | `unknown` |
| File name | `e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313` |
| File type | `sh` |
| First seen | `2027-01-02 03:10:32` |
| Reporter | `Portfwd` |
| Tags | `honeypot, next-stage, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `735246c40f6050fb776e886db4e24618` |
| SHA-1 | `43e4e1e1755a4f977fedfb8943728f7b75354cf3` |
| SHA-256 | `e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313` |
| SHA3-384 | `fd4a02eeb9739e246daf55644280661a0b4a90ba59cbd1f4eadb65529d02bd2ba6114b96a79f6bfbe37feca156c72ecd` |
| TLSH | `T1301285E2F6A46A3331D5005CAE485A166F8B4B7616BC7C62F186B914BF7C035B039FB1` |
| SSDEEP | `192:hzWBD6XVMa84qDLZHtaN366a8+e/FJ++XmPcbspOWlqOfoWDSeTij3W:hQ2gIFJ+XPceqOgWZH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_e4dff46c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313"
    family = "unknown"
    file_name = "e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313"
    file_type = "sh"
    first_seen = "2027-01-02 03:10:32"
  condition:
    hash.sha256(0, filesize) == "e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313"
}
```

### Sample 98: `c21a5b5a345493d5`

| Field | Value |
|---|---|
| SHA-256 | `c21a5b5a345493d5b4d03b2f475d35121606de46be03c0885ddfbb1308a6d27c` |
| Family label | `unknown` |
| File name | `l6` |
| File type | `elf` |
| First seen | `2027-01-02 03:08:08` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3dc8f5994064fe5f28f51a5874b1ed9` |
| SHA-1 | `ab8cc588ef56c3b28111f1df73067c9fa11723c9` |
| SHA-256 | `c21a5b5a345493d5b4d03b2f475d35121606de46be03c0885ddfbb1308a6d27c` |
| SHA3-384 | `5e6bf0d2ad80227953931dd5fea3f9bd84768d715c2db96fe187b6e370bfb53d8e827e313bb418088d36cf2a43d6a4c3` |
| TLSH | `T137F4234F4FF8C40965179969806879F40690688FDBA0A7B09A3C58ECF51D2CD8E37EBD` |
| SSDEEP | `12288:rRgykkR5PPX5ksrwuR3KSPDWQ/bgn9zYfOj34M2YBgszut0rjvgMYw4oadsfwfsq:rTR5PPX5pUurPDWQBf82YBgszu6rjioU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_c21a5b5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c21a5b5a345493d5b4d03b2f475d35121606de46be03c0885ddfbb1308a6d27c"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2027-01-02 03:08:08"
  condition:
    hash.sha256(0, filesize) == "c21a5b5a345493d5b4d03b2f475d35121606de46be03c0885ddfbb1308a6d27c"
}
```

### Sample 99: `71c3d76a47fbb47a`

| Field | Value |
|---|---|
| SHA-256 | `71c3d76a47fbb47aa1133e0eb4e4f59e5496899ceb5839731aab4786eb47fded` |
| Family label | `Mirai` |
| File name | `splarm7` |
| File type | `elf` |
| First seen | `2027-01-02 03:08:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eae709036d9293a996b3a5e160713100` |
| SHA-1 | `ca9ce7acb7687f511bf095c99282c16f2f5f37a6` |
| SHA-256 | `71c3d76a47fbb47aa1133e0eb4e4f59e5496899ceb5839731aab4786eb47fded` |
| SHA3-384 | `ccba7d38b4e57ef5fd5602840a19a8451da2d500cdc2fc1a392de9bb484a175fdc1818ca8ad1ad8a413e260fb69ea46e` |
| TLSH | `T137D33A5ABC819F11D9D535BAFA1E518D33231BBCE3FA71029E246B24678B81B0F3B505` |
| TELFHASH | `t18fc01267ce9009cdea868445d0f96334d591719b5b4550c5516c4ea68892c94b05d903` |
| SSDEEP | `3072:0g6KVfe+/ClYLO7w43a4t8Vaw1tw2i5qKwJP4IhV:0gpe+/4YLcbbGVaw1tw2i7w5LV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_71c3d76a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71c3d76a47fbb47aa1133e0eb4e4f59e5496899ceb5839731aab4786eb47fded"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2027-01-02 03:08:05"
  condition:
    hash.sha256(0, filesize) == "71c3d76a47fbb47aa1133e0eb4e4f59e5496899ceb5839731aab4786eb47fded"
}
```

### Sample 100: `4d7189fe5748c1d6`

| Field | Value |
|---|---|
| SHA-256 | `4d7189fe5748c1d6e2bfe604f6e2364111d50ad40d4949d5b7bb40a21ea103fb` |
| Family label | `unknown` |
| File name | `bot-mipsle` |
| File type | `elf` |
| First seen | `2027-01-02 03:07:08` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `69dc0f2bd023c1751e08e5e08e76a2f9` |
| SHA-1 | `b23f8ad2d29b59ab4fe3bc0bdc10513616abb92c` |
| SHA-256 | `4d7189fe5748c1d6e2bfe604f6e2364111d50ad40d4949d5b7bb40a21ea103fb` |
| SHA3-384 | `881d55780b1d3fb6673d408a09af1b27c2901d368bbe9a92aefa74f7cb405a69a1d24f2a5a0b979bd1884b7883db4613` |
| TLSH | `T1C3A66D05ED843BB6C85E4F3444FACA9602706D504BF2876A1664FAA9BC772387F179CC` |
| TELFHASH | `t14e043f63cc62bf674fc003729cf5d0c49397d0470592aba86fb49376d5eb089a5b938a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:DXN0fpjDE90dKoTjy3MZg4wXIyqJ1zgrb9eu:6xjQgTZg4+umf9z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_4d7189fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d7189fe5748c1d6e2bfe604f6e2364111d50ad40d4949d5b7bb40a21ea103fb"
    family = "unknown"
    file_name = "bot-mipsle"
    file_type = "elf"
    first_seen = "2027-01-02 03:07:08"
  condition:
    hash.sha256(0, filesize) == "4d7189fe5748c1d6e2bfe604f6e2364111d50ad40d4949d5b7bb40a21ea103fb"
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
 * Generated: 2027-01-02T06:44:48.759222+00:00
 */

rule MalwareBazaar_unknown_001_4e89a63d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1"
    family = "unknown"
    file_name = "4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1"
    file_type = "sh"
    first_seen = "2027-01-02 06:44:03"
  condition:
    hash.sha256(0, filesize) == "4e89a63d404ff3081fd45f312ab86f75f1bdaaa7ae58d06e88b0f5aad4e9a3b1"
}

rule MalwareBazaar_unknown_002_01d68418
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01d68418b5385fe5a3c90d4b30eeb8047b7d62552059c91585be67420114a41f"
    family = "unknown"
    file_name = "b_arm5"
    file_type = "elf"
    first_seen = "2027-01-02 06:28:05"
  condition:
    hash.sha256(0, filesize) == "01d68418b5385fe5a3c90d4b30eeb8047b7d62552059c91585be67420114a41f"
}

rule MalwareBazaar_unknown_003_8cbf9e6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8cbf9e6b6a7600733a4bf9156504417c3b7f472b43ba2a879609f5075a455058"
    family = "unknown"
    file_name = "8cbf9e6b6a760073.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:49"
  condition:
    hash.sha256(0, filesize) == "8cbf9e6b6a7600733a4bf9156504417c3b7f472b43ba2a879609f5075a455058"
}

rule MalwareBazaar_unknown_004_dd867b25
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd867b25369bed126c1e9ea29dd6aefd215660a9fcd95a57ff555e2aa675201c"
    family = "unknown"
    file_name = "dd867b25369bed12.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:41"
  condition:
    hash.sha256(0, filesize) == "dd867b25369bed126c1e9ea29dd6aefd215660a9fcd95a57ff555e2aa675201c"
}

rule MalwareBazaar_unknown_005_9c864476
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a"
    family = "unknown"
    file_name = "9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a.apk"
    file_type = "apk"
    first_seen = "2027-01-02 06:24:40"
  condition:
    hash.sha256(0, filesize) == "9c864476454a1cbb610e4b2048de702310a54e7a7b38bb3e226f9f63c3cbeb8a"
}

rule MalwareBazaar_unknown_006_fdeb478a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdeb478aae72b70210564b663ea31eba92c20141e108c3ebf82e6dbcd0367ec0"
    family = "unknown"
    file_name = "fdeb478aae72b702.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:33"
  condition:
    hash.sha256(0, filesize) == "fdeb478aae72b70210564b663ea31eba92c20141e108c3ebf82e6dbcd0367ec0"
}

rule MalwareBazaar_unknown_007_32d2e011
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32d2e0113095c0b53288ee00fc3197a550e13a914434dbaa88b4a8ce57f4c7ae"
    family = "unknown"
    file_name = "32d2e0113095c0b5.bin"
    file_type = "elf"
    first_seen = "2027-01-02 06:24:23"
  condition:
    hash.sha256(0, filesize) == "32d2e0113095c0b53288ee00fc3197a550e13a914434dbaa88b4a8ce57f4c7ae"
}

rule MalwareBazaar_unknown_008_9e2cc1d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e2cc1d8e0549b36140ddf7d41d3acaa8318a87eb341834016d763f14adf0eb5"
    family = "unknown"
    file_name = "9e2cc1d8e0549b36.bin"
    file_type = "exe"
    first_seen = "2027-01-02 06:24:14"
  condition:
    hash.sha256(0, filesize) == "9e2cc1d8e0549b36140ddf7d41d3acaa8318a87eb341834016d763f14adf0eb5"
}

rule MalwareBazaar_unknown_009_bd7af960
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd7af96025a5e3ee3b3ec782f3e81ec26940a52eb1db46ef72b1e73c61a56ab6"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2027-01-02 06:16:05"
  condition:
    hash.sha256(0, filesize) == "bd7af96025a5e3ee3b3ec782f3e81ec26940a52eb1db46ef72b1e73c61a56ab6"
}

rule MalwareBazaar_unknown_010_c7225d00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c"
    family = "unknown"
    file_name = "c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c.apk"
    file_type = "apk"
    first_seen = "2027-01-02 06:13:07"
  condition:
    hash.sha256(0, filesize) == "c7225d00356f0db0876b44b9a94a40a53d4b515048aeefbeff968616f786f96c"
}

rule MalwareBazaar_unknown_011_bd44c7f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39"
    family = "unknown"
    file_name = "bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39.apk"
    file_type = "apk"
    first_seen = "2027-01-02 06:12:15"
  condition:
    hash.sha256(0, filesize) == "bd44c7f11a93e660c75aeb0d176c35d0c60f87b2754512d07d0bc437654aba39"
}

rule MalwareBazaar_unknown_012_390ade65
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "390ade6502eb97e44f7b2408f5d22fc89e4c257b768fa4d27a7b25f6b75f2ac3"
    family = "unknown"
    file_name = "a"
    file_type = "sh"
    first_seen = "2027-01-02 06:11:05"
  condition:
    hash.sha256(0, filesize) == "390ade6502eb97e44f7b2408f5d22fc89e4c257b768fa4d27a7b25f6b75f2ac3"
}

rule MalwareBazaar_Prometei_013_c1cf2b91
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1cf2b91eb70356f6ca00e35bbb8afa6ca344715bf3abe899c75e32e6e2ff3d7"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 06:02:03"
  condition:
    hash.sha256(0, filesize) == "c1cf2b91eb70356f6ca00e35bbb8afa6ca344715bf3abe899c75e32e6e2ff3d7"
}

rule MalwareBazaar_unknown_014_7dec9e23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95"
    family = "unknown"
    file_name = "7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:59:20"
  condition:
    hash.sha256(0, filesize) == "7dec9e23f10a52cc6cbc15285149f2ccfa69a416e3392c7f666aea56fe871b95"
}

rule MalwareBazaar_unknown_015_22063a6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41"
    family = "unknown"
    file_name = "22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:58:55"
  condition:
    hash.sha256(0, filesize) == "22063a6bbf7941db539c58920bad8ae7c44fab3a22046568bee2469a69091e41"
}

rule MalwareBazaar_unknown_016_dc6180b7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11"
    family = "unknown"
    file_name = "dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:58:27"
  condition:
    hash.sha256(0, filesize) == "dc6180b720133fba0ba04ad342e8cf2bf91dc5a5aaef5e1687edf434140dff11"
}

rule MalwareBazaar_unknown_017_d501856f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4"
    family = "unknown"
    file_name = "d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:58:02"
  condition:
    hash.sha256(0, filesize) == "d501856fcc6a49c30aee8bd023accff38b68935573d407427229cd49402b98c4"
}

rule MalwareBazaar_unknown_018_88c6c16b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591"
    family = "unknown"
    file_name = "88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:57:40"
  condition:
    hash.sha256(0, filesize) == "88c6c16b3bb1bb8021a863940338df0b3a8821b335567274caed606768c6f591"
}

rule MalwareBazaar_Hajime_019_120b1790
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb"
    family = "Hajime"
    file_name = "120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb"
    file_type = "elf"
    first_seen = "2027-01-02 05:50:57"
  condition:
    hash.sha256(0, filesize) == "120b1790f089033466765a891d9a5bbd87df7b0cba5ea523ebc2459bb59409fb"
}

rule MalwareBazaar_unknown_020_04e97dbe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd"
    family = "unknown"
    file_name = "04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:46:26"
  condition:
    hash.sha256(0, filesize) == "04e97dbee05b1614d44bca96b3593beaa648a3db8ec7f8f233c2bdd84d3ca6dd"
}

rule MalwareBazaar_unknown_021_f5c03a3e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f"
    family = "unknown"
    file_name = "f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:45:47"
  condition:
    hash.sha256(0, filesize) == "f5c03a3edd809081f0bd1c1f830623d15bcde51cbbec26341bdde6d8fa6d304f"
}

rule MalwareBazaar_unknown_022_a4241a6d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570"
    family = "unknown"
    file_name = "a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:44:40"
  condition:
    hash.sha256(0, filesize) == "a4241a6d90bbab13da044246a0b4ad79466ff91f58bf50662faa48144fcfa570"
}

rule MalwareBazaar_unknown_023_97f8919a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308"
    family = "unknown"
    file_name = "97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:42:27"
  condition:
    hash.sha256(0, filesize) == "97f8919a232ee848671ec98e23d846758bb5670d43f668549161d37c58e96308"
}

rule MalwareBazaar_unknown_024_88b878c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510"
    family = "unknown"
    file_name = "88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:41:28"
  condition:
    hash.sha256(0, filesize) == "88b878c7a4213a170d8842f8292cc7f4ccdd582a3339d8613a2962dd2c8f8510"
}

rule MalwareBazaar_unknown_025_48a3c669
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0"
    family = "unknown"
    file_name = "48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:29:30"
  condition:
    hash.sha256(0, filesize) == "48a3c6697b6619e21be461036c97351b9b3129b509854550cd484a5f85592ab0"
}

rule MalwareBazaar_unknown_026_2b8163e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b8163e9d17da597701aea94f58f318340a853191f2b7c17d8c41a4560f3d2b6"
    family = "unknown"
    file_name = "macho_2b8163e9d17d.bin"
    file_type = "macho"
    first_seen = "2027-01-02 05:27:36"
  condition:
    hash.sha256(0, filesize) == "2b8163e9d17da597701aea94f58f318340a853191f2b7c17d8c41a4560f3d2b6"
}

rule MalwareBazaar_unknown_027_12908f4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055"
    family = "unknown"
    file_name = "12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:26:42"
  condition:
    hash.sha256(0, filesize) == "12908f4a170e16944392e6be5a8146752cb2cee4e8d4fcdea701d087a9747055"
}

rule MalwareBazaar_unknown_028_18b75e07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f"
    family = "unknown"
    file_name = "18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:26:37"
  condition:
    hash.sha256(0, filesize) == "18b75e074644f4cefbba9f27b3fb23719e8dc861ccfdebaf77e9ffbe7b961d7f"
}

rule MalwareBazaar_unknown_029_3d86e4de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73"
    family = "unknown"
    file_name = "3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:26:29"
  condition:
    hash.sha256(0, filesize) == "3d86e4debf432281a16dd89a1e3973fc7edb6a14d6ea8f498d6a11944c086f73"
}

rule MalwareBazaar_unknown_030_387d91d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c"
    family = "unknown"
    file_name = "387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:25:12"
  condition:
    hash.sha256(0, filesize) == "387d91d1e1b05ffe1a1a61880ba223cf550d554e64181acca81456876cf7945c"
}

rule MalwareBazaar_unknown_031_861b1774
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "861b17742e49e1eb5ea7822fdd10c48b771f96c96e4e7cce3f4fe31a39c46ab8"
    family = "unknown"
    file_name = "861b17742e49e1eb.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:24:50"
  condition:
    hash.sha256(0, filesize) == "861b17742e49e1eb5ea7822fdd10c48b771f96c96e4e7cce3f4fe31a39c46ab8"
}

rule MalwareBazaar_unknown_032_e7907d95
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4"
    family = "unknown"
    file_name = "e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:24:44"
  condition:
    hash.sha256(0, filesize) == "e7907d95432bbf6638b2694d4a5248980b9d128909c7cd5d8ac91053849950f4"
}

rule MalwareBazaar_unknown_033_a2610e3a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2610e3a285d486b0cf1c1b0e2946a1a20b5178aa84af69cf17620fddb2fb854"
    family = "unknown"
    file_name = "a2610e3a285d486b.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:24:43"
  condition:
    hash.sha256(0, filesize) == "a2610e3a285d486b0cf1c1b0e2946a1a20b5178aa84af69cf17620fddb2fb854"
}

rule MalwareBazaar_Rekoobe_034_ef9cda19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef9cda196b2a081f88adeef48c60886e6c36564c57335ef12f40613e01ee3521"
    family = "Rekoobe"
    file_name = "ef9cda196b2a081f.bin"
    file_type = "elf"
    first_seen = "2027-01-02 05:24:36"
  condition:
    hash.sha256(0, filesize) == "ef9cda196b2a081f88adeef48c60886e6c36564c57335ef12f40613e01ee3521"
}

rule MalwareBazaar_unknown_035_5bdac8e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bdac8e7c84b10abf00332139308c01ebe54328ff8ecb14171c31e1ba1c0311d"
    family = "unknown"
    file_name = "5bdac8e7c84b10ab.bin"
    file_type = "exe"
    first_seen = "2027-01-02 05:24:28"
  condition:
    hash.sha256(0, filesize) == "5bdac8e7c84b10abf00332139308c01ebe54328ff8ecb14171c31e1ba1c0311d"
}

rule MalwareBazaar_unknown_036_6b668420
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492"
    family = "unknown"
    file_name = "6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:23:46"
  condition:
    hash.sha256(0, filesize) == "6b668420a0e4773aac19f372007d8efb7404412055417dcdf1be9973c03f7492"
}

rule MalwareBazaar_Mirai_037_ebfe0fba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4"
    family = "Mirai"
    file_name = "sample-ebfe0fba7ef3"
    file_type = "elf"
    first_seen = "2027-01-02 05:19:12"
  condition:
    hash.sha256(0, filesize) == "ebfe0fba7ef319f42daf752af41abe471dbe095e9ed4fb7989ff556a242270e4"
}

rule MalwareBazaar_unknown_038_b384e3f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e"
    family = "unknown"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2027-01-02 05:19:04"
  condition:
    hash.sha256(0, filesize) == "b384e3f4720acde6bb13802f6356ff4dbdb7db8c955292d6855664c12cd46d8e"
}

rule MalwareBazaar_Mirai_039_d02ef4c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a"
    family = "Mirai"
    file_name = "sample-d02ef4c31b49"
    file_type = "elf"
    first_seen = "2027-01-02 05:18:10"
  condition:
    hash.sha256(0, filesize) == "d02ef4c31b49870a323e98c6b98ef090ff29f7130aa8882bd5dd677eeb75a17a"
}

rule MalwareBazaar_unknown_040_5f93b316
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913"
    family = "unknown"
    file_name = "5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:10:47"
  condition:
    hash.sha256(0, filesize) == "5f93b316bef4ebf86ba73df44ce29ac89316c7796c4928781167664b71e48913"
}

rule MalwareBazaar_unknown_041_d7a48b32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e"
    family = "unknown"
    file_name = "d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:09:59"
  condition:
    hash.sha256(0, filesize) == "d7a48b322e289defc318ca4d45f1d318b483fb1ba7f25dc37f7c7bafc02ddc0e"
}

rule MalwareBazaar_unknown_042_1e9ee83e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df"
    family = "unknown"
    file_name = "1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:09:11"
  condition:
    hash.sha256(0, filesize) == "1e9ee83e49517ac1b6186d69953f6723e2b46f2da988400d60f0602a1b8998df"
}

rule MalwareBazaar_unknown_043_e9d33bb2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95"
    family = "unknown"
    file_name = "e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:08:32"
  condition:
    hash.sha256(0, filesize) == "e9d33bb2d64fdf96149b8fca56d0f5a62acebe4f01fc8b4c1e57925c3f756e95"
}

rule MalwareBazaar_unknown_044_654ae74f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb"
    family = "unknown"
    file_name = "654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb.apk"
    file_type = "apk"
    first_seen = "2027-01-02 05:07:44"
  condition:
    hash.sha256(0, filesize) == "654ae74faacec45fc312c3e06be8a47f52c56754f94da1e87baf235722fb35eb"
}

rule MalwareBazaar_unknown_045_3147b538
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1"
    family = "unknown"
    file_name = "3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:56:10"
  condition:
    hash.sha256(0, filesize) == "3147b5382eb185bfd412ab6030bae7538b2ca047dabb35cbf27b9f57fc7660b1"
}

rule MalwareBazaar_unknown_046_06e3ac8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e"
    family = "unknown"
    file_name = "06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:58"
  condition:
    hash.sha256(0, filesize) == "06e3ac8ba61b1fa9a86d6bcabfc0fd30ebf6ab526b5ef6ab5fac730355ca597e"
}

rule MalwareBazaar_unknown_047_767ed765
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea"
    family = "unknown"
    file_name = "767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:48"
  condition:
    hash.sha256(0, filesize) == "767ed76524628075630753891eec0e87ef2a178cba871d247c913340694131ea"
}

rule MalwareBazaar_unknown_048_09b79819
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6"
    family = "unknown"
    file_name = "09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:40"
  condition:
    hash.sha256(0, filesize) == "09b79819868785e7703b51cc6bb89bd7459fa89b990bb26bb7392614be2392f6"
}

rule MalwareBazaar_unknown_049_8b9389c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21"
    family = "unknown"
    file_name = "8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:55:28"
  condition:
    hash.sha256(0, filesize) == "8b9389c7b8125007c1ccd933d387e76b904948ddd12cc6beec1bc5500f254e21"
}

rule MalwareBazaar_Prometei_050_5fa15141
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5fa151417303bbd67bfff853f55143d9f55fa09ecb28ccce30d28676f727a092"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 04:45:04"
  condition:
    hash.sha256(0, filesize) == "5fa151417303bbd67bfff853f55143d9f55fa09ecb28ccce30d28676f727a092"
}

rule MalwareBazaar_unknown_051_dd422ec9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e"
    family = "unknown"
    file_name = "dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:41:29"
  condition:
    hash.sha256(0, filesize) == "dd422ec987ec7d75d5dc69f35428072a817682d920a6023888106ddcb5cbe70e"
}

rule MalwareBazaar_RemusStealer_052_881c223a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "881c223aaecade6120549a493a719e4c3b1f4a422ac7ad669edd463c52c06673"
    family = "RemusStealer"
    file_name = "loader.exe"
    file_type = "exe"
    first_seen = "2027-01-02 04:36:36"
  condition:
    hash.sha256(0, filesize) == "881c223aaecade6120549a493a719e4c3b1f4a422ac7ad669edd463c52c06673"
}

rule MalwareBazaar_unknown_053_3c95fd4c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822"
    family = "unknown"
    file_name = "3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:35:49"
  condition:
    hash.sha256(0, filesize) == "3c95fd4ccd7fbda51fff9ee2484cd87ee9627a9892e5cc3cef1d4f53dd845822"
}

rule MalwareBazaar_unknown_054_1e385542
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558"
    family = "unknown"
    file_name = "1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:34:36"
  condition:
    hash.sha256(0, filesize) == "1e385542bd52f023a3a656bfe9f98d2be216b40aa6b488c726f8cb4ef6a17558"
}

rule MalwareBazaar_unknown_055_c26e109a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907"
    family = "unknown"
    file_name = "c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:33:28"
  condition:
    hash.sha256(0, filesize) == "c26e109aa815d9b4b4484807defcb244c7f433095fa2b3c7c27a8bf8d03a3907"
}

rule MalwareBazaar_unknown_056_a1b9ab96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738"
    family = "unknown"
    file_name = "a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:25:10"
  condition:
    hash.sha256(0, filesize) == "a1b9ab96491639ab2ddc1ed57d178fde10a7cfdc698075eb9ecbb03bdeeaa738"
}

rule MalwareBazaar_Sliver_057_1d6b6caf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c"
    family = "Sliver"
    file_name = "1d6b6cafd59988ed.bin"
    file_type = "exe"
    first_seen = "2027-01-02 04:23:36"
  condition:
    hash.sha256(0, filesize) == "1d6b6cafd59988ed0190430ca3ba92f73852889e6f4494e1b1da533bea5bcf6c"
}

rule MalwareBazaar_Mirai_058_0894f257
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79"
    family = "Mirai"
    file_name = "mirai.x86"
    file_type = "elf"
    first_seen = "2027-01-02 04:06:04"
  condition:
    hash.sha256(0, filesize) == "0894f25742f62024d761bcf0d845982bee590f5e870c9bd95dad74025b4b8a79"
}

rule MalwareBazaar_unknown_059_cddf461f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7"
    family = "unknown"
    file_name = "cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:03:56"
  condition:
    hash.sha256(0, filesize) == "cddf461f2491e2d120da4ceeefd826397f56e0179ddb27225f1e643a979f33e7"
}

rule MalwareBazaar_unknown_060_8b1f2aac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa"
    family = "unknown"
    file_name = "8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:01:59"
  condition:
    hash.sha256(0, filesize) == "8b1f2aac7857b9da76d1f419aef6b2bd575f3939a7eb256524a743b81b9f13fa"
}

rule MalwareBazaar_unknown_061_4d5eb62f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1"
    family = "unknown"
    file_name = "4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1.apk"
    file_type = "apk"
    first_seen = "2027-01-02 04:00:49"
  condition:
    hash.sha256(0, filesize) == "4d5eb62f42ab639d445b486f17f3e05788e6894c5ef73032049ab50b27d28eb1"
}

rule MalwareBazaar_unknown_062_412957d9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7"
    family = "unknown"
    file_name = "412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:58:58"
  condition:
    hash.sha256(0, filesize) == "412957d92b1253df669ccac5e2ccdf06325dd3c4cbdef302af3acb706cc988b7"
}

rule MalwareBazaar_unknown_063_6dd9d87e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6dd9d87e4e306c10e7035ceb98d4ea825e38011b35cdee589999f399571fbf88"
    family = "unknown"
    file_name = "gdxzzm"
    file_type = "elf"
    first_seen = "2027-01-02 03:58:03"
  condition:
    hash.sha256(0, filesize) == "6dd9d87e4e306c10e7035ceb98d4ea825e38011b35cdee589999f399571fbf88"
}

rule MalwareBazaar_unknown_064_616b632b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a"
    family = "unknown"
    file_name = "616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:54:18"
  condition:
    hash.sha256(0, filesize) == "616b632bb21fe5b9efd83afafb8a14cbce7803937b70283e059e9b5757ecb45a"
}

rule MalwareBazaar_unknown_065_e52ee6f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e52ee6f2e4c7cc02a236e276c270f58b82f4b1dc977147efad1efd5b04b8e55a"
    family = "unknown"
    file_name = "launcher-x64.exe"
    file_type = "exe"
    first_seen = "2027-01-02 03:51:53"
  condition:
    hash.sha256(0, filesize) == "e52ee6f2e4c7cc02a236e276c270f58b82f4b1dc977147efad1efd5b04b8e55a"
}

rule MalwareBazaar_Mirai_066_0d46d79b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2027-01-02 03:37:03"
  condition:
    hash.sha256(0, filesize) == "0d46d79bd04e0506ee8e891cbb0d7d660be34a7ef7537fd1948df44ab996b1d1"
}

rule MalwareBazaar_unknown_067_bd16bf11
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bd16bf11790bac886da7c60b99c18c3294ee6d1bc978ab02bf59652153a2a4a1"
    family = "unknown"
    file_name = "loader.sh"
    file_type = "sh"
    first_seen = "2027-01-02 03:32:05"
  condition:
    hash.sha256(0, filesize) == "bd16bf11790bac886da7c60b99c18c3294ee6d1bc978ab02bf59652153a2a4a1"
}

rule MalwareBazaar_unknown_068_896d066f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99"
    family = "unknown"
    file_name = "896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:29:34"
  condition:
    hash.sha256(0, filesize) == "896d066f95ed09838fcf95ac4520c1da4b6f30c6abd85c4e84ee4f3a2841ce99"
}

rule MalwareBazaar_unknown_069_24440622
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31"
    family = "unknown"
    file_name = "24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:28:39"
  condition:
    hash.sha256(0, filesize) == "24440622301ddd4d4f148bd7c1efa47e9f58d1f281f0f4e2b705b120589d9c31"
}

rule MalwareBazaar_Mirai_070_a5d2e99c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23"
    family = "Mirai"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2027-01-02 03:28:04"
  condition:
    hash.sha256(0, filesize) == "a5d2e99cd8416eca7924061d302023b3163153bcf3178501aadf00078ef18a23"
}

rule MalwareBazaar_unknown_071_127f2eca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a"
    family = "unknown"
    file_name = "127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:27:32"
  condition:
    hash.sha256(0, filesize) == "127f2eca547ce1599ebce0aabe98082e308b48f276ecf1141b977f0923777e3a"
}

rule MalwareBazaar_unknown_072_a2b66e8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2b66e8d25036372086d10066121553500380ab1d1f43c31fb4045e41e78e084"
    family = "unknown"
    file_name = "macho_a2b66e8d2503.bin"
    file_type = "macho"
    first_seen = "2027-01-02 03:27:20"
  condition:
    hash.sha256(0, filesize) == "a2b66e8d25036372086d10066121553500380ab1d1f43c31fb4045e41e78e084"
}

rule MalwareBazaar_unknown_073_dbdd37a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dbdd37a4cfe995bbbcfc04df1ee845ebe99f165aa9afd7f648e59f68a07c2619"
    family = "unknown"
    file_name = "dbdd37a4cfe995bb.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:52"
  condition:
    hash.sha256(0, filesize) == "dbdd37a4cfe995bbbcfc04df1ee845ebe99f165aa9afd7f648e59f68a07c2619"
}

rule MalwareBazaar_unknown_074_ae586cf6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae586cf664d4bb2082dfb6caa3eefdb691628fb56f5c5ad01d148fe1c05e6c9a"
    family = "unknown"
    file_name = "ae586cf664d4bb20.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:46"
  condition:
    hash.sha256(0, filesize) == "ae586cf664d4bb2082dfb6caa3eefdb691628fb56f5c5ad01d148fe1c05e6c9a"
}

rule MalwareBazaar_unknown_075_7d27747a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d27747a43b301ec76a1e391335d273b4cf5abb147d89fa72f731e45991735aa"
    family = "unknown"
    file_name = "7d27747a43b301ec.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:39"
  condition:
    hash.sha256(0, filesize) == "7d27747a43b301ec76a1e391335d273b4cf5abb147d89fa72f731e45991735aa"
}

rule MalwareBazaar_Meterpreter_076_cf5b7985
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf5b7985561687c13dbee6a467229dda7a2d472bc0ce8f54ebd3d3bc3bebd0c7"
    family = "Meterpreter"
    file_name = "cf5b7985561687c1.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:24"
  condition:
    hash.sha256(0, filesize) == "cf5b7985561687c13dbee6a467229dda7a2d472bc0ce8f54ebd3d3bc3bebd0c7"
}

rule MalwareBazaar_unknown_077_8bf6480a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8bf6480a4002b8ff82818c1bfe8e4a7962ed88ed39c5b1c0d3cdfc6733349b91"
    family = "unknown"
    file_name = "8bf6480a4002b8ff.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:16"
  condition:
    hash.sha256(0, filesize) == "8bf6480a4002b8ff82818c1bfe8e4a7962ed88ed39c5b1c0d3cdfc6733349b91"
}

rule MalwareBazaar_unknown_078_0202d914
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0202d914a865f25523e42dbfe179450b757838af96716c96406df399650d873c"
    family = "unknown"
    file_name = "0202d914a865f255.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:09"
  condition:
    hash.sha256(0, filesize) == "0202d914a865f25523e42dbfe179450b757838af96716c96406df399650d873c"
}

rule MalwareBazaar_Prometei_079_17951b08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "17951b085ae24efc9a2f5c6d565a9e25c4f6a24de88ffc65f5da476876800ed2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 03:24:07"
  condition:
    hash.sha256(0, filesize) == "17951b085ae24efc9a2f5c6d565a9e25c4f6a24de88ffc65f5da476876800ed2"
}

rule MalwareBazaar_Prometei_080_0ad0b3c9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0ad0b3c920450d758e93c06d29c606ddd6e1810c1d555fe50248d20c8190389d"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 03:24:04"
  condition:
    hash.sha256(0, filesize) == "0ad0b3c920450d758e93c06d29c606ddd6e1810c1d555fe50248d20c8190389d"
}

rule MalwareBazaar_unknown_081_76ac7d60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be"
    family = "unknown"
    file_name = "76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be.bin"
    file_type = "exe"
    first_seen = "2027-01-02 03:24:00"
  condition:
    hash.sha256(0, filesize) == "76ac7d60178526346ebaa46926328ba03314e45543792e78a503424115f473be"
}

rule MalwareBazaar_Mirai_082_2d13fddc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935"
    family = "Mirai"
    file_name = "MOTH.arc"
    file_type = "elf"
    first_seen = "2027-01-02 03:22:04"
  condition:
    hash.sha256(0, filesize) == "2d13fddcc85640e84bcc45fa585502b55201203a08f00fbea71e5916edc55935"
}

rule MalwareBazaar_Prometei_083_6c684d88
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c684d88bb5ec2a620a2daaef000f23d308f20ee249a172f610fea19f7544faa"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2027-01-02 03:21:04"
  condition:
    hash.sha256(0, filesize) == "6c684d88bb5ec2a620a2daaef000f23d308f20ee249a172f610fea19f7544faa"
}

rule MalwareBazaar_unknown_084_717e0c03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962"
    family = "unknown"
    file_name = "717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962"
    file_type = "elf"
    first_seen = "2027-01-02 03:19:16"
  condition:
    hash.sha256(0, filesize) == "717e0c03ced1a3f828a38bcc18cea587666e5c848410f335cb8a4a482c7c9962"
}

rule MalwareBazaar_unknown_085_18757845
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5"
    family = "unknown"
    file_name = "18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5"
    file_type = "elf"
    first_seen = "2027-01-02 03:17:44"
  condition:
    hash.sha256(0, filesize) == "18757845b14651b7425a49f57b1f25b5891583dd929f0c834bc6c7f171abbac5"
}

rule MalwareBazaar_Hajime_086_a5a689e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb"
    family = "Hajime"
    file_name = "a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb"
    file_type = "elf"
    first_seen = "2027-01-02 03:17:22"
  condition:
    hash.sha256(0, filesize) == "a5a689e4258b331234c20b457e23421ff95eb86397e56186b3509a2f7f0097fb"
}

rule MalwareBazaar_Mirai_087_017ecda9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2027-01-02 03:16:03"
  condition:
    hash.sha256(0, filesize) == "017ecda96eb72b9bb9cdbccce0f05e2c5661b2896874acbb9e42d3a2be556ab3"
}

rule MalwareBazaar_unknown_088_af352237
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2"
    family = "unknown"
    file_name = "af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2"
    file_type = "elf"
    first_seen = "2027-01-02 03:15:47"
  condition:
    hash.sha256(0, filesize) == "af3522372191cfd4b10dd38184497856f790bc2f0a16a3e445d74c490dbb97f2"
}

rule MalwareBazaar_unknown_089_8ebc5b3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c"
    family = "unknown"
    file_name = "8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:14:49"
  condition:
    hash.sha256(0, filesize) == "8ebc5b3b19578af4edef26f8a3793a9dc5b27f441f30a13f8854d3ca87cdaf3c"
}

rule MalwareBazaar_unknown_090_ee7e3c15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3"
    family = "unknown"
    file_name = "ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3"
    file_type = "sh"
    first_seen = "2027-01-02 03:14:30"
  condition:
    hash.sha256(0, filesize) == "ee7e3c158c7320e2ff48460311c3dc918bb5feea2c799952b4150bcebad03fc3"
}

rule MalwareBazaar_unknown_091_29a894b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50"
    family = "unknown"
    file_name = "29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50"
    file_type = "sh"
    first_seen = "2027-01-02 03:13:22"
  condition:
    hash.sha256(0, filesize) == "29a894b41297d0fe1449ac869d39f24cc6de187ff7fef29e685bcc5545ed2c50"
}

rule MalwareBazaar_Mirai_092_dd8aa749
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb"
    family = "Mirai"
    file_name = "dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb"
    file_type = "elf"
    first_seen = "2027-01-02 03:12:55"
  condition:
    hash.sha256(0, filesize) == "dd8aa749bdfd947475cd3340cc7d0f1e2c576b107a1cd02c80e65ecdac7cebdb"
}

rule MalwareBazaar_unknown_093_7734c89f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc"
    family = "unknown"
    file_name = "7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:12:53"
  condition:
    hash.sha256(0, filesize) == "7734c89fcc5db6b589006fad1d55c794c0e4b25297231a71280d21359aa068fc"
}

rule MalwareBazaar_Mirai_094_e2c70a2a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288"
    family = "Mirai"
    file_name = "arm64_legacy"
    file_type = "elf"
    first_seen = "2027-01-02 03:12:06"
  condition:
    hash.sha256(0, filesize) == "e2c70a2aa229d0a861ff5d05bd2f143463575669740dd9b37786cb941c112288"
}

rule MalwareBazaar_Mirai_095_4c2de036
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36"
    family = "Mirai"
    file_name = "MOTH.arm7"
    file_type = "elf"
    first_seen = "2027-01-02 03:12:04"
  condition:
    hash.sha256(0, filesize) == "4c2de036e09ba57928ad52b74b676b8359553d611cf4c3ba0a964ed68b17de36"
}

rule MalwareBazaar_unknown_096_5d664a57
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8"
    family = "unknown"
    file_name = "5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8.apk"
    file_type = "apk"
    first_seen = "2027-01-02 03:11:11"
  condition:
    hash.sha256(0, filesize) == "5d664a572a4ea142f5ac2d658fd4f10b607e96ef3d368b172a0776817246def8"
}

rule MalwareBazaar_unknown_097_e4dff46c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313"
    family = "unknown"
    file_name = "e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313"
    file_type = "sh"
    first_seen = "2027-01-02 03:10:32"
  condition:
    hash.sha256(0, filesize) == "e4dff46c32bb3605180dbcfdd9a857248023780433944638580190f50d4ee313"
}

rule MalwareBazaar_unknown_098_c21a5b5a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c21a5b5a345493d5b4d03b2f475d35121606de46be03c0885ddfbb1308a6d27c"
    family = "unknown"
    file_name = "l6"
    file_type = "elf"
    first_seen = "2027-01-02 03:08:08"
  condition:
    hash.sha256(0, filesize) == "c21a5b5a345493d5b4d03b2f475d35121606de46be03c0885ddfbb1308a6d27c"
}

rule MalwareBazaar_Mirai_099_71c3d76a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71c3d76a47fbb47aa1133e0eb4e4f59e5496899ceb5839731aab4786eb47fded"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2027-01-02 03:08:05"
  condition:
    hash.sha256(0, filesize) == "71c3d76a47fbb47aa1133e0eb4e4f59e5496899ceb5839731aab4786eb47fded"
}

rule MalwareBazaar_unknown_100_4d7189fe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4d7189fe5748c1d6e2bfe604f6e2364111d50ad40d4949d5b7bb40a21ea103fb"
    family = "unknown"
    file_name = "bot-mipsle"
    file_type = "elf"
    first_seen = "2027-01-02 03:07:08"
  condition:
    hash.sha256(0, filesize) == "4d7189fe5748c1d6e2bfe604f6e2364111d50ad40d4949d5b7bb40a21ea103fb"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
