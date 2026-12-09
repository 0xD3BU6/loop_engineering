# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-09

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 637 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 637 |
| Unique family labels | 11 |
| Unique file types | 7 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 70 |
| Vidar | 6 |
| njrat | 6 |
| Mirai | 3 |
| QuasarRAT | 3 |
| DCRat | 3 |
| Stealc | 3 |
| SalatStealer | 3 |
| VisionBot | 1 |
| ValleyRAT | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| apk | 47 |
| exe | 27 |
| macho | 16 |
| elf | 7 |
| js | 1 |
| sh | 1 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `0935a6fc68fffdf9`

| Field | Value |
|---|---|
| SHA-256 | `0935a6fc68fffdf9bd5c23cbdd5d13ffd463fcea175833180c350cdae840c941` |
| Family label | `unknown` |
| File name | `0935a6fc68fffdf9.js` |
| File type | `js` |
| First seen | `2026-12-09 11:32:37` |
| Reporter | `SamuelScheit` |
| Tags | `ClickFix, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1c71bc9aa6684a4a5ef3bb2087395388` |
| SHA-1 | `437418487f1389b9038f1b93f487ec627e00cd26` |
| SHA-256 | `0935a6fc68fffdf9bd5c23cbdd5d13ffd463fcea175833180c350cdae840c941` |
| SHA3-384 | `25c3a37be353347afd5f74de69cc0bc7f0da5a286a32f9cc75d9832d980a30b5a5793311576910cebf2215b2d99fbce1` |
| TLSH | `T178D3C588BF88F764A3FDE6242227082D9EFD2B22D47DDCE58650FB903CA9544D970D85` |
| SSDEEP | `3072:DLeYLPvc+fMLmkOuy4Eh+//OiGWh5RjL0mKdGk4vztTKnBtx:/fv3eOuyI/34m+ayP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_0935a6fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0935a6fc68fffdf9bd5c23cbdd5d13ffd463fcea175833180c350cdae840c941"
    family = "unknown"
    file_name = "0935a6fc68fffdf9.js"
    file_type = "js"
    first_seen = "2026-12-09 11:32:37"
  condition:
    hash.sha256(0, filesize) == "0935a6fc68fffdf9bd5c23cbdd5d13ffd463fcea175833180c350cdae840c941"
}
```

### Sample 2: `f1c78bd7c35cff5c`

| Field | Value |
|---|---|
| SHA-256 | `f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7` |
| Family label | `unknown` |
| File name | `f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7` |
| File type | `elf` |
| First seen | `2026-12-09 11:32:33` |
| Reporter | `vlasovmichael` |
| Tags | `elf, honeypot, trojan.mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ee044103e40079fbf8cf8b4f248e0766` |
| SHA-1 | `834e133495be26992ed27d8f1a529db8d504cede` |
| SHA-256 | `f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7` |
| SHA3-384 | `eb1b6d516f80a0aad01101720b5a39e3dda5ea02f45e61a1549da37aaf2a10aed19cc6fe76e309e98f3439a60c3cfc9f` |
| TLSH | `T14221DAA1A3D0ADBDC4F494BEAE1B0310B3799F00E0C67222870CA756AC1AE7C6D1744A` |
| SSDEEP | `24:uTcRKGpa7Urz/XhZVev3gRGaJ9ixBBuLlC9gjSqjS:uARKGpa7UrLXs+JCBuUZqjS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_f1c78bd7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7"
    family = "unknown"
    file_name = "f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7"
    file_type = "elf"
    first_seen = "2026-12-09 11:32:33"
  condition:
    hash.sha256(0, filesize) == "f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7"
}
```

### Sample 3: `3a49c783fc727d4d`

| Field | Value |
|---|---|
| SHA-256 | `3a49c783fc727d4df5b48f182f5f608ed07a81b79acd08da8db0500faf1e1853` |
| Family label | `Mirai` |
| File name | `jklspc` |
| File type | `elf` |
| First seen | `2026-12-09 11:29:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6fdd3cd089800075214797e8d8273a69` |
| SHA-1 | `205aa94de34c4a614d3356199b225a69a9543e2f` |
| SHA-256 | `3a49c783fc727d4df5b48f182f5f608ed07a81b79acd08da8db0500faf1e1853` |
| SHA3-384 | `961b6e2fd12a52c89ce4c35c6efd113ebca48b2aeecd32074651349b7c8b676eaaaa41c765ed08dfc13b6cf28dd03039` |
| TLSH | `T19F047D22BD7E1D2BC4C464BA51E74331F1F6274920A8CA1DBDB10E8DEF2965032577BA` |
| SSDEEP | `3072:F6IFrLKN58M8A78QdhyOpVElux3BMNw0uttpp:F6SC5dhyHlzy0ytpp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_3a49c783
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a49c783fc727d4df5b48f182f5f608ed07a81b79acd08da8db0500faf1e1853"
    family = "Mirai"
    file_name = "jklspc"
    file_type = "elf"
    first_seen = "2026-12-09 11:29:03"
  condition:
    hash.sha256(0, filesize) == "3a49c783fc727d4df5b48f182f5f608ed07a81b79acd08da8db0500faf1e1853"
}
```

### Sample 4: `7b21cf9278b40b0c`

| Field | Value |
|---|---|
| SHA-256 | `7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234` |
| Family label | `Mirai` |
| File name | `7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234` |
| File type | `elf` |
| First seen | `2026-12-09 11:21:13` |
| Reporter | `BlackdomeIntel` |
| Tags | `blackdome, elf, honeypot, Mirai, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b94e4b12a89056ce5f87f47b2d46945` |
| SHA-1 | `af4b99f8fe532874696e2df98915018766305718` |
| SHA-256 | `7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234` |
| SHA3-384 | `262c1237114eec2d37e10836d25a997da4cf618a6e730382e6ae91abd22ab446b1847be52b88a6e4837907a9e9222a75` |
| TLSH | `T1B5055C16F2B374ADC163C030479FEBB2AD39B47902126D7B22819A353D52EE05F19B67` |
| TELFHASH | `t1bc917bf04af6a5b0b2dbea107312f2f94931585973fd31a15632a890efc5f815db1827` |
| SSDEEP | `12288:vvTIFt+wZE8WnmT9Ugu77Q0T26sFRLQQggFpVH:vvwtb+BmT9UgiH5sFRLQWPH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_7b21cf92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234"
    family = "Mirai"
    file_name = "7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234"
    file_type = "elf"
    first_seen = "2026-12-09 11:21:13"
  condition:
    hash.sha256(0, filesize) == "7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234"
}
```

### Sample 5: `5d1b591dde500925`

| Field | Value |
|---|---|
| SHA-256 | `5d1b591dde5009258da930fa362509f752557e3f215759d53e7d18052b0ef844` |
| Family label | `unknown` |
| File name | `beacon_linux_amd64_p_410a3e2425be46-09e1da2afa1216ecc55648ec8e122d2a` |
| File type | `elf` |
| First seen | `2026-12-09 11:21:00` |
| Reporter | `netresec` |
| Tags | `CyberStrikeAI, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09e1da2afa1216ecc55648ec8e122d2a` |
| SHA-1 | `520c64c1016199f0239882791e4b344a9b2437d7` |
| SHA-256 | `5d1b591dde5009258da930fa362509f752557e3f215759d53e7d18052b0ef844` |
| SHA3-384 | `d201b7d922941d7f311f7a83150d873192025e5733a297992dde393a25443491e055ca841eba07bca65b17e2471a2320` |
| TLSH | `T1BF564A47ECA545E9C0AAE2318A629253BB717C485F3123D73B50F7286F77BD06AB8740` |
| TELFHASH | `t135326b744dbd38b4b699d911b3a3b4b4957719a572f838f11463a980ffc1e802ce683b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:qCx+ivClxK8yvUUyWgXD2PTMErGVgXTpmvDvtO4mxbBv4rL5tobJnemXEdHKQKDF:qCbaz5F6GyXcvDAb7i2EdkySaE7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_5d1b591d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d1b591dde5009258da930fa362509f752557e3f215759d53e7d18052b0ef844"
    family = "unknown"
    file_name = "beacon_linux_amd64_p_410a3e2425be46-09e1da2afa1216ecc55648ec8e122d2a"
    file_type = "elf"
    first_seen = "2026-12-09 11:21:00"
  condition:
    hash.sha256(0, filesize) == "5d1b591dde5009258da930fa362509f752557e3f215759d53e7d18052b0ef844"
}
```

### Sample 6: `d4d4494dc86c3787`

| Field | Value |
|---|---|
| SHA-256 | `d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d` |
| Family label | `unknown` |
| File name | `d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d` |
| File type | `sh` |
| First seen | `2026-12-09 11:20:17` |
| Reporter | `c2hunter` |
| Tags | `sh, wraith` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16a17798ef91e266b9ebb67842b80b50` |
| SHA-1 | `dcd451de585f9ce0a6b1fac990840ef80ea1aa5c` |
| SHA-256 | `d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d` |
| SHA3-384 | `9ecc4429601803917a3c6c1076f2b84bb5ac4612b8a9690bcae786aaf12fb90b086e5bf28c00d8167532d96f1e683e36` |
| TLSH | `T136C08C8E05766170A3058E08F3958BE850028CE264804C62A8260AB0468325CA4A2308` |
| SSDEEP | `3:TKH/P7ISdTsULU5UYdCORTJLezWwkGC8SdTsULU5USK2NeNIKBofiaLKx:m73dRLjoTY6KidRLF2NS3Bssx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_d4d4494d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d"
    family = "unknown"
    file_name = "d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d"
    file_type = "sh"
    first_seen = "2026-12-09 11:20:17"
  condition:
    hash.sha256(0, filesize) == "d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d"
}
```

### Sample 7: `1c6498f081ff7a5e`

| Field | Value |
|---|---|
| SHA-256 | `1c6498f081ff7a5ef0e851d2c106668aef53e1384b8d0c52fa667e53a5664c33` |
| Family label | `unknown` |
| File name | `2026-10-26_805b9e4ae74c903787416800999b8418_dosia_glassworm_poet-rat_qnapcrypt` |
| File type | `elf` |
| First seen | `2026-12-09 11:20:15` |
| Reporter | `netresec` |
| Tags | `CyberStrikeAI, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `805b9e4ae74c903787416800999b8418` |
| SHA-1 | `acc5cab873f6f687657f79083dd91f494718217a` |
| SHA-256 | `1c6498f081ff7a5ef0e851d2c106668aef53e1384b8d0c52fa667e53a5664c33` |
| SHA3-384 | `7a4fd0865b700e9a296776958dfa150257535c358a29ec1400bfd893e08e0f0f0aab36a0bdf75ae182c7063c48668858` |
| TLSH | `T1C9564A43ECA555E9C0A9E2308A629253BB717C885F3123D33B90F7782F76BD06A79750` |
| TELFHASH | `t139327b744dbd38b4b699d911b3a3b4b4957719a572f838f11463a980ffc1e802ce283b` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:SVc3wLhavs+VkOoCxScXHfGyA7JnkhX+bqRrs3ckdEj7u0qHOto6rJeemXE1HKQD:SVBLhIt22ioubgs3H2cOmE1kSZHOREX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_1c6498f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c6498f081ff7a5ef0e851d2c106668aef53e1384b8d0c52fa667e53a5664c33"
    family = "unknown"
    file_name = "2026-10-26_805b9e4ae74c903787416800999b8418_dosia_glassworm_poet-rat_qnapcrypt"
    file_type = "elf"
    first_seen = "2026-12-09 11:20:15"
  condition:
    hash.sha256(0, filesize) == "1c6498f081ff7a5ef0e851d2c106668aef53e1384b8d0c52fa667e53a5664c33"
}
```

### Sample 8: `d8f03d7d23df246e`

| Field | Value |
|---|---|
| SHA-256 | `d8f03d7d23df246e5ca866a1e65020815123374552839eda5f8a88f604d92a5c` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-09 11:19:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `076687e82e90dd32e06632817616399b` |
| SHA-1 | `5494f1e42b8ebb5787b51f11379b2d6fdacc4690` |
| SHA-256 | `d8f03d7d23df246e5ca866a1e65020815123374552839eda5f8a88f604d92a5c` |
| SHA3-384 | `a03ef54f65e598638d2957ec3c0eed312b3bad76a9e977ba5e48c2d744858a1fc5b954dc7259c25a4740a4bc6061ff06` |
| TLSH | `T154F37CD7F400CE7EFC0ED63F85538A09B231A79571821726B217BD57B93A1960C2EE86` |
| SSDEEP | `3072:U/r/1pUfToUMYiBt2lpVRj/cdqBxtNXJOM94iQBGj8tHyNoSLfXmTHOyS6a3CanK:4DUfTonYiBtG8q3XJV+VZyNdLXqHdayX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_d8f03d7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8f03d7d23df246e5ca866a1e65020815123374552839eda5f8a88f604d92a5c"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-09 11:19:03"
  condition:
    hash.sha256(0, filesize) == "d8f03d7d23df246e5ca866a1e65020815123374552839eda5f8a88f604d92a5c"
}
```

### Sample 9: `7f9e9cee95054785`

| Field | Value |
|---|---|
| SHA-256 | `7f9e9cee95054785086be6335247aa7181f0a294ebde7882b9b17d487db73a35` |
| Family label | `VisionBot` |
| File name | `l7` |
| File type | `elf` |
| First seen | `2026-12-09 11:15:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5bc5fcdc8dca54c754c4ebe106a7fb99` |
| SHA-1 | `595a400f84f6f5da2e317bfa8d43902649e71ae4` |
| SHA-256 | `7f9e9cee95054785086be6335247aa7181f0a294ebde7882b9b17d487db73a35` |
| SHA3-384 | `cf3cc13ebf7f6cc1625681c701948c670bc8cdc7074497b9ee64d9c59e5b84ba7da7b3b2a2cec41665ff5a263574e0be` |
| TLSH | `T1E27618137A68EB0FC22862341DB1DA9867691C8541DB9527F385F319F9F20AC4E6ECF1` |
| TELFHASH | `t17ba002220855d44c656408749e3cf201bae0a912a5741418be351d86042c455334c468` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:oKWrPBgNggzQ/O4icbrtXsPdGUQf7xtV+RoTdAqpzvRcQGVAy6HHEt5E5:ytc47ooT5OQsAy6nEjE5` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_009_7f9e9cee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f9e9cee95054785086be6335247aa7181f0a294ebde7882b9b17d487db73a35"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-09 11:15:04"
  condition:
    hash.sha256(0, filesize) == "7f9e9cee95054785086be6335247aa7181f0a294ebde7882b9b17d487db73a35"
}
```

### Sample 10: `92eba0ab1e257570`

| Field | Value |
|---|---|
| SHA-256 | `92eba0ab1e257570d745bc5bbc0bbff3b23c617e02f4bf6a60459cf9593465ca` |
| Family label | `unknown` |
| File name | `92eba0ab1e257570.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:07:02` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `24a4895176fe4920ae9965bb867b613d` |
| SHA-1 | `535bd0502221b7b2d071031ab56d3fcfd8b788ca` |
| SHA-256 | `92eba0ab1e257570d745bc5bbc0bbff3b23c617e02f4bf6a60459cf9593465ca` |
| SHA3-384 | `3ef03561ae32bbc907490c90d408e53db389a89104658050e2a9cb6f1461fd036eb6008230cf0d78d00f7dfe8a2f0d12` |
| TLSH | `T111862282F7D4582FCD77D23A1FA646AA46014D52CB82D313C8B4B25C2877A885F5BFE4` |
| SSDEEP | `98304:eZjJkdluWT1Tdba/COnsXk6zibxVBjqIfC2eFP129DUVDu5yu5ru5bu5Tu5Tu54Y:eZjJk75T15b6tUk6z8RdCrtQUDTNzu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_92eba0ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92eba0ab1e257570d745bc5bbc0bbff3b23c617e02f4bf6a60459cf9593465ca"
    family = "unknown"
    file_name = "92eba0ab1e257570.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:07:02"
  condition:
    hash.sha256(0, filesize) == "92eba0ab1e257570d745bc5bbc0bbff3b23c617e02f4bf6a60459cf9593465ca"
}
```

### Sample 11: `9516549410a34c9e`

| Field | Value |
|---|---|
| SHA-256 | `9516549410a34c9ebc068f2e625d96a65a0c3a8f943ce4497c8ff6a22f9e41b5` |
| Family label | `unknown` |
| File name | `9516549410a34c9e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:54` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dac5d03f93471c8d926255e4abbdf0cc` |
| SHA-1 | `6388d1a4c4626473a068655e5891f3013d568455` |
| SHA-256 | `9516549410a34c9ebc068f2e625d96a65a0c3a8f943ce4497c8ff6a22f9e41b5` |
| SHA3-384 | `f8d0fe0e0c8bef0a1caf62c6a35c5ea79662d77c9116c6440afc8e0f082f4d29f2d4d4dcbb3b8dea23fbef8a37ca5967` |
| TLSH | `T104B62345BB989F5EC837D0360D0A6632205AED23CB13C787E838135DA9AFAF44E553D9` |
| SSDEEP | `196608:6EGHOLf1akLoQ+nbGr/N7LD3a9ilANDXjW3wP1TP+Ia+EnlyopBJlpyBOy:/wOJWpbGZbQ2MXjb1TPXa2opSD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_95165494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9516549410a34c9ebc068f2e625d96a65a0c3a8f943ce4497c8ff6a22f9e41b5"
    family = "unknown"
    file_name = "9516549410a34c9e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:54"
  condition:
    hash.sha256(0, filesize) == "9516549410a34c9ebc068f2e625d96a65a0c3a8f943ce4497c8ff6a22f9e41b5"
}
```

### Sample 12: `b1efbc09906a1509`

| Field | Value |
|---|---|
| SHA-256 | `b1efbc09906a1509b9d4b1bfa484301a7f2c9ef792b8297fc564cae2252ec130` |
| Family label | `unknown` |
| File name | `b1efbc09906a1509.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:43` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1388f28c40534a17a7f4f47c2a7bd19` |
| SHA-1 | `52944ff2e5f41e9bbd89138275466e950f16ef4c` |
| SHA-256 | `b1efbc09906a1509b9d4b1bfa484301a7f2c9ef792b8297fc564cae2252ec130` |
| SHA3-384 | `29b153acc9ebbd911810c8ee707ed7cbd149817cb3df83a22f189bb8948251bd00dcd9e082133c227badeb39d1e18ea0` |
| TLSH | `T190A51247F276996FD836C2B12589233584260D25DA06F7CB390833F978BB9DC0B897D8` |
| SSDEEP | `49152:5tbeONwph657qOB4nP2rj1cfm/ScdatqV5+kwWExvlGCOkE2:5tbXNwb657qOBxrpcexUqV0PT31` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_b1efbc09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1efbc09906a1509b9d4b1bfa484301a7f2c9ef792b8297fc564cae2252ec130"
    family = "unknown"
    file_name = "b1efbc09906a1509.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:43"
  condition:
    hash.sha256(0, filesize) == "b1efbc09906a1509b9d4b1bfa484301a7f2c9ef792b8297fc564cae2252ec130"
}
```

### Sample 13: `92501aa801804f1e`

| Field | Value |
|---|---|
| SHA-256 | `92501aa801804f1e8283d4e291bc3bf146884b2cc1c944e34fadbdd67db5782d` |
| Family label | `unknown` |
| File name | `92501aa801804f1e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:37` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b534e2b650f941160cc787a72d2b92f6` |
| SHA-1 | `5b005c4a779edb95bea5b43cfba7bc0cb0e44aac` |
| SHA-256 | `92501aa801804f1e8283d4e291bc3bf146884b2cc1c944e34fadbdd67db5782d` |
| SHA3-384 | `dbd955bd77f011880380acc23dcaaaa631950a465f2af0b17ab342e8ab7cb40a19858eb30f965ede70b3b0e28f4672f3` |
| TLSH | `T109360146F759A53FC87750334A6A163216BACD168A82D743795C320C2DBBAEC0F59FC8` |
| SSDEEP | `98304:a4WUKxaNrP7oTWj2shr1mgLfE7yK+EQy4YJ8Ej2D7zfrhOHe:a4WBEQTWCqRmgL87yKpqDV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_92501aa8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92501aa801804f1e8283d4e291bc3bf146884b2cc1c944e34fadbdd67db5782d"
    family = "unknown"
    file_name = "92501aa801804f1e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:37"
  condition:
    hash.sha256(0, filesize) == "92501aa801804f1e8283d4e291bc3bf146884b2cc1c944e34fadbdd67db5782d"
}
```

### Sample 14: `9ceb8225ef67f93a`

| Field | Value |
|---|---|
| SHA-256 | `9ceb8225ef67f93a50d6d31bc2ff25d04b4d9e8886a6f2d50178f0ed56f32903` |
| Family label | `unknown` |
| File name | `9ceb8225ef67f93a.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:30` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `320675cae9c755820eed173d8afeab7a` |
| SHA-1 | `c0ac22051e190493b91c849a03d640e4f4eea43e` |
| SHA-256 | `9ceb8225ef67f93a50d6d31bc2ff25d04b4d9e8886a6f2d50178f0ed56f32903` |
| SHA3-384 | `963ee66aa5d967e4e4bb1b7ebaba6921c91666fdef3682df7ae04a36e5b27771cd7f45f6843cd7c47a803b9391031d53` |
| TLSH | `T1FE261282E7B61E9FCC7B45390AEB533136A69F0BD662C3078554722D6C772C84E48BD8` |
| SSDEEP | `98304:oldj5coKGuEH2bt4XFBtqSzVpkj5Gyhbb5/b5/Fr+xELUaw:oe5EH2xYztqSzDIgyN9/9/FrkwW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_9ceb8225
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ceb8225ef67f93a50d6d31bc2ff25d04b4d9e8886a6f2d50178f0ed56f32903"
    family = "unknown"
    file_name = "9ceb8225ef67f93a.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:30"
  condition:
    hash.sha256(0, filesize) == "9ceb8225ef67f93a50d6d31bc2ff25d04b4d9e8886a6f2d50178f0ed56f32903"
}
```

### Sample 15: `dcbe27a24cf3e5a3`

| Field | Value |
|---|---|
| SHA-256 | `dcbe27a24cf3e5a3218cda6b11e9f47d6fe53cd5cf23c5abe01db3847e6ed83b` |
| Family label | `unknown` |
| File name | `dcbe27a24cf3e5a3.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:23` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dfb67f35d28bf03f8572825a0541309` |
| SHA-1 | `3c3274ae9da64a35200700f610ed1b63eea1facb` |
| SHA-256 | `dcbe27a24cf3e5a3218cda6b11e9f47d6fe53cd5cf23c5abe01db3847e6ed83b` |
| SHA3-384 | `ffe54f51441cb262f5c9d62473b22ee08a9a205aa2aa1a5715ce7545bf89eb67c4ce6783df3188b027f635e8f68d4d77` |
| TLSH | `T1E8A61286B719993EC8BA453308AB97726677DD028E92970B754C372C2C776CC4F1ABC4` |
| SSDEEP | `196608:5vjTd/Nep13kA1ypdGuQQkt+IDz09llCquIFFxQ27yM8aT7hv:TNAkAWYuQQhIGllluMQ4yM8aT7l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_dcbe27a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcbe27a24cf3e5a3218cda6b11e9f47d6fe53cd5cf23c5abe01db3847e6ed83b"
    family = "unknown"
    file_name = "dcbe27a24cf3e5a3.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:23"
  condition:
    hash.sha256(0, filesize) == "dcbe27a24cf3e5a3218cda6b11e9f47d6fe53cd5cf23c5abe01db3847e6ed83b"
}
```

### Sample 16: `32d3e85ec9ab3fde`

| Field | Value |
|---|---|
| SHA-256 | `32d3e85ec9ab3fde391bccabcd1086150656c1845fc41084073924febef3d21b` |
| Family label | `unknown` |
| File name | `32d3e85ec9ab3fde.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:13` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8108bbd332e710467d31eec03feecd02` |
| SHA-1 | `cf45605e0abb1b645115abaefcc54390ab11134a` |
| SHA-256 | `32d3e85ec9ab3fde391bccabcd1086150656c1845fc41084073924febef3d21b` |
| SHA3-384 | `2da3a43722c2729db3a00b9dd985f763dcc2b69ed8ac56b9bd5d959ff5d119bbaffd91f95ae58b3f20eeb2a6057e3287` |
| TLSH | `T186C623DAE3E78C9FC8B21537AB456222B2138D5BC6A2DB031805752D693B6E4FF103D4` |
| SSDEEP | `196608:OeV0LN1ppd6MttBtdCZ1sonH33vDEnArOKfKwjoSVnkrgUTwlw+ysFBlxkzEz34F:OEy1XHtHnCU7HKnjoAkrgDrFrxkWbwlX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_32d3e85e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32d3e85ec9ab3fde391bccabcd1086150656c1845fc41084073924febef3d21b"
    family = "unknown"
    file_name = "32d3e85ec9ab3fde.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:13"
  condition:
    hash.sha256(0, filesize) == "32d3e85ec9ab3fde391bccabcd1086150656c1845fc41084073924febef3d21b"
}
```

### Sample 17: `b2cd41cbc894edbe`

| Field | Value |
|---|---|
| SHA-256 | `b2cd41cbc894edbec76463b46210552b741c69f24eede49e802f05edc28e9824` |
| Family label | `unknown` |
| File name | `b2cd41cbc894edbe.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:06:03` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f78272ac3bd733aebfb38102420097d` |
| SHA-1 | `3ec0b04b8a72a70e4191daafaca2da069b55dac5` |
| SHA-256 | `b2cd41cbc894edbec76463b46210552b741c69f24eede49e802f05edc28e9824` |
| SHA3-384 | `42aa3d555a909dacc8274ecf02161c339efe933a44308659c5f5ffc1547217af0cdcf0bd9a0bd974863bbadd63cf8064` |
| TLSH | `T11B362252B7A8A96FC877D1726D4A2230210ADC62CB43D387B418739D38FF9E84E453E5` |
| SSDEEP | `98304:/YFU/YH+O0FtU5M798qKr0EDvSeCOUbdb7Ao7zM+/XvaSxEX1W:Ay6+PU5MCqo0ELSbRb7AW3aw` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_b2cd41cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2cd41cbc894edbec76463b46210552b741c69f24eede49e802f05edc28e9824"
    family = "unknown"
    file_name = "b2cd41cbc894edbe.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:03"
  condition:
    hash.sha256(0, filesize) == "b2cd41cbc894edbec76463b46210552b741c69f24eede49e802f05edc28e9824"
}
```

### Sample 18: `fd9cbaf75983bffe`

| Field | Value |
|---|---|
| SHA-256 | `fd9cbaf75983bffedaf20a39d17dd3af27b0333059ff71f49b9f3b89ae5d16bc` |
| Family label | `unknown` |
| File name | `fd9cbaf75983bffe.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:05:56` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d99c6b5502e1fc0f849d779ba023d76` |
| SHA-1 | `fb5a0da46365ac8803bbf217a9c267a52536acd3` |
| SHA-256 | `fd9cbaf75983bffedaf20a39d17dd3af27b0333059ff71f49b9f3b89ae5d16bc` |
| SHA3-384 | `3801e617c498fdc41bd7f4a5eb03e1e5d65ce1b1e242be96f8746f7c9fead900102eb920e5f28481fc2de1b1a6693e8f` |
| TLSH | `T189261293F769AA2FCCB78032099A533122528E16C753E74B64583B6D3877BD80F897C5` |
| SSDEEP | `98304:MverDDbpwVVM6P+KA/tGrtNtb0qyReOPfNIbPctP/mrDTYR:C+DblhKAY9vMeOXNILcqD6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_fd9cbaf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd9cbaf75983bffedaf20a39d17dd3af27b0333059ff71f49b9f3b89ae5d16bc"
    family = "unknown"
    file_name = "fd9cbaf75983bffe.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:56"
  condition:
    hash.sha256(0, filesize) == "fd9cbaf75983bffedaf20a39d17dd3af27b0333059ff71f49b9f3b89ae5d16bc"
}
```

### Sample 19: `01e7e1a6a72db294`

| Field | Value |
|---|---|
| SHA-256 | `01e7e1a6a72db29443c8924f892abab87897e22f406cd77562b667d072ae0829` |
| Family label | `unknown` |
| File name | `a28d8176b24dec89.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:05:55` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00128663796f6247a0a881de3e60fdaf` |
| SHA-1 | `28403a6878c4768dfb01da14d57c76fdc74cbc50` |
| SHA-256 | `01e7e1a6a72db29443c8924f892abab87897e22f406cd77562b667d072ae0829` |
| SHA3-384 | `d423367d6c74f73bc421f8810b55443501b697ac55c55b3b10ee463ff1f41e9add986f27cc80e843addd6617de18346c` |
| IMPHASH | `c462deadf64d8cc1b63e256a1b43afb6` |
| TLSH | `T14325DF15FA9804F8D1A79134CA22C672E6717C99477096DF13E82E5B7E376E08D3EB20` |
| SSDEEP | `24576:BWoSdPnU8INGD8FP9WRJIYDlvjwQUYrpJ:BJShUwgFFZypcQUSJ` |
| ICON-DHASH | `6563bbd756505099` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_01e7e1a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01e7e1a6a72db29443c8924f892abab87897e22f406cd77562b667d072ae0829"
    family = "unknown"
    file_name = "a28d8176b24dec89.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:05:55"
  condition:
    hash.sha256(0, filesize) == "01e7e1a6a72db29443c8924f892abab87897e22f406cd77562b667d072ae0829"
}
```

### Sample 20: `2a139227e708de49`

| Field | Value |
|---|---|
| SHA-256 | `2a139227e708de495ad554704aefa132a061530c223f04b09428cdf530c9b6f5` |
| Family label | `unknown` |
| File name | `2a139227e708de49.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:05:48` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95b72d683e3e264b4fe1b8dfcc319fb0` |
| SHA-1 | `de8abdf1890dc85a9814e66f3c6dc6dc076717ef` |
| SHA-256 | `2a139227e708de495ad554704aefa132a061530c223f04b09428cdf530c9b6f5` |
| SHA3-384 | `ff246afa532099b5211b760cd38221092c1cdf70afe08013d328159f1f8d83a9e4dfe41a935cf08f5e9798c4cb4a204a` |
| TLSH | `T1DC16337BFA7D503FE14AC13F18BC0844A5EA4BC2616257291AFEBFC66703094864A777` |
| SSDEEP | `98304:tQQQQQQArqkTU8Gx9VxLYuWuKPnAkjeJxZwHXCmLFdtA8/3gRPY1I5+I0KOdb/5s:tQQQQQQRk+7xLjKAkjehwHXtLvtA8/w/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_2a139227
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a139227e708de495ad554704aefa132a061530c223f04b09428cdf530c9b6f5"
    family = "unknown"
    file_name = "2a139227e708de49.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:48"
  condition:
    hash.sha256(0, filesize) == "2a139227e708de495ad554704aefa132a061530c223f04b09428cdf530c9b6f5"
}
```

### Sample 21: `d6fbaa7e2115180b`

| Field | Value |
|---|---|
| SHA-256 | `d6fbaa7e2115180bcccd88769abbe17a5011c7e4129b4ad126b533ae0f5797c2` |
| Family label | `unknown` |
| File name | `d6fbaa7e2115180b.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:05:41` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6bc9e0390aeb1b5957e54e9c3aad88d0` |
| SHA-1 | `4c90b551076da27e6124f78b2f397f5246cf0068` |
| SHA-256 | `d6fbaa7e2115180bcccd88769abbe17a5011c7e4129b4ad126b533ae0f5797c2` |
| SHA3-384 | `6b1db601e1f9f9f4aef5d2c9fed74eafcc210657824235e439e8caf90294fa657ecf955b4ae1a138fb6c6426dda01e60` |
| TLSH | `T19216337BFA7D653FC149C57F28BC150664DA8AC12252671C1EFE3FC67B020908A9A367` |
| SSDEEP | `98304:tR93KgEQMyEczAkjeJxZwHXCmLFdtA8/3gRPY1I5+I0KOdz/5Zf:3dKgEedAkjehwHXtLvtA8/wO1IQz/X` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_d6fbaa7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6fbaa7e2115180bcccd88769abbe17a5011c7e4129b4ad126b533ae0f5797c2"
    family = "unknown"
    file_name = "d6fbaa7e2115180b.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:41"
  condition:
    hash.sha256(0, filesize) == "d6fbaa7e2115180bcccd88769abbe17a5011c7e4129b4ad126b533ae0f5797c2"
}
```

### Sample 22: `339a99f28e6c990c`

| Field | Value |
|---|---|
| SHA-256 | `339a99f28e6c990c1a1e6039bccce48b2f89e3e4e6556825e5fef00e9adc73b5` |
| Family label | `unknown` |
| File name | `339a99f28e6c990c.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:05:34` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `146201643ef5b355d713b147bbc7fe86` |
| SHA-1 | `e1eb929697d6b9f3a645254324a8cf2992b1ae4e` |
| SHA-256 | `339a99f28e6c990c1a1e6039bccce48b2f89e3e4e6556825e5fef00e9adc73b5` |
| SHA3-384 | `e0727cee28726a5b524c36abf3b2de5b1cfe6721d0850e656961fe4c4d60c61da2f0fbb6ffd4d392ae6598114bb4daa7` |
| TLSH | `T10416332BF9BE703FD245C57F287C050A96EA978651920B2C1EED7FC537034848A9A727` |
| SSDEEP | `98304:DeSwqwkLdopSuyAipy7HAkjeJxZwHXCmLFdtA8/3gRPY1I5+I0K5dc/5ZZ:De5qhalyAaybAkjehwHXtLvtA8/wO1IK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_339a99f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "339a99f28e6c990c1a1e6039bccce48b2f89e3e4e6556825e5fef00e9adc73b5"
    family = "unknown"
    file_name = "339a99f28e6c990c.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:34"
  condition:
    hash.sha256(0, filesize) == "339a99f28e6c990c1a1e6039bccce48b2f89e3e4e6556825e5fef00e9adc73b5"
}
```

### Sample 23: `c0edf8274650412d`

| Field | Value |
|---|---|
| SHA-256 | `c0edf8274650412db558dfea1c9389ecffcf773565e473bc01b86835a5ae9b50` |
| Family label | `unknown` |
| File name | `c0edf8274650412d.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:05:27` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `69de4ccb6825b3e4a339a90f54f39356` |
| SHA-1 | `38e7b5dd66261f7f6eff8d112b02e74b5dba3787` |
| SHA-256 | `c0edf8274650412db558dfea1c9389ecffcf773565e473bc01b86835a5ae9b50` |
| SHA3-384 | `19402de287915f5ccee51bab936f18ff4654997f8f215808971984edf77905eba72f15a5d192c58ae6364d15600d4473` |
| TLSH | `T16CD51282FB69582EC8B741335D6A53352616DE17CA43A74B98983B3C3C7B2C80F95BD4` |
| SSDEEP | `49152:ZDihFL/x2yV6Qeq29+X8wfifOUpBchhXuXkyrWZaljgdja+FWlni5hYgAwrb:UhFL/x2yUF9+MwfUOGK+W1F5jrb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_c0edf827
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0edf8274650412db558dfea1c9389ecffcf773565e473bc01b86835a5ae9b50"
    family = "unknown"
    file_name = "c0edf8274650412d.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:27"
  condition:
    hash.sha256(0, filesize) == "c0edf8274650412db558dfea1c9389ecffcf773565e473bc01b86835a5ae9b50"
}
```

### Sample 24: `ddf5ea68e82313e3`

| Field | Value |
|---|---|
| SHA-256 | `ddf5ea68e82313e39db916f5fcfbc1002419a3490ab85c5e868e70be36f92176` |
| Family label | `unknown` |
| File name | `ddf5ea68e82313e3.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:05:21` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d897e255bee2a9d96f7b1b766da2f1d5` |
| SHA-1 | `2984ce1468074d026e58b6f79172af2afbec4b59` |
| SHA-256 | `ddf5ea68e82313e39db916f5fcfbc1002419a3490ab85c5e868e70be36f92176` |
| SHA3-384 | `4e4d4fdac01ab3c7b39f36f2c9c400eeeccb1fccb25dede95de984935549fcc7daa344ff44e7949a3691da9a5a426a34` |
| TLSH | `T17016333BFA7EB13FD04AC57F18BC050A51D69B8161952B281DFEAFC76B030944A99363` |
| SSDEEP | `98304:eTCKGg28th4ak3rFzkAVmdAkjeJxZwHXCmLFdtA8/3gRPY1I5+I0KodS/5Z5:eTG+s3rFRVmdAkjehwHXtLvtA8/wO1It` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_ddf5ea68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddf5ea68e82313e39db916f5fcfbc1002419a3490ab85c5e868e70be36f92176"
    family = "unknown"
    file_name = "ddf5ea68e82313e3.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:21"
  condition:
    hash.sha256(0, filesize) == "ddf5ea68e82313e39db916f5fcfbc1002419a3490ab85c5e868e70be36f92176"
}
```

### Sample 25: `e87269c1bb9db977`

| Field | Value |
|---|---|
| SHA-256 | `e87269c1bb9db9777d7252b70c31b56f6fc5b5339cb9d1e2fe76add95dd36939` |
| Family label | `unknown` |
| File name | `e87269c1bb9db977.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:05:13` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7998f6b17a7407774a3b0027b89ad0ec` |
| SHA-1 | `4041d3320e73c58d46efbd65d5b78408baac1263` |
| SHA-256 | `e87269c1bb9db9777d7252b70c31b56f6fc5b5339cb9d1e2fe76add95dd36939` |
| SHA3-384 | `0cb782aa293bdb480e6c3edc2ab766472c9040197a463f0bf0b6d1756d7ad04c32902443ce655f8b6e6c4375a3b152e0` |
| TLSH | `T17B061200CF4FA0ABDE9540339CD94B2596741580C908FEF90365E75AAE37353BA66CBE` |
| SSDEEP | `49152:cJVPXXl+c9CH2x7v4U9sXhpA4Dkpopcsyu2T7og1vqcZe5UnPrsMNsXh5Ag9MRw:Kopcs6ov` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_e87269c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e87269c1bb9db9777d7252b70c31b56f6fc5b5339cb9d1e2fe76add95dd36939"
    family = "unknown"
    file_name = "e87269c1bb9db977.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:05:13"
  condition:
    hash.sha256(0, filesize) == "e87269c1bb9db9777d7252b70c31b56f6fc5b5339cb9d1e2fe76add95dd36939"
}
```

### Sample 26: `200e3146708d8837`

| Field | Value |
|---|---|
| SHA-256 | `200e3146708d883705109f05ca479ed880100ce79638273252edd0f6d400efd6` |
| Family label | `unknown` |
| File name | `200e3146708d8837.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:05:07` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0719d2bc8cd15555cc0e4c2b1422888a` |
| SHA-1 | `8f8d79936706c974b53824979a5eaeb734ac4d23` |
| SHA-256 | `200e3146708d883705109f05ca479ed880100ce79638273252edd0f6d400efd6` |
| SHA3-384 | `96ddff75ef66f73fff49ba317e4ead8fa23bd8669946a51596519f1eeda2551a4c75b43c32d2bc3fae871df42ae8ffad` |
| TLSH | `T1CBF51224EA6A522ADCC452B39C235F0525A0669C5ACCF7FD63388F473E31757B673222` |
| SSDEEP | `49152:Dl26EW9EVj/KG5GFF3sMD9b4tb/Mu56bxlU2p1:DlSbC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_200e3146
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "200e3146708d883705109f05ca479ed880100ce79638273252edd0f6d400efd6"
    family = "unknown"
    file_name = "200e3146708d8837.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:05:07"
  condition:
    hash.sha256(0, filesize) == "200e3146708d883705109f05ca479ed880100ce79638273252edd0f6d400efd6"
}
```

### Sample 27: `32691b457846c4e5`

| Field | Value |
|---|---|
| SHA-256 | `32691b457846c4e557db89918eb3f6cbf9ffc1970ae4878ce4b985de71ec5718` |
| Family label | `unknown` |
| File name | `32691b457846c4e5.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:05:00` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6d3b35e1eb56704fcb6c06fdb56e2a95` |
| SHA-1 | `f5d6e5a29052897aa273de12e3be6fed73273f51` |
| SHA-256 | `32691b457846c4e557db89918eb3f6cbf9ffc1970ae4878ce4b985de71ec5718` |
| SHA3-384 | `7db5ae307b3bd70e615c1b2e2d641a1df02755aa2627f607a92192f7d315a0274eae5825fd7f2602473afa19f65cd1ca` |
| TLSH | `T13516229C37F623B7C94510718C1DCF0955A126E58E04B2EAA357C6852D39ED3BEA3363` |
| SSDEEP | `49152:ynXaj7zhVK9a66XhCE0fHmqGiqmlcbmEEUV+l20YAC/tMgTwr+VpXoB6E63haEWt:yXaj7mKV+l2TNtMgTwroi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_32691b45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32691b457846c4e557db89918eb3f6cbf9ffc1970ae4878ce4b985de71ec5718"
    family = "unknown"
    file_name = "32691b457846c4e5.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:05:00"
  condition:
    hash.sha256(0, filesize) == "32691b457846c4e557db89918eb3f6cbf9ffc1970ae4878ce4b985de71ec5718"
}
```

### Sample 28: `3b91a496cc16c3a7`

| Field | Value |
|---|---|
| SHA-256 | `3b91a496cc16c3a7c8d24f37101999ed3b9aadfa07a233cac1ad64105c08634f` |
| Family label | `unknown` |
| File name | `3b91a496cc16c3a7.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:54` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `038afb445672cdd8432e10e44093973b` |
| SHA-1 | `5b2faa54185bc1da46268f83f2f217b8062abf17` |
| SHA-256 | `3b91a496cc16c3a7c8d24f37101999ed3b9aadfa07a233cac1ad64105c08634f` |
| SHA3-384 | `7a712248a55394bc4c40235ba8091a35605b31f09d9c6ef97aeafd825222c443f0e9517fe2f8d29c90cddedad010bd2d` |
| TLSH | `T12A262304827F2264E00E6A3298D51BA169F07EC29508BFFED7329F627D777427583276` |
| SSDEEP | `49152:kkL4shEvEP6x7b2jMloabwaq6ihRA0oiiwqv693ZYwbIus1lzu1nZElElkoDwywW:bEZur` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_3b91a496
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b91a496cc16c3a7c8d24f37101999ed3b9aadfa07a233cac1ad64105c08634f"
    family = "unknown"
    file_name = "3b91a496cc16c3a7.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:54"
  condition:
    hash.sha256(0, filesize) == "3b91a496cc16c3a7c8d24f37101999ed3b9aadfa07a233cac1ad64105c08634f"
}
```

### Sample 29: `7f8e23a336cf4c67`

| Field | Value |
|---|---|
| SHA-256 | `7f8e23a336cf4c67474cd1427b1f7d202cbbfe7caeca3a08b0a6fbd73390075a` |
| Family label | `unknown` |
| File name | `7f8e23a336cf4c67.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:47` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `670e812dac2c9580aa617553f8ad0958` |
| SHA-1 | `dfa2466037d885cc2d3329ca918f6f2ae10f61af` |
| SHA-256 | `7f8e23a336cf4c67474cd1427b1f7d202cbbfe7caeca3a08b0a6fbd73390075a` |
| SHA3-384 | `6b6f8ff24c4571e6f3b051481066ff5e5ed965b61a7667f6bc423e37e62fefdc3e48237775183c686e0614d9efad6ea2` |
| TLSH | `T1B50623504B7E16A1C9D46072CC300FFA35749BD81A08A6E96234DF4B2D3D7B36AE716E` |
| SSDEEP | `49152:WcOY7ePHHGgX7/T64gCpAFh/NEqI8yc6Yv1iqFJMVem/Rntys0WjAlhDN0K0Ws+i:WcqvqA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_7f8e23a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f8e23a336cf4c67474cd1427b1f7d202cbbfe7caeca3a08b0a6fbd73390075a"
    family = "unknown"
    file_name = "7f8e23a336cf4c67.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:47"
  condition:
    hash.sha256(0, filesize) == "7f8e23a336cf4c67474cd1427b1f7d202cbbfe7caeca3a08b0a6fbd73390075a"
}
```

### Sample 30: `6c403c32e8f8b6f8`

| Field | Value |
|---|---|
| SHA-256 | `6c403c32e8f8b6f8406522c582bcf1687f6003011bbe2abff84a52e9f076f634` |
| Family label | `unknown` |
| File name | `6c403c32e8f8b6f8.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:40` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38d607efdeb21c0ebc374bfb3eded74d` |
| SHA-1 | `d3b587e0dbad737483407ad6de1d8fff3257435f` |
| SHA-256 | `6c403c32e8f8b6f8406522c582bcf1687f6003011bbe2abff84a52e9f076f634` |
| SHA3-384 | `405cd9be5a97adb3e87332350ca87a26050024bbbba9953c6314068b45975711b953513103e2b0e36806c72ed4680d07` |
| TLSH | `T15F162224023632ADE241523168451FD96AD46BF20D0EBEFB9729D7612C37BC3A5A3737` |
| SSDEEP | `49152:5bMPAqzhhEYGw44CkbV1Bzc8cvvTE3pjGOq8/+g28PymCnvRYNREA6EGMsULL1Bw:FMYGZxZRwuM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_6c403c32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c403c32e8f8b6f8406522c582bcf1687f6003011bbe2abff84a52e9f076f634"
    family = "unknown"
    file_name = "6c403c32e8f8b6f8.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:40"
  condition:
    hash.sha256(0, filesize) == "6c403c32e8f8b6f8406522c582bcf1687f6003011bbe2abff84a52e9f076f634"
}
```

### Sample 31: `09eae5bbecaaa2ad`

| Field | Value |
|---|---|
| SHA-256 | `09eae5bbecaaa2ad35eb0481c431223cb0e80c5add5f381ffd8fb69fcb55e4bb` |
| Family label | `unknown` |
| File name | `09eae5bbecaaa2ad.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:34` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f141c13e6edb222f95ccc7e3a1f11979` |
| SHA-1 | `bfad2239155ae6d935742bff7c8fa2efcab07736` |
| SHA-256 | `09eae5bbecaaa2ad35eb0481c431223cb0e80c5add5f381ffd8fb69fcb55e4bb` |
| SHA3-384 | `cb1ddf098d1a49eab289b12a28e99db615fc0a3c2d6f9a5ea27dc21792db3486f8d526a5e039f8aa9bef8853ad31cc2e` |
| TLSH | `T1FB061280CE7F91D7C95D40735CC94B1649B43081CE88DEEA5345AA8ACD3B393B7968FA` |
| SSDEEP | `49152:l1pPu+v4F8u2cDsf5dpxTNoSnyzKcfq3Ggx6bsuGEdGznvZW:x7JoSyzT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_09eae5bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09eae5bbecaaa2ad35eb0481c431223cb0e80c5add5f381ffd8fb69fcb55e4bb"
    family = "unknown"
    file_name = "09eae5bbecaaa2ad.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:34"
  condition:
    hash.sha256(0, filesize) == "09eae5bbecaaa2ad35eb0481c431223cb0e80c5add5f381ffd8fb69fcb55e4bb"
}
```

### Sample 32: `6b66ca4400d0e9d2`

| Field | Value |
|---|---|
| SHA-256 | `6b66ca4400d0e9d2ae20506f1f0bb808117bfb139543f71adff6beaf562edb5f` |
| Family label | `unknown` |
| File name | `6b66ca4400d0e9d2.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:28` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `464c6014dbaf80b6bcd0c6260b578c89` |
| SHA-1 | `4b6c67d563fb763ee6e2fcce0536d868ab38e671` |
| SHA-256 | `6b66ca4400d0e9d2ae20506f1f0bb808117bfb139543f71adff6beaf562edb5f` |
| SHA3-384 | `d8e96e442aee93b860efb54a1df49f8f746f86bcc09d49ee26f1d9e3fe0f807f168cb323e46d94ebc67f227ac8c0a392` |
| TLSH | `T110261200E7790776DBC422324C115F59D96C2BC0FE48EAF962B186373936663B6F7622` |
| SSDEEP | `49152:7LFqwztOHIC1UtuJ3qX3pXre3WnPr5eqzvQH+i1yVY9NmZI:7z82a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_6b66ca44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b66ca4400d0e9d2ae20506f1f0bb808117bfb139543f71adff6beaf562edb5f"
    family = "unknown"
    file_name = "6b66ca4400d0e9d2.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:28"
  condition:
    hash.sha256(0, filesize) == "6b66ca4400d0e9d2ae20506f1f0bb808117bfb139543f71adff6beaf562edb5f"
}
```

### Sample 33: `5b048629afe29861`

| Field | Value |
|---|---|
| SHA-256 | `5b048629afe29861bbcc53c61c2595d63604a59ae3237acd49ae0082db95581d` |
| Family label | `unknown` |
| File name | `5b048629afe29861.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:21` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `81e690234cf7aa4f1cd63d6f5549bf51` |
| SHA-1 | `83bfde53697a35cc5f0b01bc664d54c8e383f998` |
| SHA-256 | `5b048629afe29861bbcc53c61c2595d63604a59ae3237acd49ae0082db95581d` |
| SHA3-384 | `c76b32521c6f829a3cddf22a3fd4131a84d0d6215dd37171d7fcc4063d35798fcfd906ee140607c90db8ffb8da4cde9a` |
| TLSH | `T1D4161240CE5BA1EBDD4910329CDA4B2586B02690CC4CEEE55395F31ACE37653BE538FA` |
| SSDEEP | `49152:/NWhIwCYfm20S2p+HDyVYXpqeUfqirQ6cGUqiIwh022ysHYFDIV:/NMXoekRMLW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_5b048629
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b048629afe29861bbcc53c61c2595d63604a59ae3237acd49ae0082db95581d"
    family = "unknown"
    file_name = "5b048629afe29861.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:21"
  condition:
    hash.sha256(0, filesize) == "5b048629afe29861bbcc53c61c2595d63604a59ae3237acd49ae0082db95581d"
}
```

### Sample 34: `4ca052488940d97e`

| Field | Value |
|---|---|
| SHA-256 | `4ca052488940d97ed02209a4eda4aa0b97d289c13c31c68607b5c8ff232b0e7f` |
| Family label | `unknown` |
| File name | `4ca052488940d97e.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:14` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3d48a066df0a49b1b731b52d1daf972` |
| SHA-1 | `6634b16d60e9097bf9cf4a5ebea707957ea63d18` |
| SHA-256 | `4ca052488940d97ed02209a4eda4aa0b97d289c13c31c68607b5c8ff232b0e7f` |
| SHA3-384 | `3df5499cf747bc8c0c2761701fb1599a4fb47a663f2b82d61aea845616de3b2482b7d914e835fe7221c84fbf1042b52f` |
| TLSH | `T1561602108AAF5097C8561033ACD60B2542B47DC1CC4CEEF54395AB67EF37653B2A68BB` |
| SSDEEP | `49152:jMmXVyoAcDlZxYXk3FwbcLWHC3X30ZMVMev/fut9KsrvB2j+nBwD8dURCnHF2pmV:Q8V5RbA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_4ca05248
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ca052488940d97ed02209a4eda4aa0b97d289c13c31c68607b5c8ff232b0e7f"
    family = "unknown"
    file_name = "4ca052488940d97e.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:14"
  condition:
    hash.sha256(0, filesize) == "4ca052488940d97ed02209a4eda4aa0b97d289c13c31c68607b5c8ff232b0e7f"
}
```

### Sample 35: `36f99bab3d277921`

| Field | Value |
|---|---|
| SHA-256 | `36f99bab3d2779219e4666b0bf322c8258094848f6869d99f57a988a1e021d99` |
| Family label | `unknown` |
| File name | `36f99bab3d277921.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:08` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `27c8e88cb2fdd24f84971cec9be49f87` |
| SHA-1 | `085b67f70b72ad76786f96b4354d4806c0391fd6` |
| SHA-256 | `36f99bab3d2779219e4666b0bf322c8258094848f6869d99f57a988a1e021d99` |
| SHA3-384 | `66ac66636722a0e16e6b882c291bebe2dbd9429c37383fe67415843f68bdf517ea64de2d3b2760a89100db7cfe44d076` |
| TLSH | `T154162340E36B26E7F54829329C7D2F7A156022B10A44BAFA23F5D376343D743AB63563` |
| SSDEEP | `49152:YjcqSPjvyCF9kXrd81n9ITAgAQtn5cYdq2GV7zXfjvaCF9yTr9I1RjI5OkyW:Yjz/8Y67k` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_36f99bab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36f99bab3d2779219e4666b0bf322c8258094848f6869d99f57a988a1e021d99"
    family = "unknown"
    file_name = "36f99bab3d277921.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:08"
  condition:
    hash.sha256(0, filesize) == "36f99bab3d2779219e4666b0bf322c8258094848f6869d99f57a988a1e021d99"
}
```

### Sample 36: `d4ba282b5a09a166`

| Field | Value |
|---|---|
| SHA-256 | `d4ba282b5a09a166919f1134370f863dc7e8701615724b6c706ffb204d515c89` |
| Family label | `unknown` |
| File name | `d4ba282b5a09a166.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:04:01` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2cc54f08e2189c9de58c5d666317461e` |
| SHA-1 | `563d15f762317b6e30600ff2f22df28bb8742e36` |
| SHA-256 | `d4ba282b5a09a166919f1134370f863dc7e8701615724b6c706ffb204d515c89` |
| SHA3-384 | `20e0c595cc6c4d5b0d0dc7f7f9639f4b1222c6472b1249d019f2952265f289821c0060469826fa97fb374562bfedfa37` |
| TLSH | `T186061250E71E826BEC848273DC214F460090778CDED8E7F7863596EAB836693B5E7172` |
| SSDEEP | `49152:J8xY7baW8VKsvqk5SgwLLUzWF6rPW2qGFepC6xxai2XuMFCE1qgwj1t:ye6K` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_d4ba282b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4ba282b5a09a166919f1134370f863dc7e8701615724b6c706ffb204d515c89"
    family = "unknown"
    file_name = "d4ba282b5a09a166.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:01"
  condition:
    hash.sha256(0, filesize) == "d4ba282b5a09a166919f1134370f863dc7e8701615724b6c706ffb204d515c89"
}
```

### Sample 37: `06816db99318e092`

| Field | Value |
|---|---|
| SHA-256 | `06816db99318e0922e1836bcba6865f7db2b5537ce3e58fdb91850bd3b8a6854` |
| Family label | `unknown` |
| File name | `06816db99318e092.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:03:55` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cab5c01640fad8a37319315fdb5bfefc` |
| SHA-1 | `6088a10741d36ce1f480411f9c8f4eb59df68fb8` |
| SHA-256 | `06816db99318e0922e1836bcba6865f7db2b5537ce3e58fdb91850bd3b8a6854` |
| SHA3-384 | `f807b0969eb06e598ad82aca4c54551901c95449fac81fba67e9e550c2efce1d736b9ebbc2b9d3c5cf75b91c8c8d73c9` |
| TLSH | `T1AB061260CF5F60AAE94600336CAE8B55877010B0CD0CEDEA5729E65A9E3B7D37642C77` |
| SSDEEP | `49152:/o5BvvGIWNvIhdVpWUhrhGf0xpYGmm//HG0W91IXlbxCmvrh2h:A/fPmmM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_06816db9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06816db99318e0922e1836bcba6865f7db2b5537ce3e58fdb91850bd3b8a6854"
    family = "unknown"
    file_name = "06816db99318e092.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:55"
  condition:
    hash.sha256(0, filesize) == "06816db99318e0922e1836bcba6865f7db2b5537ce3e58fdb91850bd3b8a6854"
}
```

### Sample 38: `f8245cbfe66baca0`

| Field | Value |
|---|---|
| SHA-256 | `f8245cbfe66baca04c9939592260544002c5c449f6e6530ea3369ed386f18611` |
| Family label | `unknown` |
| File name | `f8245cbfe66baca0.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:03:49` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `638d26e650832b5ac3552447190ba012` |
| SHA-1 | `34b997f15495b6e03d7f93276b4d4175309f5588` |
| SHA-256 | `f8245cbfe66baca04c9939592260544002c5c449f6e6530ea3369ed386f18611` |
| SHA3-384 | `1fa990a39e01ceff55c545290896d14626f15a94fc147bca81e9b7f0a61daf42575f5a264939dc55ac957b532bd87f2a` |
| TLSH | `T1BC1623209B7636E6E58498758C252FC598A02DE05D04FAFE1278DF732D7AB4373A7321` |
| SSDEEP | `49152:hk1pfD9neZTFdDafjsD8B6SVbP08QZygiXpRjQJCD6yoZIHoOmBZH9BIP5yTwjYR:hk1p79hgCjQJeovv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_f8245cbf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8245cbfe66baca04c9939592260544002c5c449f6e6530ea3369ed386f18611"
    family = "unknown"
    file_name = "f8245cbfe66baca0.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:49"
  condition:
    hash.sha256(0, filesize) == "f8245cbfe66baca04c9939592260544002c5c449f6e6530ea3369ed386f18611"
}
```

### Sample 39: `dd906c31715d63a2`

| Field | Value |
|---|---|
| SHA-256 | `dd906c31715d63a2ea16b78515373e07bb628c775f0366b4fe63cacfff018211` |
| Family label | `unknown` |
| File name | `dd906c31715d63a2.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:03:42` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e9a4ab73c60835d0481e476c9cef5b87` |
| SHA-1 | `823812c2f741609dc1f023f4a8cdf22490c42bd9` |
| SHA-256 | `dd906c31715d63a2ea16b78515373e07bb628c775f0366b4fe63cacfff018211` |
| SHA3-384 | `cbf2e8315501990072eeb3f396aa7d4c957f32947a618009fbd0876e26fab0304a7c0290166af541ef0896556b4883c6` |
| TLSH | `T1C1061240CE9F5166C99850339C8E8B154B7132E0CE8CDDE6531AA29ADD3E2D373971EB` |
| SSDEEP | `49152:LeGlhrjGkhlR6+qranI/T4LErG3/VAHoJpIIC4D/pnkW88ZSvLHbMu+yNcF/SXmK:LeGlvhgWhRWqSVxK/6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_dd906c31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd906c31715d63a2ea16b78515373e07bb628c775f0366b4fe63cacfff018211"
    family = "unknown"
    file_name = "dd906c31715d63a2.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:42"
  condition:
    hash.sha256(0, filesize) == "dd906c31715d63a2ea16b78515373e07bb628c775f0366b4fe63cacfff018211"
}
```

### Sample 40: `da683003049c3f20`

| Field | Value |
|---|---|
| SHA-256 | `da683003049c3f2021ac834e3c55381d23b9c9f9589cc69670628c0b6ee3ca19` |
| Family label | `unknown` |
| File name | `da683003049c3f20.macho` |
| File type | `macho` |
| First seen | `2026-12-09 11:03:36` |
| Reporter | `ph4ntom_rev` |
| Tags | `AMOS, Mach-O, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f110a304fd7c478708fdc1af4366765` |
| SHA-1 | `bda4e7dff5748435f5b6a61cf98b49d9aaaf79cf` |
| SHA-256 | `da683003049c3f2021ac834e3c55381d23b9c9f9589cc69670628c0b6ee3ca19` |
| SHA3-384 | `91c4d260ac25b02236e0e995ffcce63d05b97407fc9cf2fd229049002af6f4fc3f348a9986f867044e9cc538af7e13c5` |
| TLSH | `T1A61612508FAF516AD9D80073BDCA8B16457022E0CF88D5D52395A29BDE3B3C3B6570EB` |
| SSDEEP | `24576:2Krmxf3phMLt1IRT6ig7IRvORFJV2yYqJJXUOSjj8ZeINdEod7sDv+P4UfrYTUxz:q3j9D8lJZH4irYCCuQdf2VcxlZtIZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_da683003
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da683003049c3f2021ac834e3c55381d23b9c9f9589cc69670628c0b6ee3ca19"
    family = "unknown"
    file_name = "da683003049c3f20.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:36"
  condition:
    hash.sha256(0, filesize) == "da683003049c3f2021ac834e3c55381d23b9c9f9589cc69670628c0b6ee3ca19"
}
```

### Sample 41: `81418be9d77e7153`

| Field | Value |
|---|---|
| SHA-256 | `81418be9d77e7153711b63e6541a8e7136778cd4a5a8b89de6a03651c21a3e79` |
| Family label | `ValleyRAT` |
| File name | `81418be9d77e7153.dll` |
| File type | `dll` |
| First seen | `2026-12-09 11:03:29` |
| Reporter | `ph4ntom_rev` |
| Tags | `dll, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1201cb4e0bd5d1c7d32cc1b625c0409f` |
| SHA-1 | `f985268a08ec330b54d48dcc4b49529764768e97` |
| SHA-256 | `81418be9d77e7153711b63e6541a8e7136778cd4a5a8b89de6a03651c21a3e79` |
| SHA3-384 | `aad619cd58b15ec448c1859745075d3319027caff5d45e7841ba0264b9e0c9b79aedc78a10491fe9d3331323584908b7` |
| IMPHASH | `e04b10074f38faa0a921c134c2e3ccc7` |
| TLSH | `T16FE3E50172808464F76D0B311825F5E44A6DAD389AE0E99FE7787E3A5E712C39E3391F` |
| SSDEEP | `3072:G6mhiSbDRu4/KSDMwprx9ggw/TkLpe6/jHn:Gziau4vjqALpjbHn` |
| ICON-DHASH | `818da080a0a0a0a2` |

#### Technical Assessment

- The sample is tracked as `ValleyRAT` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ValleyRAT_041_81418be9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81418be9d77e7153711b63e6541a8e7136778cd4a5a8b89de6a03651c21a3e79"
    family = "ValleyRAT"
    file_name = "81418be9d77e7153.dll"
    file_type = "dll"
    first_seen = "2026-12-09 11:03:29"
  condition:
    hash.sha256(0, filesize) == "81418be9d77e7153711b63e6541a8e7136778cd4a5a8b89de6a03651c21a3e79"
}
```

### Sample 42: `faf1aa094127ccf6`

| Field | Value |
|---|---|
| SHA-256 | `faf1aa094127ccf6c12e0b62f5dd42c82c2d1aa582b5681a24286d58c9774678` |
| Family label | `QuasarRAT` |
| File name | `faf1aa094127ccf6.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:03:25` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `185cc9b624780957f88391046249d932` |
| SHA-1 | `d85fccecdd476bc068bf49104dbe53c974c174d2` |
| SHA-256 | `faf1aa094127ccf6c12e0b62f5dd42c82c2d1aa582b5681a24286d58c9774678` |
| SHA3-384 | `07246c2c785a8b07868700de0944224f28de8a1fef3c86c8648585c3a1c47d1825007681abf34976bfdd6d122ce020b4` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T12A850110B3E88107E2BF2BB9A4B616554B33F552D93ADB4F4D88906D1EA7780DE503B3` |
| SSDEEP | `24576:4g0icfHyclOYM5NKij8QzO4lcHNF0tXZWLuyWfEez81mI44:4g0LSGOGqnXpyWk` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_042_faf1aa09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "faf1aa094127ccf6c12e0b62f5dd42c82c2d1aa582b5681a24286d58c9774678"
    family = "QuasarRAT"
    file_name = "faf1aa094127ccf6.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:03:25"
  condition:
    hash.sha256(0, filesize) == "faf1aa094127ccf6c12e0b62f5dd42c82c2d1aa582b5681a24286d58c9774678"
}
```

### Sample 43: `a28d8176b24dec89`

| Field | Value |
|---|---|
| SHA-256 | `a28d8176b24dec891970cf4146f6b6f5283a56188519c0c3e1376a2fc6067399` |
| Family label | `unknown` |
| File name | `a28d8176b24dec89.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:03:19` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, unpacked, upx, ValleyRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2a3182b9eddd382bfe1aa5563b496cac` |
| SHA-1 | `e18a8695c2735e8ea2ea3d6125214a5f780c7601` |
| SHA-256 | `a28d8176b24dec891970cf4146f6b6f5283a56188519c0c3e1376a2fc6067399` |
| SHA3-384 | `af867597504077267b2f29a6ee310fc6c2348d2f8bcd22069bc959eefe6fe35cbc4c83de025184bdbf7ec4f41ae1afbb` |
| IMPHASH | `53c7baad6573b6d82d1cb78f486d5ee1` |
| TLSH | `T152F423053E43E2A1DA4116705414F7F41927BC939ECDAA289EA7F74FAD312C3A6607CE` |
| SSDEEP | `24576:s8drt5ZuO57IYKhhjSq/y50MN3nAlf3Y:hrcq6j/ABN3nqf3Y` |
| ICON-DHASH | `6563bbd756505099` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_a28d8176
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a28d8176b24dec891970cf4146f6b6f5283a56188519c0c3e1376a2fc6067399"
    family = "unknown"
    file_name = "a28d8176b24dec89.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:03:19"
  condition:
    hash.sha256(0, filesize) == "a28d8176b24dec891970cf4146f6b6f5283a56188519c0c3e1376a2fc6067399"
}
```

### Sample 44: `64591acd1630d614`

| Field | Value |
|---|---|
| SHA-256 | `64591acd1630d6145609c92fdd030aaef789fbb8f28e7a4b78fc51cd191536e5` |
| Family label | `DCRat` |
| File name | `64591acd1630d614.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:03:15` |
| Reporter | `ph4ntom_rev` |
| Tags | `DcRat, exe, unpacked` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `832739a48ba689eb90ddd06d51e82134` |
| SHA-1 | `8f79db430702a91c0a00f1b072179029a2272f9f` |
| SHA-256 | `64591acd1630d6145609c92fdd030aaef789fbb8f28e7a4b78fc51cd191536e5` |
| SHA3-384 | `4b78e02cc6b1856b097084adc87f199ef3db97263d961918c5960abb517554bbfca4ea046c28b7f3faf4d78213563b6d` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T17805F7067E44CE12F0191633C2FF4A484BB09951A6A6E32BBDFA376E55123977C0D9CB` |
| SSDEEP | `12288:y3Gb0SykYmjuJdXYAf5bVba9I3jAH6ZlYG3n30Oa66jYJ5Wv:yfSykY5JdXYAhbVba6jAkmk30IgYuv` |

#### Technical Assessment

- The sample is tracked as `DCRat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DCRat_044_64591acd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64591acd1630d6145609c92fdd030aaef789fbb8f28e7a4b78fc51cd191536e5"
    family = "DCRat"
    file_name = "64591acd1630d614.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:03:15"
  condition:
    hash.sha256(0, filesize) == "64591acd1630d6145609c92fdd030aaef789fbb8f28e7a4b78fc51cd191536e5"
}
```

### Sample 45: `f282ab6b5b21cc64`

| Field | Value |
|---|---|
| SHA-256 | `f282ab6b5b21cc64620d1579b99f81acdba8131d08f83e9fc62194da75f441c7` |
| Family label | `unknown` |
| File name | `f282ab6b5b21cc64.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:03:09` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b40d19ec24f56cfc6c403837019b9eb3` |
| SHA-1 | `eefbaed3eb54d25c58904bef11f4d6cce9c240d0` |
| SHA-256 | `f282ab6b5b21cc64620d1579b99f81acdba8131d08f83e9fc62194da75f441c7` |
| SHA3-384 | `ea532c0510bc75e4d7d22e99073196458adb71d5ab19af039098c4b88bd443cf8a642d1ecdca0e2bd187a419d0c7825f` |
| TLSH | `T12146F1C7FBD8992FC87710B2C96E52B156478D028A839F83AD48361C687B5D41F9DBC8` |
| SSDEEP | `98304:fS/X7uj50YJYBYyxjdIb7I7enWxyT8yppp+SlHVeebqX46lr5c9N4XdyPoTYrFX:k6594YQj2bM7+WwT80lIeK46lrwN4tS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_045_f282ab6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f282ab6b5b21cc64620d1579b99f81acdba8131d08f83e9fc62194da75f441c7"
    family = "unknown"
    file_name = "f282ab6b5b21cc64.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:03:09"
  condition:
    hash.sha256(0, filesize) == "f282ab6b5b21cc64620d1579b99f81acdba8131d08f83e9fc62194da75f441c7"
}
```

### Sample 46: `ed0d34c0d8a5d029`

| Field | Value |
|---|---|
| SHA-256 | `ed0d34c0d8a5d0296580c9c4e18644b12d91c7739ea57a1408eb3cd944bbda83` |
| Family label | `unknown` |
| File name | `ed0d34c0d8a5d029.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:03:02` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79155027404a6204afe196c11003df90` |
| SHA-1 | `4a27e3cd9691717ec1fd1d866cf19f973366a6ee` |
| SHA-256 | `ed0d34c0d8a5d0296580c9c4e18644b12d91c7739ea57a1408eb3cd944bbda83` |
| SHA3-384 | `365cc9aeaf492ef88189a5b5e3482b8f6062302f6dbcf2e1a33bee59eaaa545429cded7e26a3cc00edb417a9dccd81a4` |
| TLSH | `T112D50182F3E9AD2FCD7781721F8A173112568E26C343E74B6848776C68776E80E49BD4` |
| SSDEEP | `49152:+kuNRw4bE3QZziefEm72rEGEHTveBUSuVyK8S1xbng1uTh8ZU+w9bpUefC:EbE3QZZE1EHTvVSuVjtDng1uThAwvfC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_ed0d34c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed0d34c0d8a5d0296580c9c4e18644b12d91c7739ea57a1408eb3cd944bbda83"
    family = "unknown"
    file_name = "ed0d34c0d8a5d029.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:03:02"
  condition:
    hash.sha256(0, filesize) == "ed0d34c0d8a5d0296580c9c4e18644b12d91c7739ea57a1408eb3cd944bbda83"
}
```

### Sample 47: `cb96974bec3d368b`

| Field | Value |
|---|---|
| SHA-256 | `cb96974bec3d368b16d0200b07ebee2f4d523b2d4b7ca16839581d866671b5c2` |
| Family label | `unknown` |
| File name | `cb96974bec3d368b.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:55` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `67a9119c6d1b10796ec2beafc2464195` |
| SHA-1 | `25dd1a05c6409a8da07cbf3318dba2dca0cf2115` |
| SHA-256 | `cb96974bec3d368b16d0200b07ebee2f4d523b2d4b7ca16839581d866671b5c2` |
| SHA3-384 | `7e45be4095843982bae3150507984e213e72e624f080ae9cb095c1527949dbeb8af065cf09415a260ecb357e42dfe4ca` |
| TLSH | `T14143F1BA4F1E9C08E52241747B1C61029FB1BE3E0E80FB831DD9C2DD1E67BEA6D55065` |
| SSDEEP | `1536:f7n0jaLmUV/RArQKKmbIZryDXdef6kOE1m0CtN:fozwAJIZ+TdeSkOcm0C3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_cb96974b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb96974bec3d368b16d0200b07ebee2f4d523b2d4b7ca16839581d866671b5c2"
    family = "unknown"
    file_name = "cb96974bec3d368b.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:55"
  condition:
    hash.sha256(0, filesize) == "cb96974bec3d368b16d0200b07ebee2f4d523b2d4b7ca16839581d866671b5c2"
}
```

### Sample 48: `c90928ffd49196c9`

| Field | Value |
|---|---|
| SHA-256 | `c90928ffd49196c9d9a98cffd13f171ef3a94c63a6f5dd2be8c9a75c5062d45c` |
| Family label | `unknown` |
| File name | `c90928ffd49196c9.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:51` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c368433b0fb71e4be03b279df6ae41a3` |
| SHA-1 | `4648a45a1527c69df4f3e98e2ff932029015cebe` |
| SHA-256 | `c90928ffd49196c9d9a98cffd13f171ef3a94c63a6f5dd2be8c9a75c5062d45c` |
| SHA3-384 | `299190f97ee9d2a8a0bab536091a4842d3fdaeb1db42a31312c076b049212394cb84e51ff633ff1a6728ce6daa503514` |
| TLSH | `T14906333BF9BE713FD55EC47F687C580691D9975222532B681ABE7FC233030548A8A362` |
| SSDEEP | `98304:HW+uuwXMPho0DreHjeJxZwHXCmLFdtA86PY1I5+I0KOdP/5Zi:2hjXKho0uHjehwHXtLvtA8X1IQz/W` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_048_c90928ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c90928ffd49196c9d9a98cffd13f171ef3a94c63a6f5dd2be8c9a75c5062d45c"
    family = "unknown"
    file_name = "c90928ffd49196c9.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:51"
  condition:
    hash.sha256(0, filesize) == "c90928ffd49196c9d9a98cffd13f171ef3a94c63a6f5dd2be8c9a75c5062d45c"
}
```

### Sample 49: `c84da8e73e8bb36c`

| Field | Value |
|---|---|
| SHA-256 | `c84da8e73e8bb36cff8f7a387b900c566c1adb79c346add32c8df7bcc69c1f2d` |
| Family label | `unknown` |
| File name | `c84da8e73e8bb36c.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:45` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8c4a65d871bf5de46358cc0c4dedbec` |
| SHA-1 | `6735d6471ff9691926c5c3959c46553eefd932ed` |
| SHA-256 | `c84da8e73e8bb36cff8f7a387b900c566c1adb79c346add32c8df7bcc69c1f2d` |
| SHA3-384 | `5890591854b0afc7b409f1a9e10b3afbc380cf67e56cf826ca2acca3e7cfd07d2b3920de580bd3e25be3f04651e57945` |
| TLSH | `T1B836333AF5BCA13ED209C0BF39BC284691D49B61669E1F581ADDBFC93303485599E323` |
| SSDEEP | `98304:xc5Gd0iC+jeJxZXXCmLFdtA8TbpkxTZlPY1EIAcCIacciSVNWXB6oodl/5Z3:o3ejehXXtLvtA8TbpkVU1E2CIaDkB6Xt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_c84da8e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c84da8e73e8bb36cff8f7a387b900c566c1adb79c346add32c8df7bcc69c1f2d"
    family = "unknown"
    file_name = "c84da8e73e8bb36c.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:45"
  condition:
    hash.sha256(0, filesize) == "c84da8e73e8bb36cff8f7a387b900c566c1adb79c346add32c8df7bcc69c1f2d"
}
```

### Sample 50: `c2854f02295a56dd`

| Field | Value |
|---|---|
| SHA-256 | `c2854f02295a56ddb46664d7329b312ec17becae3a0c855a11587109789edb77` |
| Family label | `unknown` |
| File name | `c2854f02295a56dd.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:37` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1e99a078c98a57325699fc9815f04d3d` |
| SHA-1 | `b2bdfea9449c16c375fe22fbcd0d8cd54d513a85` |
| SHA-256 | `c2854f02295a56ddb46664d7329b312ec17becae3a0c855a11587109789edb77` |
| SHA3-384 | `b541dad0be5e35474de5de81576b32481e243c9f0d665fb6c272ab5787ee19e0de8d9cd95daa407463202078c26cd352` |
| TLSH | `T1C94601CBFBD8592FC87710B2C9AE52B126574D028A83DF43AD44361C68776D41F99BC8` |
| SSDEEP | `98304:y7h64umEVkzTLlwVLC9qZFS/eyKdN4pppWacooOcc9N4BdXhVoTYrFO:yQdkDl8e9tWyKex3N4LRg` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_c2854f02
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2854f02295a56ddb46664d7329b312ec17becae3a0c855a11587109789edb77"
    family = "unknown"
    file_name = "c2854f02295a56dd.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:37"
  condition:
    hash.sha256(0, filesize) == "c2854f02295a56ddb46664d7329b312ec17becae3a0c855a11587109789edb77"
}
```

### Sample 51: `ba9fd355262f4ec1`

| Field | Value |
|---|---|
| SHA-256 | `ba9fd355262f4ec1912061679e2913d5ecbe024fc3e7d4a8e5cfb225435b267e` |
| Family label | `unknown` |
| File name | `ba9fd355262f4ec1.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:30` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4140b589c200e0f6c8f34e8e2901af07` |
| SHA-1 | `4ec2b47b814ca01f668deac8cc48a60bb65e983e` |
| SHA-256 | `ba9fd355262f4ec1912061679e2913d5ecbe024fc3e7d4a8e5cfb225435b267e` |
| SHA3-384 | `c15e07f188ac4d76f31827a1599829563556c84d4fd0400b7c585fd85775bf6c2b4a8a14d6a043a5286b46c063ffed04` |
| TLSH | `T176261292F729AA2FCCB3C4360D9A533512968E26C743E7075418776C387BAD80F5ABD4` |
| SSDEEP | `98304:YGj875e9N1C4yrskK63BXEPxPSkuGuKbkUB+xexbPcwye/maDTHr:YGj4CZroarbzB+KLcw9Dv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_ba9fd355
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba9fd355262f4ec1912061679e2913d5ecbe024fc3e7d4a8e5cfb225435b267e"
    family = "unknown"
    file_name = "ba9fd355262f4ec1.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:30"
  condition:
    hash.sha256(0, filesize) == "ba9fd355262f4ec1912061679e2913d5ecbe024fc3e7d4a8e5cfb225435b267e"
}
```

### Sample 52: `b4d91b687f4a4d5e`

| Field | Value |
|---|---|
| SHA-256 | `b4d91b687f4a4d5e3cff37e02d8d5ef85035e7b2650ce61dd3dd7dd4e4f3057b` |
| Family label | `unknown` |
| File name | `b4d91b687f4a4d5e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:23` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58f70bb3aa3dc25dab078092ea77cc7c` |
| SHA-1 | `d5b39ee2209c461c19c9d5fc7001a6b1c3aae9cb` |
| SHA-256 | `b4d91b687f4a4d5e3cff37e02d8d5ef85035e7b2650ce61dd3dd7dd4e4f3057b` |
| SHA3-384 | `5933bc58dab62eb52010dd8138e96e1cdafb863debe24c9acdc4fe147bf916019cfee9f83cd272308b385298fb70cf8e` |
| TLSH | `T1A656E19EF7185A2FC47B10B28C665633525B4C12A64357B36978331C38BB6E88F49BDC` |
| SSDEEP | `98304:xQhG6nIiaIc8eN3GYS97DCfAtaIF0robT7usDt0uchhBgz6C41Tt0rys7w:xQ5nI2qWj7DKRo/7usBbchPgz6O7w` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_b4d91b68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4d91b687f4a4d5e3cff37e02d8d5ef85035e7b2650ce61dd3dd7dd4e4f3057b"
    family = "unknown"
    file_name = "b4d91b687f4a4d5e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:23"
  condition:
    hash.sha256(0, filesize) == "b4d91b687f4a4d5e3cff37e02d8d5ef85035e7b2650ce61dd3dd7dd4e4f3057b"
}
```

### Sample 53: `b1b308bd48774d13`

| Field | Value |
|---|---|
| SHA-256 | `b1b308bd48774d13e4c83859ebe62b280d6f2397f55672f8dbc54856b42924bb` |
| Family label | `unknown` |
| File name | `b1b308bd48774d13.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:15` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a363a36487187e8599a5b120cfecae1` |
| SHA-1 | `ef909e56ff56bfa9ecdf17813f9f8d7143cdb3ac` |
| SHA-256 | `b1b308bd48774d13e4c83859ebe62b280d6f2397f55672f8dbc54856b42924bb` |
| SHA3-384 | `d9b98c6a20546acb7208575c34292614904807a028ca3e63dbfbf3c64f826c63e66a771fd888955a27009dc5dd8e5344` |
| TLSH | `T10A7601D4FBCC982FC4775173C9BA1AE2468A0D128A439F576D58320C68F7AD50F4ABD8` |
| SSDEEP | `98304:LLiTYrv2YIN0KJNi1ASvTpB42x4YX2147d+Bsn1B1i+JPsIxkLN4+WUeShkhgURQ:LrIN7A1ASrpLx4bAa+V85R1evg1Jn` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_b1b308bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1b308bd48774d13e4c83859ebe62b280d6f2397f55672f8dbc54856b42924bb"
    family = "unknown"
    file_name = "b1b308bd48774d13.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:15"
  condition:
    hash.sha256(0, filesize) == "b1b308bd48774d13e4c83859ebe62b280d6f2397f55672f8dbc54856b42924bb"
}
```

### Sample 54: `a5827e34fef0301c`

| Field | Value |
|---|---|
| SHA-256 | `a5827e34fef0301cf0b5b3486ca9e9ff53cb6e0e61a4e003a0e3205f564c1526` |
| Family label | `unknown` |
| File name | `a5827e34fef0301c.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:06` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `96709e59c55730b5cb67b351b8ff333c` |
| SHA-1 | `166684de2d7788e84287b0aab2a67b542cc94001` |
| SHA-256 | `a5827e34fef0301cf0b5b3486ca9e9ff53cb6e0e61a4e003a0e3205f564c1526` |
| SHA3-384 | `792e92504f30e22540cf7a0949324c64ea3ccdb8a61e5060fb096dcf6cebd3e1eea353cda1008da607e93ae0eab59ce1` |
| TLSH | `T1FBB31253C67C6D4BFFA4677096A8427CFE355133BB2B5853896892818B03BC30DE169A` |
| SSDEEP | `3072:D2YtdEM6ClLyZdJF4zWzyjnwgZXoKTKyGPkv3gyq/D:6ydEILo34iuXzTKnWwysD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_a5827e34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5827e34fef0301cf0b5b3486ca9e9ff53cb6e0e61a4e003a0e3205f564c1526"
    family = "unknown"
    file_name = "a5827e34fef0301c.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:06"
  condition:
    hash.sha256(0, filesize) == "a5827e34fef0301cf0b5b3486ca9e9ff53cb6e0e61a4e003a0e3205f564c1526"
}
```

### Sample 55: `97306ec58a7b28fa`

| Field | Value |
|---|---|
| SHA-256 | `97306ec58a7b28fa4933324853c5def9cf97536f848d4320d946cd8d24e39da0` |
| Family label | `unknown` |
| File name | `97306ec58a7b28fa.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:02:02` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a37dbfdafe75181b746bbbb9790c2c69` |
| SHA-1 | `9b0b4ae757bc53dd14327ad3a63e3a55a69997f7` |
| SHA-256 | `97306ec58a7b28fa4933324853c5def9cf97536f848d4320d946cd8d24e39da0` |
| SHA3-384 | `59dc84d526160e5582e824bd511c6503ee666901fd08ea831b9cc9d7a608afa278d2511ea03d40bca57d872c6892bc76` |
| TLSH | `T15D46239BF7BDA82ED576803B452C4031A9E69F20411B970D0A8CBFBA7AB35C54F853D1` |
| SSDEEP | `98304:7W3loD36L+uAkjeJxZWeXCGg/Q2kxTZA3gRPY1W5LIgCUucciSVNWXB6kFdSu3AQ:7WVoD3EfAkjehWeXujkVKwO1WBZCUuDa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_97306ec5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97306ec58a7b28fa4933324853c5def9cf97536f848d4320d946cd8d24e39da0"
    family = "unknown"
    file_name = "97306ec58a7b28fa.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:02"
  condition:
    hash.sha256(0, filesize) == "97306ec58a7b28fa4933324853c5def9cf97536f848d4320d946cd8d24e39da0"
}
```

### Sample 56: `803755e9858921b7`

| Field | Value |
|---|---|
| SHA-256 | `803755e9858921b7c061bee0c1be2ee6058ca537fe9761e6b59aafc9b3dd23e3` |
| Family label | `unknown` |
| File name | `803755e9858921b7.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:54` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8859c514b634d9274dd43d343950228e` |
| SHA-1 | `088c75b4ad79931c793d75748a555aa2f8d55bcd` |
| SHA-256 | `803755e9858921b7c061bee0c1be2ee6058ca537fe9761e6b59aafc9b3dd23e3` |
| SHA3-384 | `cab30dbbc5a96eb01974310eb6efd921b06fe181e9cf9afbb8bd707c07e84d5b005b36c6caddeaa2631cda78d85d3908` |
| TLSH | `T1564601CBFBD8592FC87710B2C9AE52B166478D028A839F43AD44361C68776D41F9DBC8` |
| SSDEEP | `98304:pDAlQP89Q/FSNw2eTkpohPfbtppppIG8DjMz66Yc9N4sdIQCXoTYrFY:pKQP8lNwJkpwroOjN4oIa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_056_803755e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "803755e9858921b7c061bee0c1be2ee6058ca537fe9761e6b59aafc9b3dd23e3"
    family = "unknown"
    file_name = "803755e9858921b7.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:54"
  condition:
    hash.sha256(0, filesize) == "803755e9858921b7c061bee0c1be2ee6058ca537fe9761e6b59aafc9b3dd23e3"
}
```

### Sample 57: `7d40c0f32e758381`

| Field | Value |
|---|---|
| SHA-256 | `7d40c0f32e758381dead56f9e353859f6bf01e88977c0028c8505f639ffb84f1` |
| Family label | `unknown` |
| File name | `7d40c0f32e758381.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:46` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `366e8d4c784a5f8d4f139c4018ba6048` |
| SHA-1 | `4ae23dbce904a0e1aaa68e17c9cff1cbd1ff4060` |
| SHA-256 | `7d40c0f32e758381dead56f9e353859f6bf01e88977c0028c8505f639ffb84f1` |
| SHA3-384 | `242df04812d5dca518d23bbb00ad4b70b4ba6ace925d8de6fa05bcc30a214404ecac3855701e8e1b25be48fecc83a67c` |
| TLSH | `T1FC4601C7FBD8992FC87700B2C9AE52B166474D028A839F43AD48361C69776D41F9DBC8` |
| SSDEEP | `98304:AojUGiBIhwp2pDvq0ISCYppppoSLXtfjYIc9N4sdD/jLwhoTYrF9:ACUohg2pjFISJXRjYjN4o7j0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_7d40c0f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d40c0f32e758381dead56f9e353859f6bf01e88977c0028c8505f639ffb84f1"
    family = "unknown"
    file_name = "7d40c0f32e758381.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:46"
  condition:
    hash.sha256(0, filesize) == "7d40c0f32e758381dead56f9e353859f6bf01e88977c0028c8505f639ffb84f1"
}
```

### Sample 58: `7bcc91eb22fcfc65`

| Field | Value |
|---|---|
| SHA-256 | `7bcc91eb22fcfc6522890ef3b749d6f88311d16e1d5c8c258e67756cd79269f6` |
| Family label | `unknown` |
| File name | `7bcc91eb22fcfc65.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:39` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b589c7d6e6430ad369d1f59581a7dc8e` |
| SHA-1 | `17ac1b6cdf80b21251dc9de9a7e0c0e488b47200` |
| SHA-256 | `7bcc91eb22fcfc6522890ef3b749d6f88311d16e1d5c8c258e67756cd79269f6` |
| SHA3-384 | `dc9c9d70f6848fa8e0da1104ee8533716d29a4a86937697e90abe4bfa5cfc621f6da8fb844fe5daeede28bc453d8dbbf` |
| TLSH | `T196D52342F3759D2FD939D271218A5235A1274D28D642A78B2C4937BE3837AEC4FD93C8` |
| SSDEEP | `49152:+wOEsypq5KwniLXSNl9vT8M4tX9tG/ybNBkHYwnJ/edE8/7hcKH7H:POEstK8iLU9vTh4/0/2YpFwB1cKL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_7bcc91eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7bcc91eb22fcfc6522890ef3b749d6f88311d16e1d5c8c258e67756cd79269f6"
    family = "unknown"
    file_name = "7bcc91eb22fcfc65.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:39"
  condition:
    hash.sha256(0, filesize) == "7bcc91eb22fcfc6522890ef3b749d6f88311d16e1d5c8c258e67756cd79269f6"
}
```

### Sample 59: `7b1c952cf3cad98e`

| Field | Value |
|---|---|
| SHA-256 | `7b1c952cf3cad98e0531684861863e55e19ed6d6e9ec3eef7ad90ad2da8dba56` |
| Family label | `unknown` |
| File name | `7b1c952cf3cad98e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:32` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `969d9957c0a838639869998e163bc10a` |
| SHA-1 | `6cbe1bf0cae3103f056798e69ecbc50b476dabcc` |
| SHA-256 | `7b1c952cf3cad98e0531684861863e55e19ed6d6e9ec3eef7ad90ad2da8dba56` |
| SHA3-384 | `1aae63a981a17755be67dd16253ecadf85fbd7d64b6fa8ec3c018e2708ccced469af55979bb3c27eaf69f50a08e2c3f0` |
| TLSH | `T10746F1CBFBD8592FC87700B2C9AE52B166474D028A839F43AD44361C697B6D41F9DBC8` |
| SSDEEP | `98304:nLaP64oojyk6N6q8ZqgJXN3Q9FrFY1pppRsJrUt9c9N4Bdk3LRoTYrFQ:Ojoojy9H8Z1Jd8FrFPrHN4Leq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_7b1c952c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b1c952cf3cad98e0531684861863e55e19ed6d6e9ec3eef7ad90ad2da8dba56"
    family = "unknown"
    file_name = "7b1c952cf3cad98e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:32"
  condition:
    hash.sha256(0, filesize) == "7b1c952cf3cad98e0531684861863e55e19ed6d6e9ec3eef7ad90ad2da8dba56"
}
```

### Sample 60: `5d74705e91c24288`

| Field | Value |
|---|---|
| SHA-256 | `5d74705e91c242887e96c6fec8e189841570591d78211d7254bec32d70c476cf` |
| Family label | `unknown` |
| File name | `5d74705e91c24288.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:24` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b74d76c310b1f48890479e48e2157ba` |
| SHA-1 | `a7c9e31ff64deeb88573698f6bfee5ac7df4ed99` |
| SHA-256 | `5d74705e91c242887e96c6fec8e189841570591d78211d7254bec32d70c476cf` |
| SHA3-384 | `a421216850c09d91355dab2dca2fd7a25f4adf9f3bcf9f20057ed15449ded7dbf311899c263e780d3385cfa9eff712b7` |
| TLSH | `T1D3061282E7E65D2FCCB785361FAB07302A569E06CA93D7038954322C6D773D84F59AC8` |
| SSDEEP | `98304:+lzGWz/jv6mZ3hLlL3sF/KkHJ7oBCvbVin1r8H4YUvFmY/:+5/jnZ3FN3+C2iac184Y+/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_5d74705e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d74705e91c242887e96c6fec8e189841570591d78211d7254bec32d70c476cf"
    family = "unknown"
    file_name = "5d74705e91c24288.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:24"
  condition:
    hash.sha256(0, filesize) == "5d74705e91c242887e96c6fec8e189841570591d78211d7254bec32d70c476cf"
}
```

### Sample 61: `57ef8646d0e03129`

| Field | Value |
|---|---|
| SHA-256 | `57ef8646d0e031297f23efe32c3baf450852adb211a667d389b21c485cdada64` |
| Family label | `unknown` |
| File name | `57ef8646d0e03129.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:18` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e1893b320b6016ad5c00c4eaecb0cc18` |
| SHA-1 | `bd34ef369f1250f5fbcc73794b1eafdd6dc936b7` |
| SHA-256 | `57ef8646d0e031297f23efe32c3baf450852adb211a667d389b21c485cdada64` |
| SHA3-384 | `5e644aa742018f2f469c50c1bf5b1a6d3a970d48d6bd4ce066aed3f8fda774dd4994d9200138839c4b38c89e486db34e` |
| TLSH | `T1604623A7F7BDA82ED572813B552C0131A9E68E20811B970D1A8CBFFA7AB31C54F453D1` |
| SSDEEP | `98304:Kne/OVVR18ZUAHnNnkAkjeJxZWeXCGg/Q2kxTZA3gRPY1W5LIgCUucciSVNWXB6n:KnkOVVLyJHNnkAkjehWeXujkVKwO1WBe` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_57ef8646
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57ef8646d0e031297f23efe32c3baf450852adb211a667d389b21c485cdada64"
    family = "unknown"
    file_name = "57ef8646d0e03129.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:18"
  condition:
    hash.sha256(0, filesize) == "57ef8646d0e031297f23efe32c3baf450852adb211a667d389b21c485cdada64"
}
```

### Sample 62: `49e94f45d7616763`

| Field | Value |
|---|---|
| SHA-256 | `49e94f45d76167630284c02d66b188e860780c32af060014d6487aa96ae35044` |
| Family label | `unknown` |
| File name | `49e94f45d7616763.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:10` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a409dd9958bc220ed57a83fbf082fc16` |
| SHA-1 | `23b20d61792f86fd271519a3e4018b2724703455` |
| SHA-256 | `49e94f45d76167630284c02d66b188e860780c32af060014d6487aa96ae35044` |
| SHA3-384 | `eea26bc9f496324266af451549115793ba82493f4d64a72e0afb7c3dd561c5a7b389918ef87ad06e9bbb06da4565cf68` |
| TLSH | `T1AEB30293D57D6C8BCFEA4735B8D8427CFA377963B61A5C8B8495A2819E0318B0CC09D7` |
| SSDEEP | `3072:Xpn0sPPTQ0RZdJF4zWzyjnwgZXoKTKyGPkv3gyD:Xasbt34iuXzTKnWwyD` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_49e94f45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49e94f45d76167630284c02d66b188e860780c32af060014d6487aa96ae35044"
    family = "unknown"
    file_name = "49e94f45d7616763.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:10"
  condition:
    hash.sha256(0, filesize) == "49e94f45d76167630284c02d66b188e860780c32af060014d6487aa96ae35044"
}
```

### Sample 63: `4734c3a8ac06d6e6`

| Field | Value |
|---|---|
| SHA-256 | `4734c3a8ac06d6e6207b52e298492e22f77f7b13c8bd36d9142b23bcab44890f` |
| Family label | `unknown` |
| File name | `4734c3a8ac06d6e6.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:01:06` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2b84a6173cfcc822dc3a2bbeb4a412a` |
| SHA-1 | `61abcfc9ad10d9894adca521bb9e58553fec10a8` |
| SHA-256 | `4734c3a8ac06d6e6207b52e298492e22f77f7b13c8bd36d9142b23bcab44890f` |
| SHA3-384 | `e70b698333fb94c7aba6b1df47f20fd37676916f07588ac6b9baf7636b7792a9e11a1b634a36ffc7ee8dbd9a6e76c6a1` |
| TLSH | `T13546331EF1BDB02FD246C5BF197C5106A1E89351615F0B6C1EECAFE6674A8E00B8B361` |
| SSDEEP | `98304:dB7sWeqin9bHS+tfafaFzh2AkjeJxZWeXCGg/Q2kxTZA3gRPY1W5LIgCeucciSVN:TBPabHhfafaFl2AkjehWeXujkVKwO1Wy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_4734c3a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4734c3a8ac06d6e6207b52e298492e22f77f7b13c8bd36d9142b23bcab44890f"
    family = "unknown"
    file_name = "4734c3a8ac06d6e6.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:06"
  condition:
    hash.sha256(0, filesize) == "4734c3a8ac06d6e6207b52e298492e22f77f7b13c8bd36d9142b23bcab44890f"
}
```

### Sample 64: `43cad70c22fcb10e`

| Field | Value |
|---|---|
| SHA-256 | `43cad70c22fcb10e565ca6960ac2fff2d50bbbb1f8f6ef76a7b115e18d27b8c3` |
| Family label | `unknown` |
| File name | `43cad70c22fcb10e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:00:57` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c25f7f45e2152fc64d795eacc3f7c917` |
| SHA-1 | `8131717665381b62144a34e212f587b132615193` |
| SHA-256 | `43cad70c22fcb10e565ca6960ac2fff2d50bbbb1f8f6ef76a7b115e18d27b8c3` |
| SHA3-384 | `68a1988872f44fedb659ba4a3db06d864dd19d9609a0285c4d58c0ea43868b3624089b27b4d7b2794bee02829dd5e97c` |
| TLSH | `T150D61282FB24102FF8391375AD5E4261F352EF825A86E6CBB8D4736A38331954F05BD9` |
| SSDEEP | `196608:kfAlcN49ptIJGcjnpSH8Brj9g7PJFrFOdySAEUAEFg8e7sP:HftIJP9Uunq7PvRgySAfptk2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_43cad70c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43cad70c22fcb10e565ca6960ac2fff2d50bbbb1f8f6ef76a7b115e18d27b8c3"
    family = "unknown"
    file_name = "43cad70c22fcb10e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:57"
  condition:
    hash.sha256(0, filesize) == "43cad70c22fcb10e565ca6960ac2fff2d50bbbb1f8f6ef76a7b115e18d27b8c3"
}
```

### Sample 65: `1d269d603a0d55da`

| Field | Value |
|---|---|
| SHA-256 | `1d269d603a0d55da0de56c3aa861002a7b76ed605ed861991316e0bc10f216c7` |
| Family label | `unknown` |
| File name | `1d269d603a0d55da.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:00:46` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a90b2232193d39245d58b1cf80dac4b8` |
| SHA-1 | `1379b5015fd6a2e688a757b65986dac87659231c` |
| SHA-256 | `1d269d603a0d55da0de56c3aa861002a7b76ed605ed861991316e0bc10f216c7` |
| SHA3-384 | `35914d4fd132cde55eea111262f72ce1ff8db734db65f7bd315c2196df9d894b19d2e97b04c5b270b8e2209f8a06ed84` |
| TLSH | `T115261283F7699A2FC8B7C0351A9A433152968E16C753EB0B5458376C38B7BD80F99BC4` |
| SSDEEP | `98304:HrWX2WocFLxE/3qi/pfaN15lg0FETHG20QKbkUB+xZxbPcPSB/mjDT2A:HS3LyvpiDlZObG2CbzB+ZLcPTDJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_1d269d60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d269d603a0d55da0de56c3aa861002a7b76ed605ed861991316e0bc10f216c7"
    family = "unknown"
    file_name = "1d269d603a0d55da.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:46"
  condition:
    hash.sha256(0, filesize) == "1d269d603a0d55da0de56c3aa861002a7b76ed605ed861991316e0bc10f216c7"
}
```

### Sample 66: `165eafcfb5803331`

| Field | Value |
|---|---|
| SHA-256 | `165eafcfb5803331dfb052ccce1ad03c7510093674d89a337db98cdfe831d9a3` |
| Family label | `unknown` |
| File name | `165eafcfb5803331.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:00:38` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4211946388f9f5b6427643378d59517` |
| SHA-1 | `3e5313a88ee76d74af81a4c0bc43ee05cc9f5a4d` |
| SHA-256 | `165eafcfb5803331dfb052ccce1ad03c7510093674d89a337db98cdfe831d9a3` |
| SHA3-384 | `2f6904abad7a520604c557101b0ffb35af6a31e8dcbfc29b30b569f406d0d6167899378e5be9c1c0eb710e160774039a` |
| TLSH | `T12946F189F7689E2FC8771432497A623116574D128E879B87A94C370C7C772E80F9EBC9` |
| SSDEEP | `98304:WiHbY6Yo9LCcyb6+sYThtrpppFZepWKyZQbewviXcO1Tt0rceKC:3nyb6+hHZBKg8BqX6KC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_165eafcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "165eafcfb5803331dfb052ccce1ad03c7510093674d89a337db98cdfe831d9a3"
    family = "unknown"
    file_name = "165eafcfb5803331.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:38"
  condition:
    hash.sha256(0, filesize) == "165eafcfb5803331dfb052ccce1ad03c7510093674d89a337db98cdfe831d9a3"
}
```

### Sample 67: `15e88f539a9179af`

| Field | Value |
|---|---|
| SHA-256 | `15e88f539a9179af8437eb1b73dd1d01706ec8421336014952d5c17a04853d07` |
| Family label | `unknown` |
| File name | `15e88f539a9179af.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:00:28` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `16153f9691e2642b8dc83bf4eb11dd77` |
| SHA-1 | `e265f23349aff809f760edb3e619f47f60705a81` |
| SHA-256 | `15e88f539a9179af8437eb1b73dd1d01706ec8421336014952d5c17a04853d07` |
| SHA3-384 | `c730aea0e7c5a4a99a4233f5c3925ead2f95c17a4980b34e59ec67cb36bfc442bcca87604596fccc019f42131b102bfb` |
| TLSH | `T1F57612D7F324552FC9BA05324DEA023167268D8A49869B47354C732C6F777A80F9AFC8` |
| SSDEEP | `196608:cxPAwKxr7Xu22g7wJfP1tiHishwey4L6SRB8lAZ/lF9VuuuZH5s:CPg7e2+JHylhweyRzlGFTuuuxu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_15e88f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15e88f539a9179af8437eb1b73dd1d01706ec8421336014952d5c17a04853d07"
    family = "unknown"
    file_name = "15e88f539a9179af.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:28"
  condition:
    hash.sha256(0, filesize) == "15e88f539a9179af8437eb1b73dd1d01706ec8421336014952d5c17a04853d07"
}
```

### Sample 68: `e25bc211184663fe`

| Field | Value |
|---|---|
| SHA-256 | `e25bc211184663fef135cbc23875723c567ec95a6724014381fc5505e9b54f63` |
| Family label | `Vidar` |
| File name | `027d9d0c507fe863.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:00:20` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `173219e48c33f178fdec369ef779a05f` |
| SHA-1 | `972119287c0039753df3e318f29a82de30f5aeb6` |
| SHA-256 | `e25bc211184663fef135cbc23875723c567ec95a6724014381fc5505e9b54f63` |
| SHA3-384 | `06c0d4af5ff981bfd37cd6c5974563b656b7c3f250eea65180cd6e444424f87071143242bf8fa9dd7fbc574752665ee9` |
| TLSH | `T190552E8FC49323B4B396FB738219DA226DF63505807286B9CF492E355F02F606529EDD` |
| SSDEEP | `12288:9kT4MEj39MncHH6wPASvkhD62OsJ30gCXZPQ+4V3v2zu/9F:9kutVSJEXZP2V3v7b` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_068_e25bc211
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e25bc211184663fef135cbc23875723c567ec95a6724014381fc5505e9b54f63"
    family = "Vidar"
    file_name = "027d9d0c507fe863.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:00:20"
  condition:
    hash.sha256(0, filesize) == "e25bc211184663fef135cbc23875723c567ec95a6724014381fc5505e9b54f63"
}
```

### Sample 69: `127776f029dec66d`

| Field | Value |
|---|---|
| SHA-256 | `127776f029dec66de56315239258f6068eb22a3357a515b1b8ad631c68b7ffc8` |
| Family label | `unknown` |
| File name | `127776f029dec66d.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:00:16` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00e439be41139ca880acf6696f026ab8` |
| SHA-1 | `88bdb2aaaeacfbb4792e771c32026b1022f53e15` |
| SHA-256 | `127776f029dec66de56315239258f6068eb22a3357a515b1b8ad631c68b7ffc8` |
| SHA3-384 | `1922e51eeb2e5791e0aab84b606de72e6d4b7188eb4782bbe2c434666efad1ed1f20ac8d39287138163ce87558759558` |
| TLSH | `T1504601C7F7D8992FC87710B2C9AE52B166478D028A839F436D44361C687B6E41F9DBC8` |
| SSDEEP | `98304:R/zeWtGtOVSut6KsNgwiJIULbdyROw7ptpppWz+s33muQQ2c9N42dvQoTYrFy:R/poczPIWZyow7p/s51N4GH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_127776f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "127776f029dec66de56315239258f6068eb22a3357a515b1b8ad631c68b7ffc8"
    family = "unknown"
    file_name = "127776f029dec66d.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:16"
  condition:
    hash.sha256(0, filesize) == "127776f029dec66de56315239258f6068eb22a3357a515b1b8ad631c68b7ffc8"
}
```

### Sample 70: `fdea7143cbdaf893`

| Field | Value |
|---|---|
| SHA-256 | `fdea7143cbdaf893f7a5438a812f683dfc58537d414658a7582cf7648b740d8d` |
| Family label | `Vidar` |
| File name | `c5e0006a97e3ae77.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:00:09` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cf377006c8102fd732ed9097bb2aa7d1` |
| SHA-1 | `654593a3aa17ecda768a25c736135a8816a65bab` |
| SHA-256 | `fdea7143cbdaf893f7a5438a812f683dfc58537d414658a7582cf7648b740d8d` |
| SHA3-384 | `2a574d0d1ab715112170ecacec0c9050b47eabe67e2ec3509898735eeff28082d826b5e2bd364af64ace1d81aa63ad6b` |
| TLSH | `T1CB552C8ED49293B5B38AF763421ED6366DF6350681328A36CF453D359F02E30B429ED9` |
| SSDEEP | `12288:JzgQgw4KSw9QpD35lpL0DAhzbPFMJn88Ezoc:JEqtQPNSs` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_070_fdea7143
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdea7143cbdaf893f7a5438a812f683dfc58537d414658a7582cf7648b740d8d"
    family = "Vidar"
    file_name = "c5e0006a97e3ae77.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:00:09"
  condition:
    hash.sha256(0, filesize) == "fdea7143cbdaf893f7a5438a812f683dfc58537d414658a7582cf7648b740d8d"
}
```

### Sample 71: `11ee626b027c45bb`

| Field | Value |
|---|---|
| SHA-256 | `11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722` |
| Family label | `unknown` |
| File name | `11ee626b027c45bb.apk` |
| File type | `apk` |
| First seen | `2026-12-09 11:00:08` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b0523bc93dda53c143604244e9098d6` |
| SHA-1 | `1baeef8553533d271af9b005834146b17049589a` |
| SHA-256 | `11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722` |
| SHA3-384 | `44201608364ac881bb6454d30c56cf456ff59376d50555db6a5f3dbf8c5cd1ac76fb12cfddd776307af32e5827742782` |
| TLSH | `T18D46F1DBF7D8592FC87710B2C96E52B226478D028B839F43AD48361C68776D41F99BC8` |
| SSDEEP | `98304:mYKapbzfy9j80hqw8LyDlyemmyaBgKdYppp7hwfpvGzlc9N4Bd3anroTYrFE:2u/1Rw5nldqKmyfuUN4Lv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_11ee626b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722"
    family = "unknown"
    file_name = "11ee626b027c45bb.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:08"
  condition:
    hash.sha256(0, filesize) == "11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722"
}
```

### Sample 72: `c90cf70afd87826f`

| Field | Value |
|---|---|
| SHA-256 | `c90cf70afd87826fd1072739558d2e36fd16ddad50a030152bb12def98bf56a1` |
| Family label | `Vidar` |
| File name | `cdd18c509ea00509.exe` |
| File type | `exe` |
| First seen | `2026-12-09 11:00:00` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b64e777e96326db089aad79a6c39de9d` |
| SHA-1 | `f7b6d66c76d334f70fd6f7ad97c884881ceadb0b` |
| SHA-256 | `c90cf70afd87826fd1072739558d2e36fd16ddad50a030152bb12def98bf56a1` |
| SHA3-384 | `89197e263b59c6b8370613f6dbfe3f2702cee003ae553253a4111ca198a9257aa1c51b8b186f647b33abc2f2927ab7ef` |
| TLSH | `T157551E8FC98223B5F392FB67821ADA265DF6310680728671CF597D359F03E24A424EDD` |
| SSDEEP | `12288:DdMtM42Yx3Ws/VuH5HZeoGbWt3K8zbnFhBbrt:UhsHcoi+aGBhB` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_072_c90cf70a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c90cf70afd87826fd1072739558d2e36fd16ddad50a030152bb12def98bf56a1"
    family = "Vidar"
    file_name = "cdd18c509ea00509.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:00:00"
  condition:
    hash.sha256(0, filesize) == "c90cf70afd87826fd1072739558d2e36fd16ddad50a030152bb12def98bf56a1"
}
```

### Sample 73: `02e4184a233b001e`

| Field | Value |
|---|---|
| SHA-256 | `02e4184a233b001eff96a47ebc59259d78f3730ff80d7b131fbe06d21123b3bd` |
| Family label | `unknown` |
| File name | `02e4184a233b001e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:59` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b16c7cf0367781357b1f42eabde50393` |
| SHA-1 | `6310a74f2711f75d8b6d208fbe008b81eddd1c8a` |
| SHA-256 | `02e4184a233b001eff96a47ebc59259d78f3730ff80d7b131fbe06d21123b3bd` |
| SHA3-384 | `4a873e34e9478314df9476acc512f79edfbfc53646c51d3c843ddd52a910b86c924db319dff98278c55b9777cb0f0a95` |
| TLSH | `T11F752341FF66E04EE5FA5073887742E29763AEA44C71A91B3DD57B2C4CB36681B1E2C0` |
| SSDEEP | `49152:HMhFq4ehe+ejVH6DSsISfhfJjDb8GRzg3Hiqx:Hp49+uJ5gkXr` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_02e4184a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02e4184a233b001eff96a47ebc59259d78f3730ff80d7b131fbe06d21123b3bd"
    family = "unknown"
    file_name = "02e4184a233b001e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:59"
  condition:
    hash.sha256(0, filesize) == "02e4184a233b001eff96a47ebc59259d78f3730ff80d7b131fbe06d21123b3bd"
}
```

### Sample 74: `e11d45a034c55c30`

| Field | Value |
|---|---|
| SHA-256 | `e11d45a034c55c30cc48b6f4cd3e5aa86a24b76adbcf3fb29d50212e28c34312` |
| Family label | `unknown` |
| File name | `e11d45a034c55c30.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:53` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71d4c72338e955920a634272cf5dc5a7` |
| SHA-1 | `481579a6ff5bd25de6651401a906b8a9f9b1e913` |
| SHA-256 | `e11d45a034c55c30cc48b6f4cd3e5aa86a24b76adbcf3fb29d50212e28c34312` |
| SHA3-384 | `e42a0644ea6e04977e6271d4ff0c5ec4b2461c2e48ec17747a9b856d8ac6397731f2d11e60e30672d964379c627a4cb7` |
| TLSH | `T1EBD68C63A7164D35D6BF92302DBA431037325E56AB835B872588B5683CF32C19F9E3C9` |
| SSDEEP | `98304:dtWtJ6uok7VqPmMqscv1WJB3RXSNXOpmC9BE9zEdll45O1Tt0rvJo:d4tJ6kJXOpmuqCP4o` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_074_e11d45a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e11d45a034c55c30cc48b6f4cd3e5aa86a24b76adbcf3fb29d50212e28c34312"
    family = "unknown"
    file_name = "e11d45a034c55c30.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:53"
  condition:
    hash.sha256(0, filesize) == "e11d45a034c55c30cc48b6f4cd3e5aa86a24b76adbcf3fb29d50212e28c34312"
}
```

### Sample 75: `dec72ea8084dea9b`

| Field | Value |
|---|---|
| SHA-256 | `dec72ea8084dea9b7aef32b43a7ced2681ba1bf8e2c3d749a3928c5c728be451` |
| Family label | `unknown` |
| File name | `dec72ea8084dea9b.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:42` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eacdd2c96ef06dc9d4879fac7baae4c0` |
| SHA-1 | `ee00b05a22bed0f98a956948362cd2e9c2528ae5` |
| SHA-256 | `dec72ea8084dea9b7aef32b43a7ced2681ba1bf8e2c3d749a3928c5c728be451` |
| SHA3-384 | `43f4b567e0f5dbfdc622a8af89db5067c8f6986670cc36b62dabd7d2d1bf1b967676e89625805cfe63b047db2f7bc587` |
| TLSH | `T1D34601CBFBD8992FC87710B2C96E52B156474D028B839F83AD44360C697B6D41F99BC8` |
| SSDEEP | `98304:mMXm/pxD0oAWpmFpOb2Zjgon0IZ8YnPtyppp+TL/lXiwfpvGzlc9N4XddinE2oTU:/m/pxDAemCqhyYnVhffuUN4tVw` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_dec72ea8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dec72ea8084dea9b7aef32b43a7ced2681ba1bf8e2c3d749a3928c5c728be451"
    family = "unknown"
    file_name = "dec72ea8084dea9b.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:42"
  condition:
    hash.sha256(0, filesize) == "dec72ea8084dea9b7aef32b43a7ced2681ba1bf8e2c3d749a3928c5c728be451"
}
```

### Sample 76: `e6a6403320ff3981`

| Field | Value |
|---|---|
| SHA-256 | `e6a6403320ff39812344e28f18f357161ab6885a6df5a4987f34ee3b408c89aa` |
| Family label | `unknown` |
| File name | `e6a6403320ff3981.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:34` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea8f0b4daab6e158aa18753038688f4e` |
| SHA-1 | `1c388d7f2be5fd70fc8ec915867f3ed5bb6b5df0` |
| SHA-256 | `e6a6403320ff39812344e28f18f357161ab6885a6df5a4987f34ee3b408c89aa` |
| SHA3-384 | `46af81ffabef1ee20ea5e633cc116ae0d489dcecb7092d7b47d9c4a78da33dc6ed20ddd728aa6c371ae799f6cbc7e3ee` |
| TLSH | `T1B24601C7FBD8592FC87700B2CA6E52B166474D128B839F43AD48361C68776E41F99BC8` |
| SSDEEP | `98304:DFRn6T3BfLH5qCdIOrmfppp4T4ufwqac9N42dKcoTYrFP4:5d8xfLkCdIEmu4ufw0N4Gn4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_e6a64033
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6a6403320ff39812344e28f18f357161ab6885a6df5a4987f34ee3b408c89aa"
    family = "unknown"
    file_name = "e6a6403320ff3981.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:34"
  condition:
    hash.sha256(0, filesize) == "e6a6403320ff39812344e28f18f357161ab6885a6df5a4987f34ee3b408c89aa"
}
```

### Sample 77: `d878d9e9042d45e6`

| Field | Value |
|---|---|
| SHA-256 | `d878d9e9042d45e62ff846bc027afe67e817046ee89737912fe531931773f3eb` |
| Family label | `unknown` |
| File name | `d878d9e9042d45e6.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:26` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40366e6ba62dd11a17d5ad41ff186570` |
| SHA-1 | `99c18d8877c9f7b5ae87fe7f2cd2704f167041d4` |
| SHA-256 | `d878d9e9042d45e62ff846bc027afe67e817046ee89737912fe531931773f3eb` |
| SHA3-384 | `304e331b38d5a7d19546ce376ca7bb27e6d4a822e8e327e113a0c6117610e54d94194bd160a4844f35c95e9a9e563cb4` |
| TLSH | `T196B52353F239A81FCD36C23235852676111A8E18C646F74A3E5827F678DBDBC8B45BE0` |
| SSDEEP | `49152:fHoT+x5injdB3JIeSxnaIjeznC0vXhd9RW9WSEFTkTFJu4dcsa:fIT8YB5JIe2cznJ5hTIFrdc3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_d878d9e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d878d9e9042d45e62ff846bc027afe67e817046ee89737912fe531931773f3eb"
    family = "unknown"
    file_name = "d878d9e9042d45e6.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:26"
  condition:
    hash.sha256(0, filesize) == "d878d9e9042d45e62ff846bc027afe67e817046ee89737912fe531931773f3eb"
}
```

### Sample 78: `e490204809042969`

| Field | Value |
|---|---|
| SHA-256 | `e490204809042969d276d37ba1549783b22e2050c8a5431f8703a318f9334263` |
| Family label | `unknown` |
| File name | `e490204809042969.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:21` |
| Reporter | `ph4ntom_rev` |
| Tags | `apk, NFCGate` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7da82de8250c9cae30468e02a01bd7d` |
| SHA-1 | `b52613192781777eda2dd71fcaa614c07efb8704` |
| SHA-256 | `e490204809042969d276d37ba1549783b22e2050c8a5431f8703a318f9334263` |
| SHA3-384 | `2d4534757b5438c1b4255fcd9adad649e8222e27419763deab73da36f63437a29b05b80b2522569f744cad5191c630fa` |
| TLSH | `T137C62341F7A8AE1DC873C0721C0A2635550AED27CB53D38BEA35279974AFAF40D853E9` |
| SSDEEP | `196608:XDVSUWrmf6/IWNdvjU2jox4k4zSxYPq/2Z1y6sa2MhzZB3VfEz+5U69/FRrhuLUt:XJfEmf6AKdr3S4foVj6SMxZTswvLtdSa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_e4902048
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e490204809042969d276d37ba1549783b22e2050c8a5431f8703a318f9334263"
    family = "unknown"
    file_name = "e490204809042969.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:21"
  condition:
    hash.sha256(0, filesize) == "e490204809042969d276d37ba1549783b22e2050c8a5431f8703a318f9334263"
}
```

### Sample 79: `af085811a6c8d7af`

| Field | Value |
|---|---|
| SHA-256 | `af085811a6c8d7af09c8035f7d290f660f865580d32aaead516ad17d2fd2bb8b` |
| Family label | `unknown` |
| File name | `af085811a6c8d7af.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:59:09` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `963165b701068a45c02c52737a109d18` |
| SHA-1 | `4c35b22a595f13821d33fc196c89b00e1bd467cb` |
| SHA-256 | `af085811a6c8d7af09c8035f7d290f660f865580d32aaead516ad17d2fd2bb8b` |
| SHA3-384 | `1fe3d1282da291bad173e45cf962d3aaeed0e104abcba55c721dce8c4020af295a4cc951e14318be3d746503f671b745` |
| TLSH | `T14EB6128EF7198A2FC47710B6CCB6523356574C16A6434BB36968331C38BB6E88F497D8` |
| SSDEEP | `196608:vdHB6i3fixwQcGaAjpUkCbbLVBHBvGmH6gSOLFqA7sj26/6gS4XXGmo29/+PCt:v9BNSaGaA6kKxxsmsUO254XWmo29t` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_af085811
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af085811a6c8d7af09c8035f7d290f660f865580d32aaead516ad17d2fd2bb8b"
    family = "unknown"
    file_name = "af085811a6c8d7af.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:09"
  condition:
    hash.sha256(0, filesize) == "af085811a6c8d7af09c8035f7d290f660f865580d32aaead516ad17d2fd2bb8b"
}
```

### Sample 80: `aaf4c76e48054cd5`

| Field | Value |
|---|---|
| SHA-256 | `aaf4c76e48054cd5cd584b3a05acb65d70c47917c3cb3e3224c5c78dc9a5e463` |
| Family label | `Stealc` |
| File name | `aaf4c76e48054cd5.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:59` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, Stealc` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `178474e066f23da83643df711113aeb5` |
| SHA-1 | `ab20bfb6d071e76371e2dd93acf9e4397c6f6f0c` |
| SHA-256 | `aaf4c76e48054cd5cd584b3a05acb65d70c47917c3cb3e3224c5c78dc9a5e463` |
| SHA3-384 | `a81d59d1e23edeebc82f9459dc5a5ecd8f96265bd298b58262772019bffbdc08d2c675bce8491717a6361787dac8da73` |
| IMPHASH | `214ea1d248da32197483df15f940a05d` |
| TLSH | `T1A6E48D5EE7A503F8D0ABC278CA428542E7B2B8555770978F03E146B62F376A05D3FB21` |
| SSDEEP | `12288:1GLVpIo/cBJ9InRPehbyv8plnEhCv3YZtF15kjH:1kkBJinRP6bw8TEhW3` |

#### Technical Assessment

- The sample is tracked as `Stealc` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Stealc_080_aaf4c76e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aaf4c76e48054cd5cd584b3a05acb65d70c47917c3cb3e3224c5c78dc9a5e463"
    family = "Stealc"
    file_name = "aaf4c76e48054cd5.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:59"
  condition:
    hash.sha256(0, filesize) == "aaf4c76e48054cd5cd584b3a05acb65d70c47917c3cb3e3224c5c78dc9a5e463"
}
```

### Sample 81: `98d4fe8b5a4b4165`

| Field | Value |
|---|---|
| SHA-256 | `98d4fe8b5a4b41651b22f8f53ae4c019cd38a56fcb0cfca655597f03830c6284` |
| Family label | `SalatStealer` |
| File name | `4b0101e392d0d2cc.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:57` |
| Reporter | `abuse_ch` |
| Tags | `exe, SalatStealer, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `39c7a896e0dea310f99c4a2e9ec95a58` |
| SHA-1 | `c6e8468433f44d42ecdf10912bd53a0374cf41f1` |
| SHA-256 | `98d4fe8b5a4b41651b22f8f53ae4c019cd38a56fcb0cfca655597f03830c6284` |
| SHA3-384 | `90d891c1e7a41965b7ff457882e9d5da01be00f87f523d3272b31a0f72dd6eba5a8fd2b7c3aece0d8645b610daca0773` |
| IMPHASH | `1aae8bf580c846f39c71c05898e57e88` |
| TLSH | `T1A0C64A41FE9B54F1F9031831616BF23F23305D048B29CBEBEB543A6BF87B6951926219` |
| SSDEEP | `196608:HjRxCQRd1B6F8paCRCpUh2cQJ+00zSGT:r2Cs68u` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_081_98d4fe8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98d4fe8b5a4b41651b22f8f53ae4c019cd38a56fcb0cfca655597f03830c6284"
    family = "SalatStealer"
    file_name = "4b0101e392d0d2cc.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:57"
  condition:
    hash.sha256(0, filesize) == "98d4fe8b5a4b41651b22f8f53ae4c019cd38a56fcb0cfca655597f03830c6284"
}
```

### Sample 82: `d722015dcef7d286`

| Field | Value |
|---|---|
| SHA-256 | `d722015dcef7d2865e94a180b99fbc57e22931d771fa97c8d336e667bc027008` |
| Family label | `njrat` |
| File name | `d722015dcef7d286.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:54` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, njRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62635b35d2243003a86fce6b46cb49cd` |
| SHA-1 | `aaa2eddf0c65c0344e307ebd5007f4fc06cb2f56` |
| SHA-256 | `d722015dcef7d2865e94a180b99fbc57e22931d771fa97c8d336e667bc027008` |
| SHA3-384 | `bf384d6e8ae6cd2ecb6e5bc2980c342803905e88295ef9ff9883b7b2693b4f9abd8d3d2b285307812435393eabf4a4c8` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T19BB2194E3FA98856C5AC1B748AB5965003B0D1470423EE2FCCC454DBAFB3AD92D4CAF8` |
| SSDEEP | `384:O8aLWS0dABLYVq6RxP8MDFF09vK563gRMmJKUv0mRvR6JZlbw8hqIusZzZ8kB:BXcwt3tRpcnuJ4` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_082_d722015d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d722015dcef7d2865e94a180b99fbc57e22931d771fa97c8d336e667bc027008"
    family = "njrat"
    file_name = "d722015dcef7d286.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:54"
  condition:
    hash.sha256(0, filesize) == "d722015dcef7d2865e94a180b99fbc57e22931d771fa97c8d336e667bc027008"
}
```

### Sample 83: `027d9d0c507fe863`

| Field | Value |
|---|---|
| SHA-256 | `027d9d0c507fe8636c578040cd4c9f8fc7d89112ebe3c25e46753ec2c1880225` |
| Family label | `Vidar` |
| File name | `027d9d0c507fe863.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:50` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, upx, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `835518bc5b2c103fe50cc9f8fa0caac4` |
| SHA-1 | `031b415d00b0f518b87b50dededac4a0a119e1f1` |
| SHA-256 | `027d9d0c507fe8636c578040cd4c9f8fc7d89112ebe3c25e46753ec2c1880225` |
| SHA3-384 | `42a4a335b8e7a15d38d4adcd54f9debf9977279531ad91958fc576a6d8287f40771e2f8b16eb7b86322772655896ace4` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T101741223E85904DEDEF989B153EA4240BC4C769E728EFBB2C27DD94A3740E80DE16057` |
| SSDEEP | `6144:oJHboKSWB18SqR+lBeTzLOYA2rukShyDPP6BUGoswST3BcO862bNyO3OfTe:oyKT1uR+lBeT3Q2rnB+UGoBO8rNBs` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_083_027d9d0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "027d9d0c507fe8636c578040cd4c9f8fc7d89112ebe3c25e46753ec2c1880225"
    family = "Vidar"
    file_name = "027d9d0c507fe863.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:50"
  condition:
    hash.sha256(0, filesize) == "027d9d0c507fe8636c578040cd4c9f8fc7d89112ebe3c25e46753ec2c1880225"
}
```

### Sample 84: `c5e0006a97e3ae77`

| Field | Value |
|---|---|
| SHA-256 | `c5e0006a97e3ae77b234e714184f8383e8b7716fd788a22bdda2d78eb35bd2db` |
| Family label | `Vidar` |
| File name | `c5e0006a97e3ae77.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:45` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, upx, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10c7dc4ea759181aa9cfa5c439a66229` |
| SHA-1 | `f7c17a1eff104435dda3bd52edd0c5d553ceca9f` |
| SHA-256 | `c5e0006a97e3ae77b234e714184f8383e8b7716fd788a22bdda2d78eb35bd2db` |
| SHA3-384 | `3507a80f7de506f70a610026b0272147acedb91b22521acca4bc838f3f33a98b5e5c4e04a2401de064bafb333e378724` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T11D7423A0A94E1680ECE6E9725F04E3ADAC1C633D708DFF15866EB5537789C10CF46D68` |
| SSDEEP | `6144:bc73fYIyW+IIw/1HwN9f66OAWXYV8ETOzyyPYMY1h2d9JAAZHu8xnbWDFHkvxPfj:A73AB91lZk9lP08xbWDFkC9kj` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_084_c5e0006a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5e0006a97e3ae77b234e714184f8383e8b7716fd788a22bdda2d78eb35bd2db"
    family = "Vidar"
    file_name = "c5e0006a97e3ae77.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:45"
  condition:
    hash.sha256(0, filesize) == "c5e0006a97e3ae77b234e714184f8383e8b7716fd788a22bdda2d78eb35bd2db"
}
```

### Sample 85: `cdd18c509ea00509`

| Field | Value |
|---|---|
| SHA-256 | `cdd18c509ea005092dcdae0de28e8653e16e9a7afef4d141578d586116d4269d` |
| Family label | `Vidar` |
| File name | `cdd18c509ea00509.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:41` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, upx, Vidar` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed0a3fd2a455f88303244d8e210c5ee8` |
| SHA-1 | `7edb1d343e566ce1b76315b0b4ff72b40374c1e9` |
| SHA-256 | `cdd18c509ea005092dcdae0de28e8653e16e9a7afef4d141578d586116d4269d` |
| SHA3-384 | `1e99d1cc8480919e3435e82c2919118db81a3774ab8d05c21fe18364f2160ebf17d54978c362365bbc140e0f33bef26c` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T188741285C17A2E19DDF2CC718BDD92E03B1CDB3D7A9CD7322A3EAA483355D615E82160` |
| SSDEEP | `6144:287AqQ3B/UWzJjBZb8AxbXFDJej3TkaysCwL0y6EXjhLbLVgruaG3o/vFgzvBtxB:90/UMJXbtxhDoJyDyNhRgrVWo/y7v6O7` |

#### Technical Assessment

- The sample is tracked as `Vidar` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Vidar_085_cdd18c50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdd18c509ea005092dcdae0de28e8653e16e9a7afef4d141578d586116d4269d"
    family = "Vidar"
    file_name = "cdd18c509ea00509.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:41"
  condition:
    hash.sha256(0, filesize) == "cdd18c509ea005092dcdae0de28e8653e16e9a7afef4d141578d586116d4269d"
}
```

### Sample 86: `a021078106f888a5`

| Field | Value |
|---|---|
| SHA-256 | `a021078106f888a5c7d61895775a992f338361ea01bd143e192d3c6627c2fd8a` |
| Family label | `Stealc` |
| File name | `a021078106f888a5.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:37` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, Stealc` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `279163fc0c9b5cf7324a0da3fdb109a0` |
| SHA-1 | `de9bc62090833659afa5f0e6f9d861b12509b602` |
| SHA-256 | `a021078106f888a5c7d61895775a992f338361ea01bd143e192d3c6627c2fd8a` |
| SHA3-384 | `38cf9c778cf1e6bd0705a3870b59d5be7dedd83272d7d538e7707f09abecedfee60f96b418ab7e4a97f5babbd14ead25` |
| IMPHASH | `e9dd64dcce15e249bad873d9dec07f6f` |
| TLSH | `T1ED057C1AF3A502F8D07BC1B8C9424552EB72B85653709ADF03E15A6A1F376E05F3EB21` |
| SSDEEP | `12288:hg9ANYPuwBvX753/llDB/CjE+HSDIBSyxBlDetAqxSv9Kj:hMAqvBvX7RXBqjEGGIBSybe` |

#### Technical Assessment

- The sample is tracked as `Stealc` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Stealc_086_a0210781
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a021078106f888a5c7d61895775a992f338361ea01bd143e192d3c6627c2fd8a"
    family = "Stealc"
    file_name = "a021078106f888a5.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:37"
  condition:
    hash.sha256(0, filesize) == "a021078106f888a5c7d61895775a992f338361ea01bd143e192d3c6627c2fd8a"
}
```

### Sample 87: `5b1fe626ffb6941e`

| Field | Value |
|---|---|
| SHA-256 | `5b1fe626ffb6941e940222b6c3bcf5e32b553c00b399c71c53688f2bf7561936` |
| Family label | `njrat` |
| File name | `5b1fe626ffb6941e.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:32` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, NjRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea1b619c805908ba1a5aa54ff33f4398` |
| SHA-1 | `c367710dd1a84bac3a8937ac4918d9805b16f07a` |
| SHA-256 | `5b1fe626ffb6941e940222b6c3bcf5e32b553c00b399c71c53688f2bf7561936` |
| SHA3-384 | `89a7deae28ceb09301ae7b4f476beb332f6a41c7094782c2ec379546f487a7e84ddf6db79012c28bd39c00963f70e718` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1A335BE165F4B6F18E1BE0B7C806A244CABF5C4468366EA1FBFFC54F62952F81C927421` |
| SSDEEP | `24576:KAcD0cJY/iRziTDi3AuSmCsQcAPNKheem+BRU:KAA7JE0ziTepSmpQFNKcemQ` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_087_5b1fe626
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b1fe626ffb6941e940222b6c3bcf5e32b553c00b399c71c53688f2bf7561936"
    family = "njrat"
    file_name = "5b1fe626ffb6941e.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:32"
  condition:
    hash.sha256(0, filesize) == "5b1fe626ffb6941e940222b6c3bcf5e32b553c00b399c71c53688f2bf7561936"
}
```

### Sample 88: `47fe7c0696700c15`

| Field | Value |
|---|---|
| SHA-256 | `47fe7c0696700c15908c042d9e1b94dc892855d04e3682a9abb09c7312140d0f` |
| Family label | `njrat` |
| File name | `47fe7c0696700c15.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:27` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, NjRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `367eec46a7558348de3f6dbd779f9c16` |
| SHA-1 | `efbb9bf83f262ed38c59e0f58bc570fa19cfb5c0` |
| SHA-256 | `47fe7c0696700c15908c042d9e1b94dc892855d04e3682a9abb09c7312140d0f` |
| SHA3-384 | `a95ade2adc1dffedf1b98a4c91c5230f7dbaf13756c64f93461a810c788930ddcd7f14c6dec3a6f4ff9d834bfb8ef945` |
| IMPHASH | `469e59bd592f93ae01ff61cd0d813e4e` |
| TLSH | `T191F4125FB5A874E1E076927BC4210511E37BB872C7A1ABDF12A853445E233E19E3EB31` |
| SSDEEP | `24576:28VUCIiqPqYzhCOqNctS5v+AuE6dNfBi5:2BCIiqiYzbqNf+FEENk` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_088_47fe7c06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47fe7c0696700c15908c042d9e1b94dc892855d04e3682a9abb09c7312140d0f"
    family = "njrat"
    file_name = "47fe7c0696700c15.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:27"
  condition:
    hash.sha256(0, filesize) == "47fe7c0696700c15908c042d9e1b94dc892855d04e3682a9abb09c7312140d0f"
}
```

### Sample 89: `c618fe64a19bb601`

| Field | Value |
|---|---|
| SHA-256 | `c618fe64a19bb6010f30effa2f66daefcce4e7e1ae80b0553f48244aa6bbd8da` |
| Family label | `QuasarRAT` |
| File name | `c618fe64a19bb601.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:22` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6d1df56ef27a0d76c1c2c370b3d9da34` |
| SHA-1 | `44957b12880ac6c07ae0e88a871b7133bccfda4f` |
| SHA-256 | `c618fe64a19bb6010f30effa2f66daefcce4e7e1ae80b0553f48244aa6bbd8da` |
| SHA3-384 | `0a070c5802598a8758025a11d97adee8f0fb9a2bd773bb26332f511a5285ef2c034e2925d5bbe54379acbf0995983830` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1EB05F0F8AAC0FD32DA551935F8108100C33FB84558BFCE4DA4446D6EFBABAD41691E9E` |
| SSDEEP | `24576:NQCd9qGbLfMYGGYk+bh/zsddYvLPxcTx5hPTv6vvO:NlNbLfH1cxzsduvLKTxL5` |
| ICON-DHASH | `e0c8cec6c6c6c8e0` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_089_c618fe64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c618fe64a19bb6010f30effa2f66daefcce4e7e1ae80b0553f48244aa6bbd8da"
    family = "QuasarRAT"
    file_name = "c618fe64a19bb601.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:22"
  condition:
    hash.sha256(0, filesize) == "c618fe64a19bb6010f30effa2f66daefcce4e7e1ae80b0553f48244aa6bbd8da"
}
```

### Sample 90: `f7cee0d15b31a186`

| Field | Value |
|---|---|
| SHA-256 | `f7cee0d15b31a18623b4fbabfc79a1238199d1fc5fc0b293137ca1f3ae9e5c2d` |
| Family label | `njrat` |
| File name | `f7cee0d15b31a186.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:17` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, NjRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `da3c12874d944115efb05a775a5ef806` |
| SHA-1 | `5d0d48a7bdcf6734cd8c1f0a6133cf8065cae6b8` |
| SHA-256 | `f7cee0d15b31a18623b4fbabfc79a1238199d1fc5fc0b293137ca1f3ae9e5c2d` |
| SHA3-384 | `939e69aa82d863eecbeb03cf4ae17c889a76abec6f95a15f3e73f8668b10a54f6bd259676cc0f0c2befd5f1b70c37d0e` |
| IMPHASH | `64b5ca6373255f0b85fe52e3a21e5b74` |
| TLSH | `T13205125772B424F6E1739236C5A5060AF3767C7243646BEF13A443683F2B6D09E3AB21` |
| SSDEEP | `24576:3xnoAhQk3j79GurdBml+S1PEiDqfptXo8Fkgw:ZmCHr/mweDqggw` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_090_f7cee0d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7cee0d15b31a18623b4fbabfc79a1238199d1fc5fc0b293137ca1f3ae9e5c2d"
    family = "njrat"
    file_name = "f7cee0d15b31a186.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:17"
  condition:
    hash.sha256(0, filesize) == "f7cee0d15b31a18623b4fbabfc79a1238199d1fc5fc0b293137ca1f3ae9e5c2d"
}
```

### Sample 91: `0336ec3d1d32fa9e`

| Field | Value |
|---|---|
| SHA-256 | `0336ec3d1d32fa9e69fe087d19a5a2bd2601cdfc774063d50e2bdd9e316bea38` |
| Family label | `unknown` |
| File name | `0336ec3d1d32fa9e.apk` |
| File type | `apk` |
| First seen | `2026-12-09 10:58:13` |
| Reporter | `ph4ntom_rev` |
| Tags | `AndroidBanker, apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3450da9b154abfffaa3b3664515737f` |
| SHA-1 | `a4ed9bd24cf348a036eaf67b9b3340aa2e3b66fd` |
| SHA-256 | `0336ec3d1d32fa9e69fe087d19a5a2bd2601cdfc774063d50e2bdd9e316bea38` |
| SHA3-384 | `d95a198b60f1b5dfd3e535853818918d2485df93789560470d4efc8761e88c884563af01e732708564a8bcedfab05724` |
| TLSH | `T100D51282F7E52D2FCD7394324F9A463516568E1BC663D74798A8722C6D3B6C80F89BC0` |
| SSDEEP | `49152:VzNnmvDocD3+wnvJl5C5eXpeBEFqsi1ObaOX2OWY9SiaUbri+IqTAEgPrs:VzNnmvDocSwhi54UBYi1ObaOGO5+Ub9r` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_0336ec3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0336ec3d1d32fa9e69fe087d19a5a2bd2601cdfc774063d50e2bdd9e316bea38"
    family = "unknown"
    file_name = "0336ec3d1d32fa9e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:58:13"
  condition:
    hash.sha256(0, filesize) == "0336ec3d1d32fa9e69fe087d19a5a2bd2601cdfc774063d50e2bdd9e316bea38"
}
```

### Sample 92: `29d5d6f435dfcd58`

| Field | Value |
|---|---|
| SHA-256 | `29d5d6f435dfcd58b87cdfe6621f8f0db37e5bd08cf316d68c0c3f7fadbba89b` |
| Family label | `SalatStealer` |
| File name | `29ab0b08cec42ba2.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:13` |
| Reporter | `abuse_ch` |
| Tags | `exe, SalatStealer, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc42d903d3d14877f162ee40c3bcd9b8` |
| SHA-1 | `7173dc0c71c0729616b565ba7093891e9fadb59f` |
| SHA-256 | `29d5d6f435dfcd58b87cdfe6621f8f0db37e5bd08cf316d68c0c3f7fadbba89b` |
| SHA3-384 | `7a620b219c845440466916bd485fc1cbcebc1e10a55e6e6cf6020c2615e56912681bfd255926bbe97c935091eef0afe0` |
| IMPHASH | `1aae8bf580c846f39c71c05898e57e88` |
| TLSH | `T154C63941FE9B54F5E9035831616BF23F23305D008B24CBEBEB443A6BF87B695197A219` |
| SSDEEP | `98304:hJtPDpGNPl8J3ViajGF4WH830oP1/dv8my4uFKYckuygB3tREH:tDLQajGFgPP1Wp1FKYckDgB3tyH` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_092_29d5d6f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29d5d6f435dfcd58b87cdfe6621f8f0db37e5bd08cf316d68c0c3f7fadbba89b"
    family = "SalatStealer"
    file_name = "29ab0b08cec42ba2.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:13"
  condition:
    hash.sha256(0, filesize) == "29d5d6f435dfcd58b87cdfe6621f8f0db37e5bd08cf316d68c0c3f7fadbba89b"
}
```

### Sample 93: `b275c9131f27799b`

| Field | Value |
|---|---|
| SHA-256 | `b275c9131f27799b3289cf2fb01216c9aafa18f62a08c08f30520d6113fc8610` |
| Family label | `Stealc` |
| File name | `b275c9131f27799b.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:07` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, Stealc` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `351985ecb39a16b96c6a4c4912fe84f7` |
| SHA-1 | `d7ae7ba53eb17a42fb57555ce818ac08268f489d` |
| SHA-256 | `b275c9131f27799b3289cf2fb01216c9aafa18f62a08c08f30520d6113fc8610` |
| SHA3-384 | `162cdf0f87c4a9f074f7a203c9bf57786f5da9573eb7159fc8d731a9771bc64b58af21433d3821b70badccfa5a47f4ec` |
| IMPHASH | `e9dd64dcce15e249bad873d9dec07f6f` |
| TLSH | `T159058D1AF3A502F9D17BC178C9424552EB72B8565330AADF03E14A6A1F376E05F3EB21` |
| SSDEEP | `12288:kngwZs/X8eipbJVfMxBkfCTE+HCTUTkyxBlDetAqxSvoD:kgwaMeipbfCkKTEGmU4yb+` |

#### Technical Assessment

- The sample is tracked as `Stealc` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Stealc_093_b275c913
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b275c9131f27799b3289cf2fb01216c9aafa18f62a08c08f30520d6113fc8610"
    family = "Stealc"
    file_name = "b275c9131f27799b.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:07"
  condition:
    hash.sha256(0, filesize) == "b275c9131f27799b3289cf2fb01216c9aafa18f62a08c08f30520d6113fc8610"
}
```

### Sample 94: `6da2b28573141114`

| Field | Value |
|---|---|
| SHA-256 | `6da2b285731411144a2137604f5c28faf3d6eea5f92a2981434802468eaab8cd` |
| Family label | `njrat` |
| File name | `6da2b28573141114.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:58:02` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, NjRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12ae4b70ca5da38beacbadce44912aa1` |
| SHA-1 | `bf6705e9646f5a277e548af9c56470c899681366` |
| SHA-256 | `6da2b285731411144a2137604f5c28faf3d6eea5f92a2981434802468eaab8cd` |
| SHA3-384 | `faaa1cee48e256fd4bfe268c50a5b787009f9c3c088ca56cf42e9ff7f2c6bb034b13a57f27a30f11b9e9f06fa8b35497` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T16925E15412A5DC06C379473215A4F13D97B5DE9BB421C20ABEED3EEB7B6AB010E92343` |
| SSDEEP | `24576:ZmtT3orI7mJkeIe30lT/n6u/RQHfI5aOE:wx7bGu/RvUx` |
| ICON-DHASH | `60c8601040b2b200` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_094_6da2b285
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6da2b285731411144a2137604f5c28faf3d6eea5f92a2981434802468eaab8cd"
    family = "njrat"
    file_name = "6da2b28573141114.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:02"
  condition:
    hash.sha256(0, filesize) == "6da2b285731411144a2137604f5c28faf3d6eea5f92a2981434802468eaab8cd"
}
```

### Sample 95: `6c19dd42ee08ca3c`

| Field | Value |
|---|---|
| SHA-256 | `6c19dd42ee08ca3c027eb7e13476e16cdef1f458e2046463402822c22052d673` |
| Family label | `QuasarRAT` |
| File name | `6c19dd42ee08ca3c.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:57:57` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3aa77930a55be80c8408ff4c75ce7189` |
| SHA-1 | `56d726df853c7c0ee7fb48a1653802e12b33f183` |
| SHA-256 | `6c19dd42ee08ca3c027eb7e13476e16cdef1f458e2046463402822c22052d673` |
| SHA3-384 | `34252a4d3db50ea3326d376d2fee943b08460648e58e442009841a25c1cb77042990731f4d1bb6d2c351b359c03464ad` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C81633592395E903C8A16FF41971D3B416F9DC99A426C3078FFAFCE7B93631A58001AB` |
| SSDEEP | `98304:Okc24jvRD0uLDHzMo7eiLvYvwkm9Q9dNmXyDFWAijbrStnc/oNq:ojvRDfLD4QBbQ9DmCYfjfcnE` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_095_6c19dd42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c19dd42ee08ca3c027eb7e13476e16cdef1f458e2046463402822c22052d673"
    family = "QuasarRAT"
    file_name = "6c19dd42ee08ca3c.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:57"
  condition:
    hash.sha256(0, filesize) == "6c19dd42ee08ca3c027eb7e13476e16cdef1f458e2046463402822c22052d673"
}
```

### Sample 96: `4cbeab7779bb8da0`

| Field | Value |
|---|---|
| SHA-256 | `4cbeab7779bb8da0f804a4942e5eb30b2625530a0378f1a1786de8399be7105c` |
| Family label | `DCRat` |
| File name | `4cbeab7779bb8da0.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:57:50` |
| Reporter | `ph4ntom_rev` |
| Tags | `AsyncRAT, DCRat, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa0498099e3990ca3a13a6479dfc7d61` |
| SHA-1 | `7755a5abf34a4a305699a124e2aa25a1f5de1d23` |
| SHA-256 | `4cbeab7779bb8da0f804a4942e5eb30b2625530a0378f1a1786de8399be7105c` |
| SHA3-384 | `4afe298ac63c581ae5b25b9394bebe4f0d5b0b140c785bde2bf2bf419990e37671b799c6e65e9b4a23a92d0d2e6d3fb2` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1AA536C00279CC965E1AD4AF8ACF2950006B1D6772106DB5E7CC814DBAB9FFC64A523EF` |
| SSDEEP | `1536:QhB5LrUwk4XO01V5eeiIVrGbbXw96ueEGODpqKmY7:QhB5LrUwk4XVVseXGbbXOlgz` |

#### Technical Assessment

- The sample is tracked as `DCRat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DCRat_096_4cbeab77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4cbeab7779bb8da0f804a4942e5eb30b2625530a0378f1a1786de8399be7105c"
    family = "DCRat"
    file_name = "4cbeab7779bb8da0.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:50"
  condition:
    hash.sha256(0, filesize) == "4cbeab7779bb8da0f804a4942e5eb30b2625530a0378f1a1786de8399be7105c"
}
```

### Sample 97: `5e06ba39a796f583`

| Field | Value |
|---|---|
| SHA-256 | `5e06ba39a796f583b654181e1bf1029e9dfd6edd4692e2617f29d7d1b46f2134` |
| Family label | `DCRat` |
| File name | `5e06ba39a796f583.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:57:45` |
| Reporter | `ph4ntom_rev` |
| Tags | `DcRat, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `437277b40d0f6c73d881dbad311b4f6e` |
| SHA-1 | `360f6fc039689575442e8da1c566037a79b3859a` |
| SHA-256 | `5e06ba39a796f583b654181e1bf1029e9dfd6edd4692e2617f29d7d1b46f2134` |
| SHA3-384 | `9d2aeca93da026a49b9950f579a4489309b772f5d73176d86640fddca5765f640b6eaad82b2cf47dfe41d3050a4e656a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1A4A5AD027E44CA11F0091633C2FF55488BB499516AA6E32B7DBE377E15523AB7C0DACB` |
| SSDEEP | `24576:4Agm0Nauw326XCL+kT5dwX4/0h3zFTnb7dt0xbvHh51k1KhxtUtOzB6+VmDXcX6k:4A1ycydQ1FFCtk1quyB64mD8E8F` |

#### Technical Assessment

- The sample is tracked as `DCRat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_DCRat_097_5e06ba39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e06ba39a796f583b654181e1bf1029e9dfd6edd4692e2617f29d7d1b46f2134"
    family = "DCRat"
    file_name = "5e06ba39a796f583.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:45"
  condition:
    hash.sha256(0, filesize) == "5e06ba39a796f583b654181e1bf1029e9dfd6edd4692e2617f29d7d1b46f2134"
}
```

### Sample 98: `104f902f7e9235da`

| Field | Value |
|---|---|
| SHA-256 | `104f902f7e9235da881a81101670a871552cd62030f27cf9e51d3ada9d61ec75` |
| Family label | `AgentTesla` |
| File name | `104f902f7e9235da.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:57:39` |
| Reporter | `ph4ntom_rev` |
| Tags | `AgentTesla, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1f045e4edc8138d9770242305012c15` |
| SHA-1 | `1447cb3e4003dfcc763e53f911fbfc4621636ba3` |
| SHA-256 | `104f902f7e9235da881a81101670a871552cd62030f27cf9e51d3ada9d61ec75` |
| SHA3-384 | `74009841e12c2642d168e75f6a5e845914b221e9508ad75a0f3c95f57d116ac99a3686e51bf74a227567daeb259d34d6` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10B340E037E88EB15E1A93D3782EF6C2413B2B4C71633C60B6F49AF6528516825D7E72D` |
| SSDEEP | `3072:al7f7vj1K3vYCy1btVudhBEe5TyCSsrn:al7f7vj1K3vJUbtwSVCX` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_098_104f902f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "104f902f7e9235da881a81101670a871552cd62030f27cf9e51d3ada9d61ec75"
    family = "AgentTesla"
    file_name = "104f902f7e9235da.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:39"
  condition:
    hash.sha256(0, filesize) == "104f902f7e9235da881a81101670a871552cd62030f27cf9e51d3ada9d61ec75"
}
```

### Sample 99: `4b0101e392d0d2cc`

| Field | Value |
|---|---|
| SHA-256 | `4b0101e392d0d2ccd4ebbf947f0e1e578515b343c3d6f776717c467428556823` |
| Family label | `SalatStealer` |
| File name | `4b0101e392d0d2cc.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:57:30` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, SalatStealer, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8d46660c52e9fb50c4a69ff9c218e28` |
| SHA-1 | `8a9f219d4c0f288dd7fee71cbc11cc415ab9f80d` |
| SHA-256 | `4b0101e392d0d2ccd4ebbf947f0e1e578515b343c3d6f776717c467428556823` |
| SHA3-384 | `798a74e11bb54272a3d04c369c640fb21b4ab6c57df85fe28cb796bf38e834ce51fe90898e10176df48e9a9f28a683a8` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T1F2F533F1D613A8BEDB07987495B7F0DE0C825CB1B042875F7D8606EAD84290DD3D9CAA` |
| SSDEEP | `98304:Qsn0RNC4R8wpMPTiNgtFgB39txzinofhkuL6MsoWjH8:QSutRLpETihBNtxxPQL8` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_099_4b0101e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b0101e392d0d2ccd4ebbf947f0e1e578515b343c3d6f776717c467428556823"
    family = "SalatStealer"
    file_name = "4b0101e392d0d2cc.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:30"
  condition:
    hash.sha256(0, filesize) == "4b0101e392d0d2ccd4ebbf947f0e1e578515b343c3d6f776717c467428556823"
}
```

### Sample 100: `f9b9dd7699d55ab0`

| Field | Value |
|---|---|
| SHA-256 | `f9b9dd7699d55ab0bd3a6ea4528f7f83b3f47857dc00153f0a388bd3dcee09e1` |
| Family label | `njrat` |
| File name | `f9b9dd7699d55ab0.exe` |
| File type | `exe` |
| First seen | `2026-12-09 10:57:23` |
| Reporter | `ph4ntom_rev` |
| Tags | `exe, NjRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f48cd1f2fc855c7730045dfd24c7bd9` |
| SHA-1 | `0bae4a2ca5f392377fd223c98c7893b223008824` |
| SHA-256 | `f9b9dd7699d55ab0bd3a6ea4528f7f83b3f47857dc00153f0a388bd3dcee09e1` |
| SHA3-384 | `522e188e084590064b7b4d0300c2ff8b8b13eb90dda933b37db0a093c137fb542324d2a2075b5534b3928675d4fd206b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T15F06BC9D765072DFC85BC472DEA81CA4EB5074BB831B9203A06716ED9E4D99BCF180F2` |
| SSDEEP | `24576:azH5uO/YzLEnxMWfV2DzTDNfB1v3Q3ISwtniykR4n0X9IBMuoJ6IUjW:KZVQzIn2WE/DBU6WR` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_100_f9b9dd76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9b9dd7699d55ab0bd3a6ea4528f7f83b3f47857dc00153f0a388bd3dcee09e1"
    family = "njrat"
    file_name = "f9b9dd7699d55ab0.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:23"
  condition:
    hash.sha256(0, filesize) == "f9b9dd7699d55ab0bd3a6ea4528f7f83b3f47857dc00153f0a388bd3dcee09e1"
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
 * Generated: 2026-12-09T11:40:08.978069+00:00
 */

rule MalwareBazaar_unknown_001_0935a6fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0935a6fc68fffdf9bd5c23cbdd5d13ffd463fcea175833180c350cdae840c941"
    family = "unknown"
    file_name = "0935a6fc68fffdf9.js"
    file_type = "js"
    first_seen = "2026-12-09 11:32:37"
  condition:
    hash.sha256(0, filesize) == "0935a6fc68fffdf9bd5c23cbdd5d13ffd463fcea175833180c350cdae840c941"
}

rule MalwareBazaar_unknown_002_f1c78bd7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7"
    family = "unknown"
    file_name = "f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7"
    file_type = "elf"
    first_seen = "2026-12-09 11:32:33"
  condition:
    hash.sha256(0, filesize) == "f1c78bd7c35cff5ce7dc43238d36b2d395e5ab4036f04269ff72cf81866df4a7"
}

rule MalwareBazaar_Mirai_003_3a49c783
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a49c783fc727d4df5b48f182f5f608ed07a81b79acd08da8db0500faf1e1853"
    family = "Mirai"
    file_name = "jklspc"
    file_type = "elf"
    first_seen = "2026-12-09 11:29:03"
  condition:
    hash.sha256(0, filesize) == "3a49c783fc727d4df5b48f182f5f608ed07a81b79acd08da8db0500faf1e1853"
}

rule MalwareBazaar_Mirai_004_7b21cf92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234"
    family = "Mirai"
    file_name = "7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234"
    file_type = "elf"
    first_seen = "2026-12-09 11:21:13"
  condition:
    hash.sha256(0, filesize) == "7b21cf9278b40b0c40fef39bd131ea7c9af574b7abd2db06e320f7cb340de234"
}

rule MalwareBazaar_unknown_005_5d1b591d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d1b591dde5009258da930fa362509f752557e3f215759d53e7d18052b0ef844"
    family = "unknown"
    file_name = "beacon_linux_amd64_p_410a3e2425be46-09e1da2afa1216ecc55648ec8e122d2a"
    file_type = "elf"
    first_seen = "2026-12-09 11:21:00"
  condition:
    hash.sha256(0, filesize) == "5d1b591dde5009258da930fa362509f752557e3f215759d53e7d18052b0ef844"
}

rule MalwareBazaar_unknown_006_d4d4494d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d"
    family = "unknown"
    file_name = "d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d"
    file_type = "sh"
    first_seen = "2026-12-09 11:20:17"
  condition:
    hash.sha256(0, filesize) == "d4d4494dc86c3787abbd8a671ac4b449faba9a38b44a486335d974c0d059ca9d"
}

rule MalwareBazaar_unknown_007_1c6498f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c6498f081ff7a5ef0e851d2c106668aef53e1384b8d0c52fa667e53a5664c33"
    family = "unknown"
    file_name = "2026-10-26_805b9e4ae74c903787416800999b8418_dosia_glassworm_poet-rat_qnapcrypt"
    file_type = "elf"
    first_seen = "2026-12-09 11:20:15"
  condition:
    hash.sha256(0, filesize) == "1c6498f081ff7a5ef0e851d2c106668aef53e1384b8d0c52fa667e53a5664c33"
}

rule MalwareBazaar_Mirai_008_d8f03d7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8f03d7d23df246e5ca866a1e65020815123374552839eda5f8a88f604d92a5c"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-09 11:19:03"
  condition:
    hash.sha256(0, filesize) == "d8f03d7d23df246e5ca866a1e65020815123374552839eda5f8a88f604d92a5c"
}

rule MalwareBazaar_VisionBot_009_7f9e9cee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f9e9cee95054785086be6335247aa7181f0a294ebde7882b9b17d487db73a35"
    family = "VisionBot"
    file_name = "l7"
    file_type = "elf"
    first_seen = "2026-12-09 11:15:04"
  condition:
    hash.sha256(0, filesize) == "7f9e9cee95054785086be6335247aa7181f0a294ebde7882b9b17d487db73a35"
}

rule MalwareBazaar_unknown_010_92eba0ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92eba0ab1e257570d745bc5bbc0bbff3b23c617e02f4bf6a60459cf9593465ca"
    family = "unknown"
    file_name = "92eba0ab1e257570.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:07:02"
  condition:
    hash.sha256(0, filesize) == "92eba0ab1e257570d745bc5bbc0bbff3b23c617e02f4bf6a60459cf9593465ca"
}

rule MalwareBazaar_unknown_011_95165494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9516549410a34c9ebc068f2e625d96a65a0c3a8f943ce4497c8ff6a22f9e41b5"
    family = "unknown"
    file_name = "9516549410a34c9e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:54"
  condition:
    hash.sha256(0, filesize) == "9516549410a34c9ebc068f2e625d96a65a0c3a8f943ce4497c8ff6a22f9e41b5"
}

rule MalwareBazaar_unknown_012_b1efbc09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1efbc09906a1509b9d4b1bfa484301a7f2c9ef792b8297fc564cae2252ec130"
    family = "unknown"
    file_name = "b1efbc09906a1509.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:43"
  condition:
    hash.sha256(0, filesize) == "b1efbc09906a1509b9d4b1bfa484301a7f2c9ef792b8297fc564cae2252ec130"
}

rule MalwareBazaar_unknown_013_92501aa8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92501aa801804f1e8283d4e291bc3bf146884b2cc1c944e34fadbdd67db5782d"
    family = "unknown"
    file_name = "92501aa801804f1e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:37"
  condition:
    hash.sha256(0, filesize) == "92501aa801804f1e8283d4e291bc3bf146884b2cc1c944e34fadbdd67db5782d"
}

rule MalwareBazaar_unknown_014_9ceb8225
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9ceb8225ef67f93a50d6d31bc2ff25d04b4d9e8886a6f2d50178f0ed56f32903"
    family = "unknown"
    file_name = "9ceb8225ef67f93a.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:30"
  condition:
    hash.sha256(0, filesize) == "9ceb8225ef67f93a50d6d31bc2ff25d04b4d9e8886a6f2d50178f0ed56f32903"
}

rule MalwareBazaar_unknown_015_dcbe27a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dcbe27a24cf3e5a3218cda6b11e9f47d6fe53cd5cf23c5abe01db3847e6ed83b"
    family = "unknown"
    file_name = "dcbe27a24cf3e5a3.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:23"
  condition:
    hash.sha256(0, filesize) == "dcbe27a24cf3e5a3218cda6b11e9f47d6fe53cd5cf23c5abe01db3847e6ed83b"
}

rule MalwareBazaar_unknown_016_32d3e85e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32d3e85ec9ab3fde391bccabcd1086150656c1845fc41084073924febef3d21b"
    family = "unknown"
    file_name = "32d3e85ec9ab3fde.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:13"
  condition:
    hash.sha256(0, filesize) == "32d3e85ec9ab3fde391bccabcd1086150656c1845fc41084073924febef3d21b"
}

rule MalwareBazaar_unknown_017_b2cd41cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b2cd41cbc894edbec76463b46210552b741c69f24eede49e802f05edc28e9824"
    family = "unknown"
    file_name = "b2cd41cbc894edbe.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:06:03"
  condition:
    hash.sha256(0, filesize) == "b2cd41cbc894edbec76463b46210552b741c69f24eede49e802f05edc28e9824"
}

rule MalwareBazaar_unknown_018_fd9cbaf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd9cbaf75983bffedaf20a39d17dd3af27b0333059ff71f49b9f3b89ae5d16bc"
    family = "unknown"
    file_name = "fd9cbaf75983bffe.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:56"
  condition:
    hash.sha256(0, filesize) == "fd9cbaf75983bffedaf20a39d17dd3af27b0333059ff71f49b9f3b89ae5d16bc"
}

rule MalwareBazaar_unknown_019_01e7e1a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "01e7e1a6a72db29443c8924f892abab87897e22f406cd77562b667d072ae0829"
    family = "unknown"
    file_name = "a28d8176b24dec89.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:05:55"
  condition:
    hash.sha256(0, filesize) == "01e7e1a6a72db29443c8924f892abab87897e22f406cd77562b667d072ae0829"
}

rule MalwareBazaar_unknown_020_2a139227
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a139227e708de495ad554704aefa132a061530c223f04b09428cdf530c9b6f5"
    family = "unknown"
    file_name = "2a139227e708de49.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:48"
  condition:
    hash.sha256(0, filesize) == "2a139227e708de495ad554704aefa132a061530c223f04b09428cdf530c9b6f5"
}

rule MalwareBazaar_unknown_021_d6fbaa7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d6fbaa7e2115180bcccd88769abbe17a5011c7e4129b4ad126b533ae0f5797c2"
    family = "unknown"
    file_name = "d6fbaa7e2115180b.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:41"
  condition:
    hash.sha256(0, filesize) == "d6fbaa7e2115180bcccd88769abbe17a5011c7e4129b4ad126b533ae0f5797c2"
}

rule MalwareBazaar_unknown_022_339a99f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "339a99f28e6c990c1a1e6039bccce48b2f89e3e4e6556825e5fef00e9adc73b5"
    family = "unknown"
    file_name = "339a99f28e6c990c.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:34"
  condition:
    hash.sha256(0, filesize) == "339a99f28e6c990c1a1e6039bccce48b2f89e3e4e6556825e5fef00e9adc73b5"
}

rule MalwareBazaar_unknown_023_c0edf827
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0edf8274650412db558dfea1c9389ecffcf773565e473bc01b86835a5ae9b50"
    family = "unknown"
    file_name = "c0edf8274650412d.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:27"
  condition:
    hash.sha256(0, filesize) == "c0edf8274650412db558dfea1c9389ecffcf773565e473bc01b86835a5ae9b50"
}

rule MalwareBazaar_unknown_024_ddf5ea68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ddf5ea68e82313e39db916f5fcfbc1002419a3490ab85c5e868e70be36f92176"
    family = "unknown"
    file_name = "ddf5ea68e82313e3.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:05:21"
  condition:
    hash.sha256(0, filesize) == "ddf5ea68e82313e39db916f5fcfbc1002419a3490ab85c5e868e70be36f92176"
}

rule MalwareBazaar_unknown_025_e87269c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e87269c1bb9db9777d7252b70c31b56f6fc5b5339cb9d1e2fe76add95dd36939"
    family = "unknown"
    file_name = "e87269c1bb9db977.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:05:13"
  condition:
    hash.sha256(0, filesize) == "e87269c1bb9db9777d7252b70c31b56f6fc5b5339cb9d1e2fe76add95dd36939"
}

rule MalwareBazaar_unknown_026_200e3146
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "200e3146708d883705109f05ca479ed880100ce79638273252edd0f6d400efd6"
    family = "unknown"
    file_name = "200e3146708d8837.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:05:07"
  condition:
    hash.sha256(0, filesize) == "200e3146708d883705109f05ca479ed880100ce79638273252edd0f6d400efd6"
}

rule MalwareBazaar_unknown_027_32691b45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32691b457846c4e557db89918eb3f6cbf9ffc1970ae4878ce4b985de71ec5718"
    family = "unknown"
    file_name = "32691b457846c4e5.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:05:00"
  condition:
    hash.sha256(0, filesize) == "32691b457846c4e557db89918eb3f6cbf9ffc1970ae4878ce4b985de71ec5718"
}

rule MalwareBazaar_unknown_028_3b91a496
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b91a496cc16c3a7c8d24f37101999ed3b9aadfa07a233cac1ad64105c08634f"
    family = "unknown"
    file_name = "3b91a496cc16c3a7.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:54"
  condition:
    hash.sha256(0, filesize) == "3b91a496cc16c3a7c8d24f37101999ed3b9aadfa07a233cac1ad64105c08634f"
}

rule MalwareBazaar_unknown_029_7f8e23a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f8e23a336cf4c67474cd1427b1f7d202cbbfe7caeca3a08b0a6fbd73390075a"
    family = "unknown"
    file_name = "7f8e23a336cf4c67.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:47"
  condition:
    hash.sha256(0, filesize) == "7f8e23a336cf4c67474cd1427b1f7d202cbbfe7caeca3a08b0a6fbd73390075a"
}

rule MalwareBazaar_unknown_030_6c403c32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c403c32e8f8b6f8406522c582bcf1687f6003011bbe2abff84a52e9f076f634"
    family = "unknown"
    file_name = "6c403c32e8f8b6f8.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:40"
  condition:
    hash.sha256(0, filesize) == "6c403c32e8f8b6f8406522c582bcf1687f6003011bbe2abff84a52e9f076f634"
}

rule MalwareBazaar_unknown_031_09eae5bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09eae5bbecaaa2ad35eb0481c431223cb0e80c5add5f381ffd8fb69fcb55e4bb"
    family = "unknown"
    file_name = "09eae5bbecaaa2ad.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:34"
  condition:
    hash.sha256(0, filesize) == "09eae5bbecaaa2ad35eb0481c431223cb0e80c5add5f381ffd8fb69fcb55e4bb"
}

rule MalwareBazaar_unknown_032_6b66ca44
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b66ca4400d0e9d2ae20506f1f0bb808117bfb139543f71adff6beaf562edb5f"
    family = "unknown"
    file_name = "6b66ca4400d0e9d2.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:28"
  condition:
    hash.sha256(0, filesize) == "6b66ca4400d0e9d2ae20506f1f0bb808117bfb139543f71adff6beaf562edb5f"
}

rule MalwareBazaar_unknown_033_5b048629
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b048629afe29861bbcc53c61c2595d63604a59ae3237acd49ae0082db95581d"
    family = "unknown"
    file_name = "5b048629afe29861.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:21"
  condition:
    hash.sha256(0, filesize) == "5b048629afe29861bbcc53c61c2595d63604a59ae3237acd49ae0082db95581d"
}

rule MalwareBazaar_unknown_034_4ca05248
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ca052488940d97ed02209a4eda4aa0b97d289c13c31c68607b5c8ff232b0e7f"
    family = "unknown"
    file_name = "4ca052488940d97e.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:14"
  condition:
    hash.sha256(0, filesize) == "4ca052488940d97ed02209a4eda4aa0b97d289c13c31c68607b5c8ff232b0e7f"
}

rule MalwareBazaar_unknown_035_36f99bab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "36f99bab3d2779219e4666b0bf322c8258094848f6869d99f57a988a1e021d99"
    family = "unknown"
    file_name = "36f99bab3d277921.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:08"
  condition:
    hash.sha256(0, filesize) == "36f99bab3d2779219e4666b0bf322c8258094848f6869d99f57a988a1e021d99"
}

rule MalwareBazaar_unknown_036_d4ba282b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4ba282b5a09a166919f1134370f863dc7e8701615724b6c706ffb204d515c89"
    family = "unknown"
    file_name = "d4ba282b5a09a166.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:04:01"
  condition:
    hash.sha256(0, filesize) == "d4ba282b5a09a166919f1134370f863dc7e8701615724b6c706ffb204d515c89"
}

rule MalwareBazaar_unknown_037_06816db9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "06816db99318e0922e1836bcba6865f7db2b5537ce3e58fdb91850bd3b8a6854"
    family = "unknown"
    file_name = "06816db99318e092.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:55"
  condition:
    hash.sha256(0, filesize) == "06816db99318e0922e1836bcba6865f7db2b5537ce3e58fdb91850bd3b8a6854"
}

rule MalwareBazaar_unknown_038_f8245cbf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8245cbfe66baca04c9939592260544002c5c449f6e6530ea3369ed386f18611"
    family = "unknown"
    file_name = "f8245cbfe66baca0.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:49"
  condition:
    hash.sha256(0, filesize) == "f8245cbfe66baca04c9939592260544002c5c449f6e6530ea3369ed386f18611"
}

rule MalwareBazaar_unknown_039_dd906c31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd906c31715d63a2ea16b78515373e07bb628c775f0366b4fe63cacfff018211"
    family = "unknown"
    file_name = "dd906c31715d63a2.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:42"
  condition:
    hash.sha256(0, filesize) == "dd906c31715d63a2ea16b78515373e07bb628c775f0366b4fe63cacfff018211"
}

rule MalwareBazaar_unknown_040_da683003
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da683003049c3f2021ac834e3c55381d23b9c9f9589cc69670628c0b6ee3ca19"
    family = "unknown"
    file_name = "da683003049c3f20.macho"
    file_type = "macho"
    first_seen = "2026-12-09 11:03:36"
  condition:
    hash.sha256(0, filesize) == "da683003049c3f2021ac834e3c55381d23b9c9f9589cc69670628c0b6ee3ca19"
}

rule MalwareBazaar_ValleyRAT_041_81418be9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81418be9d77e7153711b63e6541a8e7136778cd4a5a8b89de6a03651c21a3e79"
    family = "ValleyRAT"
    file_name = "81418be9d77e7153.dll"
    file_type = "dll"
    first_seen = "2026-12-09 11:03:29"
  condition:
    hash.sha256(0, filesize) == "81418be9d77e7153711b63e6541a8e7136778cd4a5a8b89de6a03651c21a3e79"
}

rule MalwareBazaar_QuasarRAT_042_faf1aa09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "faf1aa094127ccf6c12e0b62f5dd42c82c2d1aa582b5681a24286d58c9774678"
    family = "QuasarRAT"
    file_name = "faf1aa094127ccf6.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:03:25"
  condition:
    hash.sha256(0, filesize) == "faf1aa094127ccf6c12e0b62f5dd42c82c2d1aa582b5681a24286d58c9774678"
}

rule MalwareBazaar_unknown_043_a28d8176
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a28d8176b24dec891970cf4146f6b6f5283a56188519c0c3e1376a2fc6067399"
    family = "unknown"
    file_name = "a28d8176b24dec89.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:03:19"
  condition:
    hash.sha256(0, filesize) == "a28d8176b24dec891970cf4146f6b6f5283a56188519c0c3e1376a2fc6067399"
}

rule MalwareBazaar_DCRat_044_64591acd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "64591acd1630d6145609c92fdd030aaef789fbb8f28e7a4b78fc51cd191536e5"
    family = "DCRat"
    file_name = "64591acd1630d614.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:03:15"
  condition:
    hash.sha256(0, filesize) == "64591acd1630d6145609c92fdd030aaef789fbb8f28e7a4b78fc51cd191536e5"
}

rule MalwareBazaar_unknown_045_f282ab6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f282ab6b5b21cc64620d1579b99f81acdba8131d08f83e9fc62194da75f441c7"
    family = "unknown"
    file_name = "f282ab6b5b21cc64.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:03:09"
  condition:
    hash.sha256(0, filesize) == "f282ab6b5b21cc64620d1579b99f81acdba8131d08f83e9fc62194da75f441c7"
}

rule MalwareBazaar_unknown_046_ed0d34c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed0d34c0d8a5d0296580c9c4e18644b12d91c7739ea57a1408eb3cd944bbda83"
    family = "unknown"
    file_name = "ed0d34c0d8a5d029.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:03:02"
  condition:
    hash.sha256(0, filesize) == "ed0d34c0d8a5d0296580c9c4e18644b12d91c7739ea57a1408eb3cd944bbda83"
}

rule MalwareBazaar_unknown_047_cb96974b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb96974bec3d368b16d0200b07ebee2f4d523b2d4b7ca16839581d866671b5c2"
    family = "unknown"
    file_name = "cb96974bec3d368b.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:55"
  condition:
    hash.sha256(0, filesize) == "cb96974bec3d368b16d0200b07ebee2f4d523b2d4b7ca16839581d866671b5c2"
}

rule MalwareBazaar_unknown_048_c90928ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c90928ffd49196c9d9a98cffd13f171ef3a94c63a6f5dd2be8c9a75c5062d45c"
    family = "unknown"
    file_name = "c90928ffd49196c9.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:51"
  condition:
    hash.sha256(0, filesize) == "c90928ffd49196c9d9a98cffd13f171ef3a94c63a6f5dd2be8c9a75c5062d45c"
}

rule MalwareBazaar_unknown_049_c84da8e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c84da8e73e8bb36cff8f7a387b900c566c1adb79c346add32c8df7bcc69c1f2d"
    family = "unknown"
    file_name = "c84da8e73e8bb36c.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:45"
  condition:
    hash.sha256(0, filesize) == "c84da8e73e8bb36cff8f7a387b900c566c1adb79c346add32c8df7bcc69c1f2d"
}

rule MalwareBazaar_unknown_050_c2854f02
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c2854f02295a56ddb46664d7329b312ec17becae3a0c855a11587109789edb77"
    family = "unknown"
    file_name = "c2854f02295a56dd.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:37"
  condition:
    hash.sha256(0, filesize) == "c2854f02295a56ddb46664d7329b312ec17becae3a0c855a11587109789edb77"
}

rule MalwareBazaar_unknown_051_ba9fd355
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba9fd355262f4ec1912061679e2913d5ecbe024fc3e7d4a8e5cfb225435b267e"
    family = "unknown"
    file_name = "ba9fd355262f4ec1.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:30"
  condition:
    hash.sha256(0, filesize) == "ba9fd355262f4ec1912061679e2913d5ecbe024fc3e7d4a8e5cfb225435b267e"
}

rule MalwareBazaar_unknown_052_b4d91b68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4d91b687f4a4d5e3cff37e02d8d5ef85035e7b2650ce61dd3dd7dd4e4f3057b"
    family = "unknown"
    file_name = "b4d91b687f4a4d5e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:23"
  condition:
    hash.sha256(0, filesize) == "b4d91b687f4a4d5e3cff37e02d8d5ef85035e7b2650ce61dd3dd7dd4e4f3057b"
}

rule MalwareBazaar_unknown_053_b1b308bd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1b308bd48774d13e4c83859ebe62b280d6f2397f55672f8dbc54856b42924bb"
    family = "unknown"
    file_name = "b1b308bd48774d13.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:15"
  condition:
    hash.sha256(0, filesize) == "b1b308bd48774d13e4c83859ebe62b280d6f2397f55672f8dbc54856b42924bb"
}

rule MalwareBazaar_unknown_054_a5827e34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a5827e34fef0301cf0b5b3486ca9e9ff53cb6e0e61a4e003a0e3205f564c1526"
    family = "unknown"
    file_name = "a5827e34fef0301c.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:06"
  condition:
    hash.sha256(0, filesize) == "a5827e34fef0301cf0b5b3486ca9e9ff53cb6e0e61a4e003a0e3205f564c1526"
}

rule MalwareBazaar_unknown_055_97306ec5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "97306ec58a7b28fa4933324853c5def9cf97536f848d4320d946cd8d24e39da0"
    family = "unknown"
    file_name = "97306ec58a7b28fa.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:02:02"
  condition:
    hash.sha256(0, filesize) == "97306ec58a7b28fa4933324853c5def9cf97536f848d4320d946cd8d24e39da0"
}

rule MalwareBazaar_unknown_056_803755e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "803755e9858921b7c061bee0c1be2ee6058ca537fe9761e6b59aafc9b3dd23e3"
    family = "unknown"
    file_name = "803755e9858921b7.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:54"
  condition:
    hash.sha256(0, filesize) == "803755e9858921b7c061bee0c1be2ee6058ca537fe9761e6b59aafc9b3dd23e3"
}

rule MalwareBazaar_unknown_057_7d40c0f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d40c0f32e758381dead56f9e353859f6bf01e88977c0028c8505f639ffb84f1"
    family = "unknown"
    file_name = "7d40c0f32e758381.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:46"
  condition:
    hash.sha256(0, filesize) == "7d40c0f32e758381dead56f9e353859f6bf01e88977c0028c8505f639ffb84f1"
}

rule MalwareBazaar_unknown_058_7bcc91eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7bcc91eb22fcfc6522890ef3b749d6f88311d16e1d5c8c258e67756cd79269f6"
    family = "unknown"
    file_name = "7bcc91eb22fcfc65.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:39"
  condition:
    hash.sha256(0, filesize) == "7bcc91eb22fcfc6522890ef3b749d6f88311d16e1d5c8c258e67756cd79269f6"
}

rule MalwareBazaar_unknown_059_7b1c952c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7b1c952cf3cad98e0531684861863e55e19ed6d6e9ec3eef7ad90ad2da8dba56"
    family = "unknown"
    file_name = "7b1c952cf3cad98e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:32"
  condition:
    hash.sha256(0, filesize) == "7b1c952cf3cad98e0531684861863e55e19ed6d6e9ec3eef7ad90ad2da8dba56"
}

rule MalwareBazaar_unknown_060_5d74705e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d74705e91c242887e96c6fec8e189841570591d78211d7254bec32d70c476cf"
    family = "unknown"
    file_name = "5d74705e91c24288.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:24"
  condition:
    hash.sha256(0, filesize) == "5d74705e91c242887e96c6fec8e189841570591d78211d7254bec32d70c476cf"
}

rule MalwareBazaar_unknown_061_57ef8646
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57ef8646d0e031297f23efe32c3baf450852adb211a667d389b21c485cdada64"
    family = "unknown"
    file_name = "57ef8646d0e03129.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:18"
  condition:
    hash.sha256(0, filesize) == "57ef8646d0e031297f23efe32c3baf450852adb211a667d389b21c485cdada64"
}

rule MalwareBazaar_unknown_062_49e94f45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "49e94f45d76167630284c02d66b188e860780c32af060014d6487aa96ae35044"
    family = "unknown"
    file_name = "49e94f45d7616763.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:10"
  condition:
    hash.sha256(0, filesize) == "49e94f45d76167630284c02d66b188e860780c32af060014d6487aa96ae35044"
}

rule MalwareBazaar_unknown_063_4734c3a8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4734c3a8ac06d6e6207b52e298492e22f77f7b13c8bd36d9142b23bcab44890f"
    family = "unknown"
    file_name = "4734c3a8ac06d6e6.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:01:06"
  condition:
    hash.sha256(0, filesize) == "4734c3a8ac06d6e6207b52e298492e22f77f7b13c8bd36d9142b23bcab44890f"
}

rule MalwareBazaar_unknown_064_43cad70c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43cad70c22fcb10e565ca6960ac2fff2d50bbbb1f8f6ef76a7b115e18d27b8c3"
    family = "unknown"
    file_name = "43cad70c22fcb10e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:57"
  condition:
    hash.sha256(0, filesize) == "43cad70c22fcb10e565ca6960ac2fff2d50bbbb1f8f6ef76a7b115e18d27b8c3"
}

rule MalwareBazaar_unknown_065_1d269d60
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d269d603a0d55da0de56c3aa861002a7b76ed605ed861991316e0bc10f216c7"
    family = "unknown"
    file_name = "1d269d603a0d55da.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:46"
  condition:
    hash.sha256(0, filesize) == "1d269d603a0d55da0de56c3aa861002a7b76ed605ed861991316e0bc10f216c7"
}

rule MalwareBazaar_unknown_066_165eafcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "165eafcfb5803331dfb052ccce1ad03c7510093674d89a337db98cdfe831d9a3"
    family = "unknown"
    file_name = "165eafcfb5803331.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:38"
  condition:
    hash.sha256(0, filesize) == "165eafcfb5803331dfb052ccce1ad03c7510093674d89a337db98cdfe831d9a3"
}

rule MalwareBazaar_unknown_067_15e88f53
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "15e88f539a9179af8437eb1b73dd1d01706ec8421336014952d5c17a04853d07"
    family = "unknown"
    file_name = "15e88f539a9179af.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:28"
  condition:
    hash.sha256(0, filesize) == "15e88f539a9179af8437eb1b73dd1d01706ec8421336014952d5c17a04853d07"
}

rule MalwareBazaar_Vidar_068_e25bc211
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e25bc211184663fef135cbc23875723c567ec95a6724014381fc5505e9b54f63"
    family = "Vidar"
    file_name = "027d9d0c507fe863.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:00:20"
  condition:
    hash.sha256(0, filesize) == "e25bc211184663fef135cbc23875723c567ec95a6724014381fc5505e9b54f63"
}

rule MalwareBazaar_unknown_069_127776f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "127776f029dec66de56315239258f6068eb22a3357a515b1b8ad631c68b7ffc8"
    family = "unknown"
    file_name = "127776f029dec66d.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:16"
  condition:
    hash.sha256(0, filesize) == "127776f029dec66de56315239258f6068eb22a3357a515b1b8ad631c68b7ffc8"
}

rule MalwareBazaar_Vidar_070_fdea7143
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fdea7143cbdaf893f7a5438a812f683dfc58537d414658a7582cf7648b740d8d"
    family = "Vidar"
    file_name = "c5e0006a97e3ae77.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:00:09"
  condition:
    hash.sha256(0, filesize) == "fdea7143cbdaf893f7a5438a812f683dfc58537d414658a7582cf7648b740d8d"
}

rule MalwareBazaar_unknown_071_11ee626b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722"
    family = "unknown"
    file_name = "11ee626b027c45bb.apk"
    file_type = "apk"
    first_seen = "2026-12-09 11:00:08"
  condition:
    hash.sha256(0, filesize) == "11ee626b027c45bb07486d45c36b68aa6714c0af8cca67eedf381fb30ffc1722"
}

rule MalwareBazaar_Vidar_072_c90cf70a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c90cf70afd87826fd1072739558d2e36fd16ddad50a030152bb12def98bf56a1"
    family = "Vidar"
    file_name = "cdd18c509ea00509.exe"
    file_type = "exe"
    first_seen = "2026-12-09 11:00:00"
  condition:
    hash.sha256(0, filesize) == "c90cf70afd87826fd1072739558d2e36fd16ddad50a030152bb12def98bf56a1"
}

rule MalwareBazaar_unknown_073_02e4184a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02e4184a233b001eff96a47ebc59259d78f3730ff80d7b131fbe06d21123b3bd"
    family = "unknown"
    file_name = "02e4184a233b001e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:59"
  condition:
    hash.sha256(0, filesize) == "02e4184a233b001eff96a47ebc59259d78f3730ff80d7b131fbe06d21123b3bd"
}

rule MalwareBazaar_unknown_074_e11d45a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e11d45a034c55c30cc48b6f4cd3e5aa86a24b76adbcf3fb29d50212e28c34312"
    family = "unknown"
    file_name = "e11d45a034c55c30.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:53"
  condition:
    hash.sha256(0, filesize) == "e11d45a034c55c30cc48b6f4cd3e5aa86a24b76adbcf3fb29d50212e28c34312"
}

rule MalwareBazaar_unknown_075_dec72ea8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dec72ea8084dea9b7aef32b43a7ced2681ba1bf8e2c3d749a3928c5c728be451"
    family = "unknown"
    file_name = "dec72ea8084dea9b.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:42"
  condition:
    hash.sha256(0, filesize) == "dec72ea8084dea9b7aef32b43a7ced2681ba1bf8e2c3d749a3928c5c728be451"
}

rule MalwareBazaar_unknown_076_e6a64033
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6a6403320ff39812344e28f18f357161ab6885a6df5a4987f34ee3b408c89aa"
    family = "unknown"
    file_name = "e6a6403320ff3981.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:34"
  condition:
    hash.sha256(0, filesize) == "e6a6403320ff39812344e28f18f357161ab6885a6df5a4987f34ee3b408c89aa"
}

rule MalwareBazaar_unknown_077_d878d9e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d878d9e9042d45e62ff846bc027afe67e817046ee89737912fe531931773f3eb"
    family = "unknown"
    file_name = "d878d9e9042d45e6.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:26"
  condition:
    hash.sha256(0, filesize) == "d878d9e9042d45e62ff846bc027afe67e817046ee89737912fe531931773f3eb"
}

rule MalwareBazaar_unknown_078_e4902048
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e490204809042969d276d37ba1549783b22e2050c8a5431f8703a318f9334263"
    family = "unknown"
    file_name = "e490204809042969.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:21"
  condition:
    hash.sha256(0, filesize) == "e490204809042969d276d37ba1549783b22e2050c8a5431f8703a318f9334263"
}

rule MalwareBazaar_unknown_079_af085811
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af085811a6c8d7af09c8035f7d290f660f865580d32aaead516ad17d2fd2bb8b"
    family = "unknown"
    file_name = "af085811a6c8d7af.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:59:09"
  condition:
    hash.sha256(0, filesize) == "af085811a6c8d7af09c8035f7d290f660f865580d32aaead516ad17d2fd2bb8b"
}

rule MalwareBazaar_Stealc_080_aaf4c76e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aaf4c76e48054cd5cd584b3a05acb65d70c47917c3cb3e3224c5c78dc9a5e463"
    family = "Stealc"
    file_name = "aaf4c76e48054cd5.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:59"
  condition:
    hash.sha256(0, filesize) == "aaf4c76e48054cd5cd584b3a05acb65d70c47917c3cb3e3224c5c78dc9a5e463"
}

rule MalwareBazaar_SalatStealer_081_98d4fe8b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98d4fe8b5a4b41651b22f8f53ae4c019cd38a56fcb0cfca655597f03830c6284"
    family = "SalatStealer"
    file_name = "4b0101e392d0d2cc.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:57"
  condition:
    hash.sha256(0, filesize) == "98d4fe8b5a4b41651b22f8f53ae4c019cd38a56fcb0cfca655597f03830c6284"
}

rule MalwareBazaar_njrat_082_d722015d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d722015dcef7d2865e94a180b99fbc57e22931d771fa97c8d336e667bc027008"
    family = "njrat"
    file_name = "d722015dcef7d286.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:54"
  condition:
    hash.sha256(0, filesize) == "d722015dcef7d2865e94a180b99fbc57e22931d771fa97c8d336e667bc027008"
}

rule MalwareBazaar_Vidar_083_027d9d0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "027d9d0c507fe8636c578040cd4c9f8fc7d89112ebe3c25e46753ec2c1880225"
    family = "Vidar"
    file_name = "027d9d0c507fe863.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:50"
  condition:
    hash.sha256(0, filesize) == "027d9d0c507fe8636c578040cd4c9f8fc7d89112ebe3c25e46753ec2c1880225"
}

rule MalwareBazaar_Vidar_084_c5e0006a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5e0006a97e3ae77b234e714184f8383e8b7716fd788a22bdda2d78eb35bd2db"
    family = "Vidar"
    file_name = "c5e0006a97e3ae77.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:45"
  condition:
    hash.sha256(0, filesize) == "c5e0006a97e3ae77b234e714184f8383e8b7716fd788a22bdda2d78eb35bd2db"
}

rule MalwareBazaar_Vidar_085_cdd18c50
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdd18c509ea005092dcdae0de28e8653e16e9a7afef4d141578d586116d4269d"
    family = "Vidar"
    file_name = "cdd18c509ea00509.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:41"
  condition:
    hash.sha256(0, filesize) == "cdd18c509ea005092dcdae0de28e8653e16e9a7afef4d141578d586116d4269d"
}

rule MalwareBazaar_Stealc_086_a0210781
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a021078106f888a5c7d61895775a992f338361ea01bd143e192d3c6627c2fd8a"
    family = "Stealc"
    file_name = "a021078106f888a5.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:37"
  condition:
    hash.sha256(0, filesize) == "a021078106f888a5c7d61895775a992f338361ea01bd143e192d3c6627c2fd8a"
}

rule MalwareBazaar_njrat_087_5b1fe626
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b1fe626ffb6941e940222b6c3bcf5e32b553c00b399c71c53688f2bf7561936"
    family = "njrat"
    file_name = "5b1fe626ffb6941e.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:32"
  condition:
    hash.sha256(0, filesize) == "5b1fe626ffb6941e940222b6c3bcf5e32b553c00b399c71c53688f2bf7561936"
}

rule MalwareBazaar_njrat_088_47fe7c06
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47fe7c0696700c15908c042d9e1b94dc892855d04e3682a9abb09c7312140d0f"
    family = "njrat"
    file_name = "47fe7c0696700c15.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:27"
  condition:
    hash.sha256(0, filesize) == "47fe7c0696700c15908c042d9e1b94dc892855d04e3682a9abb09c7312140d0f"
}

rule MalwareBazaar_QuasarRAT_089_c618fe64
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c618fe64a19bb6010f30effa2f66daefcce4e7e1ae80b0553f48244aa6bbd8da"
    family = "QuasarRAT"
    file_name = "c618fe64a19bb601.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:22"
  condition:
    hash.sha256(0, filesize) == "c618fe64a19bb6010f30effa2f66daefcce4e7e1ae80b0553f48244aa6bbd8da"
}

rule MalwareBazaar_njrat_090_f7cee0d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f7cee0d15b31a18623b4fbabfc79a1238199d1fc5fc0b293137ca1f3ae9e5c2d"
    family = "njrat"
    file_name = "f7cee0d15b31a186.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:17"
  condition:
    hash.sha256(0, filesize) == "f7cee0d15b31a18623b4fbabfc79a1238199d1fc5fc0b293137ca1f3ae9e5c2d"
}

rule MalwareBazaar_unknown_091_0336ec3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0336ec3d1d32fa9e69fe087d19a5a2bd2601cdfc774063d50e2bdd9e316bea38"
    family = "unknown"
    file_name = "0336ec3d1d32fa9e.apk"
    file_type = "apk"
    first_seen = "2026-12-09 10:58:13"
  condition:
    hash.sha256(0, filesize) == "0336ec3d1d32fa9e69fe087d19a5a2bd2601cdfc774063d50e2bdd9e316bea38"
}

rule MalwareBazaar_SalatStealer_092_29d5d6f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29d5d6f435dfcd58b87cdfe6621f8f0db37e5bd08cf316d68c0c3f7fadbba89b"
    family = "SalatStealer"
    file_name = "29ab0b08cec42ba2.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:13"
  condition:
    hash.sha256(0, filesize) == "29d5d6f435dfcd58b87cdfe6621f8f0db37e5bd08cf316d68c0c3f7fadbba89b"
}

rule MalwareBazaar_Stealc_093_b275c913
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b275c9131f27799b3289cf2fb01216c9aafa18f62a08c08f30520d6113fc8610"
    family = "Stealc"
    file_name = "b275c9131f27799b.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:07"
  condition:
    hash.sha256(0, filesize) == "b275c9131f27799b3289cf2fb01216c9aafa18f62a08c08f30520d6113fc8610"
}

rule MalwareBazaar_njrat_094_6da2b285
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6da2b285731411144a2137604f5c28faf3d6eea5f92a2981434802468eaab8cd"
    family = "njrat"
    file_name = "6da2b28573141114.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:58:02"
  condition:
    hash.sha256(0, filesize) == "6da2b285731411144a2137604f5c28faf3d6eea5f92a2981434802468eaab8cd"
}

rule MalwareBazaar_QuasarRAT_095_6c19dd42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c19dd42ee08ca3c027eb7e13476e16cdef1f458e2046463402822c22052d673"
    family = "QuasarRAT"
    file_name = "6c19dd42ee08ca3c.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:57"
  condition:
    hash.sha256(0, filesize) == "6c19dd42ee08ca3c027eb7e13476e16cdef1f458e2046463402822c22052d673"
}

rule MalwareBazaar_DCRat_096_4cbeab77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4cbeab7779bb8da0f804a4942e5eb30b2625530a0378f1a1786de8399be7105c"
    family = "DCRat"
    file_name = "4cbeab7779bb8da0.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:50"
  condition:
    hash.sha256(0, filesize) == "4cbeab7779bb8da0f804a4942e5eb30b2625530a0378f1a1786de8399be7105c"
}

rule MalwareBazaar_DCRat_097_5e06ba39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e06ba39a796f583b654181e1bf1029e9dfd6edd4692e2617f29d7d1b46f2134"
    family = "DCRat"
    file_name = "5e06ba39a796f583.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:45"
  condition:
    hash.sha256(0, filesize) == "5e06ba39a796f583b654181e1bf1029e9dfd6edd4692e2617f29d7d1b46f2134"
}

rule MalwareBazaar_AgentTesla_098_104f902f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "104f902f7e9235da881a81101670a871552cd62030f27cf9e51d3ada9d61ec75"
    family = "AgentTesla"
    file_name = "104f902f7e9235da.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:39"
  condition:
    hash.sha256(0, filesize) == "104f902f7e9235da881a81101670a871552cd62030f27cf9e51d3ada9d61ec75"
}

rule MalwareBazaar_SalatStealer_099_4b0101e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b0101e392d0d2ccd4ebbf947f0e1e578515b343c3d6f776717c467428556823"
    family = "SalatStealer"
    file_name = "4b0101e392d0d2cc.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:30"
  condition:
    hash.sha256(0, filesize) == "4b0101e392d0d2ccd4ebbf947f0e1e578515b343c3d6f776717c467428556823"
}

rule MalwareBazaar_njrat_100_f9b9dd76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9b9dd7699d55ab0bd3a6ea4528f7f83b3f47857dc00153f0a388bd3dcee09e1"
    family = "njrat"
    file_name = "f9b9dd7699d55ab0.exe"
    file_type = "exe"
    first_seen = "2026-12-09 10:57:23"
  condition:
    hash.sha256(0, filesize) == "f9b9dd7699d55ab0bd3a6ea4528f7f83b3f47857dc00153f0a388bd3dcee09e1"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
