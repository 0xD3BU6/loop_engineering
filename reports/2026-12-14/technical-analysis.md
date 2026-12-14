# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-14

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
| Unique family labels | 6 |
| Unique file types | 5 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 63 |
| unknown | 14 |
| VisionBot | 13 |
| Prometei | 7 |
| AgentTesla | 2 |
| SalatStealer | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 91 |
| sh | 4 |
| exe | 3 |
| cmd | 1 |
| js | 1 |

## Per-Sample Analysis

### Sample 1: `270cfd9a429cd574`

| Field | Value |
|---|---|
| SHA-256 | `270cfd9a429cd574a499ff64de6e814d3150c66a9ebdaa93914b7be9cc99d4c9` |
| Family label | `unknown` |
| File name | `hik.sh` |
| File type | `sh` |
| First seen | `2026-12-14 14:21:09` |
| Reporter | `NDA0E` |
| Tags | `loader, mirai, NFS, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `95e775067fc55d118e5373a971ce1341` |
| SHA-1 | `77a656666d56bdba2ca9feeab79d8a2959ce226b` |
| SHA-256 | `270cfd9a429cd574a499ff64de6e814d3150c66a9ebdaa93914b7be9cc99d4c9` |
| SHA3-384 | `776995d356733efc283e2d228ca45619ce5dce2ef0069ae8efd6b69a58e8e1b40329f38b047f947c43fc1096fa534dbc` |
| TLSH | `T19F610EC862E5E22F2F8C4C43EE24EBDA65E5872B94C5730787A8FB5D01E9347D55C490` |
| SSDEEP | `48:m66rsB7Bp7vgZgfFaJ1dpEh3f14QZDLGpEh3f14QZDPQVpdZZSFZ0/ZSFZ0DFpei:cILOWE1pEmpE2pppepo4a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_270cfd9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "270cfd9a429cd574a499ff64de6e814d3150c66a9ebdaa93914b7be9cc99d4c9"
    family = "unknown"
    file_name = "hik.sh"
    file_type = "sh"
    first_seen = "2026-12-14 14:21:09"
  condition:
    hash.sha256(0, filesize) == "270cfd9a429cd574a499ff64de6e814d3150c66a9ebdaa93914b7be9cc99d4c9"
}
```

### Sample 2: `cbe9a529fa88588b`

| Field | Value |
|---|---|
| SHA-256 | `cbe9a529fa88588b488c7844e0bb585cc88f85286f6440a53edd8f848e53eba9` |
| Family label | `unknown` |
| File name | `dvr.sh` |
| File type | `sh` |
| First seen | `2026-12-14 14:21:06` |
| Reporter | `NDA0E` |
| Tags | `loader, mirai, NFS, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2877a48031a82304399d500c9bc1935a` |
| SHA-1 | `59e86e9f993fad2cfa6c8b42d8721550d047f1a2` |
| SHA-256 | `cbe9a529fa88588b488c7844e0bb585cc88f85286f6440a53edd8f848e53eba9` |
| SHA3-384 | `8fdc5950503c82a09c3e96ef3e58ea59268d23330f55bbd9f5a4a3c168e3bbd3a01f9c873ad6d8343d406658b2916f24` |
| TLSH | `T129D09E5440CF1CE534D9D471667F862A11C4F37091861AAE586C366D41A56158626E4D` |
| SSDEEP | `3:TKH4vXxza7+QGQSGIKX1xG7TSGjtoogclQFIEavTza/D2TAwic5rAocO:hPda7+QGROxGPxN1vva/EP/5rABO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_cbe9a529
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbe9a529fa88588b488c7844e0bb585cc88f85286f6440a53edd8f848e53eba9"
    family = "unknown"
    file_name = "dvr.sh"
    file_type = "sh"
    first_seen = "2026-12-14 14:21:06"
  condition:
    hash.sha256(0, filesize) == "cbe9a529fa88588b488c7844e0bb585cc88f85286f6440a53edd8f848e53eba9"
}
```

### Sample 3: `bff138ea62141fe4`

| Field | Value |
|---|---|
| SHA-256 | `bff138ea62141fe40829f44fc2cae4acc4fc3e7498d64f4270ad8ea17661e014` |
| Family label | `Mirai` |
| File name | `armv7pp` |
| File type | `elf` |
| First seen | `2026-12-14 14:21:02` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai, NFS, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5de94988f59aec8e3839a0e7e5a2fd97` |
| SHA-1 | `fa8e859447117b96bb551c53a73a1dafcf547ee0` |
| SHA-256 | `bff138ea62141fe40829f44fc2cae4acc4fc3e7498d64f4270ad8ea17661e014` |
| SHA3-384 | `c6eac80d57e94bb906c5c54a2675ab692e0990c130e9c5fd340496bb2c86131d727f1d85e4d9a0094a4b4ed9caeaa9a6` |
| TLSH | `T104743A26FD819B91D1C526BFFF5E834933136BBCE2ED7102E9146F6537CA84A0E6A101` |
| SSDEEP | `6144:3f/Nt0d+lm2DVE7bjkd5CBjAdpDYs40DZGc2fpuaKYv3FldoU3OPClqqDm2r:3f/NGCE7bM5CBAdP4a2fpuatv3Fl+86X` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_003_bff138ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bff138ea62141fe40829f44fc2cae4acc4fc3e7498d64f4270ad8ea17661e014"
    family = "Mirai"
    file_name = "armv7pp"
    file_type = "elf"
    first_seen = "2026-12-14 14:21:02"
  condition:
    hash.sha256(0, filesize) == "bff138ea62141fe40829f44fc2cae4acc4fc3e7498d64f4270ad8ea17661e014"
}
```

### Sample 4: `99b69bf78159c5d9`

| Field | Value |
|---|---|
| SHA-256 | `99b69bf78159c5d9cf58a602b04790f40d1e19ef86481ccce5d062cad0c47073` |
| Family label | `Mirai` |
| File name | `armv5pp` |
| File type | `elf` |
| First seen | `2026-12-14 14:20:58` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai, NFS, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2b9e5816557c10f51eba2a9e915852bd` |
| SHA-1 | `46fbb9ecbc112fa514dc239667f92ce737f2a82b` |
| SHA-256 | `99b69bf78159c5d9cf58a602b04790f40d1e19ef86481ccce5d062cad0c47073` |
| SHA3-384 | `fcd344afe14aadb63d18b9cac4fd6ebb53d80a8629f4611aa5b3d7c4ee9d1b0916b7c7f06b3917baf44edb08280520e4` |
| TLSH | `T1BF741965FC419B96C6C15BBBFF5E838C331717ACD2EE7103E9145B2936DB85A0E2A101` |
| SSDEEP | `6144:Hvui8ar+xUGIoRAw0RFS+VZCOq/qKSg9zcgrZLByntlYaU94n898NKYAudT4zrxU:H2narHGTRxQ8GFq/8+cgrZLB99r8JAu9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_99b69bf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99b69bf78159c5d9cf58a602b04790f40d1e19ef86481ccce5d062cad0c47073"
    family = "Mirai"
    file_name = "armv5pp"
    file_type = "elf"
    first_seen = "2026-12-14 14:20:58"
  condition:
    hash.sha256(0, filesize) == "99b69bf78159c5d9cf58a602b04790f40d1e19ef86481ccce5d062cad0c47073"
}
```

### Sample 5: `fbb05fdd8c96af2a`

| Field | Value |
|---|---|
| SHA-256 | `fbb05fdd8c96af2ab4db60525117942449b06993203581256a996b499157e8c1` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-14 14:20:54` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai, NFS, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8369e13802b68539f8d9bc6a49474de2` |
| SHA-1 | `5a6e78fe5df4c7f8cf9fee4a4c9c182521543c53` |
| SHA-256 | `fbb05fdd8c96af2ab4db60525117942449b06993203581256a996b499157e8c1` |
| SHA3-384 | `c53ebcfddd8da8825317ba951a2b7d16997b4a5b23e922e67e399a9cc2f3ad35edd50332084a74f5024e21fcd865b504` |
| TLSH | `T147742929FD819B91D1C526BEFF5E834933136BBCE3ED7102E9146F6537CA84A0E6A101` |
| SSDEEP | `6144:Fp57RclJyNWX6age8ayn1QJUMdXdp1LOFY15lj9juaHVZca53XYs0a+U8KlqqD3k:Fp57+Ek8ay1QJfdXdS6j9jua1Zca5nYs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_fbb05fdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbb05fdd8c96af2ab4db60525117942449b06993203581256a996b499157e8c1"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-14 14:20:54"
  condition:
    hash.sha256(0, filesize) == "fbb05fdd8c96af2ab4db60525117942449b06993203581256a996b499157e8c1"
}
```

### Sample 6: `5444cef2c985ad15`

| Field | Value |
|---|---|
| SHA-256 | `5444cef2c985ad15ac7a5a1200ead2815c65e5531297845b30b62ba0721d54e5` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-14 14:20:51` |
| Reporter | `NDA0E` |
| Tags | `elf, Mirai, NFS, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1339a3bdc942bd1d14660a99dfa33112` |
| SHA-1 | `dcc658b84fe5046b02b4f8296218a1d722953509` |
| SHA-256 | `5444cef2c985ad15ac7a5a1200ead2815c65e5531297845b30b62ba0721d54e5` |
| SHA3-384 | `fc14a9a2fd8a0ad8393256f0cfee0f4e86a113f17c449f4f24b1ef9124ac148134a63487d465744795a482ceea8b5bb4` |
| TLSH | `T104741965FD819B92C6C15BBBFF5E838C331717ACD2EE7103E9145B2936DA85A0E3A101` |
| SSDEEP | `6144:hZcwcUXJvMixWRAw0RYSNlFw6k32CuOkRgMz5gdZLAyNZlOmr7J62M3L9AKvIJNX:hZDcUXmZRxQVhw6kGCuOcJ5gdZLA+74g` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_5444cef2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5444cef2c985ad15ac7a5a1200ead2815c65e5531297845b30b62ba0721d54e5"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-14 14:20:51"
  condition:
    hash.sha256(0, filesize) == "5444cef2c985ad15ac7a5a1200ead2815c65e5531297845b30b62ba0721d54e5"
}
```

### Sample 7: `c82daf0f4f5a1c49`

| Field | Value |
|---|---|
| SHA-256 | `c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1` |
| Family label | `unknown` |
| File name | `c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1.bin` |
| File type | `exe` |
| First seen | `2026-12-14 14:16:36` |
| Reporter | `anonymous` |
| Tags | `AnimateClipper, ClearFake, clipper, exe, loader, WebDAV, ZigClipper` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c812104bde6d1beaa46bedbfe68a6916` |
| SHA-1 | `26896e1dc7d6db895f5b3096df26722ba1e9dc45` |
| SHA-256 | `c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1` |
| SHA3-384 | `08211cdae6fc373c646cb037dfebe082cfc4b5575226b9a25105ed8ff3eb25e8aa28fb4c2252ef157d99841c02cd277b` |
| TLSH | `T198F49E48E6C282F0EE036876616FF72FAF715E06CD35CEDAD7F818869822250961F5C5` |
| SSDEEP | `12288:5vEKa31zH6mNQOgebMHU++Dz9oydtz0AzMg9zYSM1jhh/pXMOo:1NEzpGOg4M0++DmAtAAzMgd5Mbf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_c82daf0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1"
    family = "unknown"
    file_name = "c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1.bin"
    file_type = "exe"
    first_seen = "2026-12-14 14:16:36"
  condition:
    hash.sha256(0, filesize) == "c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1"
}
```

### Sample 8: `5a4bdf228cf2da9a`

| Field | Value |
|---|---|
| SHA-256 | `5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab` |
| Family label | `unknown` |
| File name | `5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab` |
| File type | `elf` |
| First seen | `2026-12-14 14:02:48` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3fac7c0e76b64dff33dbce1098084a63` |
| SHA-1 | `3e586cff8f4f9e6c7c1df1c0e3f74b6e21ff7f4e` |
| SHA-256 | `5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab` |
| SHA3-384 | `643d93a9784ef18b4c8235c6686f3df9f519800973837d33d62776e1f9ca11039cbecbee064ac701321a104da667f9e4` |
| TLSH | `T14CC09299A7D2BE87DC2003BBA5138FA423A018855315CA1362B2506C1C6A20919699C1` |
| SSDEEP | `3:BkkkWlklglRl/Zm/bFtOYltvlLZ4lltlkt5mgQltl1lLlkEaw5IMImuJGEShE:BtkHlgLyaYX4ll0tfQXlaMsJj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_5a4bdf22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab"
    family = "unknown"
    file_name = "5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab"
    file_type = "elf"
    first_seen = "2026-12-14 14:02:48"
  condition:
    hash.sha256(0, filesize) == "5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab"
}
```

### Sample 9: `877b5002571f898a`

| Field | Value |
|---|---|
| SHA-256 | `877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8` |
| Family label | `unknown` |
| File name | `877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8` |
| File type | `elf` |
| First seen | `2026-12-14 13:56:07` |
| Reporter | `spydisec` |
| Tags | `elf, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4c7e80a684d5aa39bff6c10a7a1440b` |
| SHA-1 | `c1aa7e470768bdca71407cd8f08cccb925da531b` |
| SHA-256 | `877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8` |
| SHA3-384 | `f93d6858dcf20fcd0abad703b934399494f18b2cb41a3640e33d67e92d2c5d21b76db726954a53060b1eeb97597864b8` |
| TLSH | `T128865B47B6E318FDC19AC470472FD663BD70B8984221797B7698AA302F67E205B1DF21` |
| TELFHASH | `t1aac01206d76e1fcf3ee1e1a500c162af6733b6208850552932a957c5c4f3360e260ebe` |
| SSDEEP | `98304:NSKSi/FM70AF/Auk3zX0H6aguAcFZqKjjMRPEkLqm7XyGkNA4xT0+x2gGYwZsVZ2:lsQLqmjsxymsONkEZqIzolQdo` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_877b5002
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8"
    family = "unknown"
    file_name = "877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8"
    file_type = "elf"
    first_seen = "2026-12-14 13:56:07"
  condition:
    hash.sha256(0, filesize) == "877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8"
}
```

### Sample 10: `47e297b685f53cda`

| Field | Value |
|---|---|
| SHA-256 | `47e297b685f53cda6fe9167c571275d64a53c3aa3178b35059f026f740b3cc60` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 13:50:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46475252135e0064ac75189f39c62e1e` |
| SHA-1 | `fb524331fb958d513b193ce728a36fe399e7b8c2` |
| SHA-256 | `47e297b685f53cda6fe9167c571275d64a53c3aa3178b35059f026f740b3cc60` |
| SHA3-384 | `04c7060f5ebbbce6c9ef73528213edf4416ee1a6a42fed4299270a1844d0a145cbd1263f04c5b7c66c9ad8efae004440` |
| TLSH | `T177556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSS:SDjxB4m5n8XlaPWi+d+a4TjxQP4w` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_010_47e297b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47e297b685f53cda6fe9167c571275d64a53c3aa3178b35059f026f740b3cc60"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:50:34"
  condition:
    hash.sha256(0, filesize) == "47e297b685f53cda6fe9167c571275d64a53c3aa3178b35059f026f740b3cc60"
}
```

### Sample 11: `20481f9e236bd717`

| Field | Value |
|---|---|
| SHA-256 | `20481f9e236bd71766907eaf811ceff92f49a6fd90a77a0121723ae75a144f1a` |
| Family label | `Mirai` |
| File name | `jklmips` |
| File type | `elf` |
| First seen | `2026-12-14 13:49:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `098ff2e3926ffa20bad3621062d5d720` |
| SHA-1 | `92ae81c484bbeac1da5b0dfc4e244a638b992526` |
| SHA-256 | `20481f9e236bd71766907eaf811ceff92f49a6fd90a77a0121723ae75a144f1a` |
| SHA3-384 | `1009b0bfbe13773b33dc831e0243ca6346b2970c6be855a1a811fa5cff31f173ffad314169e0401709877e6eeb5ea771` |
| TLSH | `T1FB04C61E3E618F7DF36987304BB78B35A75923E626E1C680E1ACD5011E6034E646FF68` |
| TELFHASH | `t191317118497463e097754c992bedff73d56030ef4a252d678e01ac7daa7dd826e04c1c` |
| SSDEEP | `3072:pzCXxaS3Vb0vEDjjGezcoTlNQfCEy934Bah/dZqLh5Iv:pzAHFbDjjGez3rQfCE2z1ZqLh5w` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_20481f9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20481f9e236bd71766907eaf811ceff92f49a6fd90a77a0121723ae75a144f1a"
    family = "Mirai"
    file_name = "jklmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:49:30"
  condition:
    hash.sha256(0, filesize) == "20481f9e236bd71766907eaf811ceff92f49a6fd90a77a0121723ae75a144f1a"
}
```

### Sample 12: `6a38f88084b59254`

| Field | Value |
|---|---|
| SHA-256 | `6a38f88084b59254afec18628e5a5b9ea7b2155258c83022f13707423178c064` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 13:47:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4b6be9467e7a6da10aad3f5dedf96126` |
| SHA-1 | `e9ea50ca43832f80a346d483e8b976a295087668` |
| SHA-256 | `6a38f88084b59254afec18628e5a5b9ea7b2155258c83022f13707423178c064` |
| SHA3-384 | `2de38d76c7e886c50cc44d1e9b0466fe76e32fb0d84da069ae9f2d3742678a94b546d5d06f0e6159710f1cf306adc5c2` |
| TLSH | `T153556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSN:SDjxB4m5n8XlaPWi+d+a4TjxQP4L` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_012_6a38f880
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a38f88084b59254afec18628e5a5b9ea7b2155258c83022f13707423178c064"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:47:32"
  condition:
    hash.sha256(0, filesize) == "6a38f88084b59254afec18628e5a5b9ea7b2155258c83022f13707423178c064"
}
```

### Sample 13: `4397493d6b3680eb`

| Field | Value |
|---|---|
| SHA-256 | `4397493d6b3680eb0f1a3997ad83c8eefb8f5adbb33da84c0ada93d0527d45c3` |
| Family label | `Mirai` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 13:46:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4944cd1db013df9eda69984bde2c8b7a` |
| SHA-1 | `58884315b237297044ac5f874d449e9bc7652fad` |
| SHA-256 | `4397493d6b3680eb0f1a3997ad83c8eefb8f5adbb33da84c0ada93d0527d45c3` |
| SHA3-384 | `d006fa7f204349bf48e3e655d114e415ea9f49b0f6792fbfc5667292b5c73cb60aa5a90bea2a38179fa6bae4a1d56121` |
| TLSH | `T168556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS3:SDjxB4m5n8XlaPWi+d+a4TjxQP45` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_4397493d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4397493d6b3680eb0f1a3997ad83c8eefb8f5adbb33da84c0ada93d0527d45c3"
    family = "Mirai"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:46:32"
  condition:
    hash.sha256(0, filesize) == "4397493d6b3680eb0f1a3997ad83c8eefb8f5adbb33da84c0ada93d0527d45c3"
}
```

### Sample 14: `9a4fd34504b247ef`

| Field | Value |
|---|---|
| SHA-256 | `9a4fd34504b247ef48c12f0b97421803363b823b986dd2f0ed098b93bd593fb1` |
| Family label | `unknown` |
| File name | `b.sh` |
| File type | `sh` |
| First seen | `2026-12-14 13:44:35` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34db410b6cd941c1ea83a195e6c21eaa` |
| SHA-1 | `17ec0871718a34463154b685955528cd856f8285` |
| SHA-256 | `9a4fd34504b247ef48c12f0b97421803363b823b986dd2f0ed098b93bd593fb1` |
| SHA3-384 | `6f26393336af562ed3fad5c5ed0ac38181e697276c6ff5dcc45d11953a287be367ab065f85720aade15fd8e6afed1890` |
| TLSH | `T1C8A1E8E6BC09E931322AD0357ECA9646E783293F4E6A3C0178DE9810B73D918707D63D` |
| SSDEEP | `96:MHWzKDUFsMK1LyShnPkdczg/4Qh/TwLRdvde:MHWzKosZQcarh/+e` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_9a4fd345
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a4fd34504b247ef48c12f0b97421803363b823b986dd2f0ed098b93bd593fb1"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-14 13:44:35"
  condition:
    hash.sha256(0, filesize) == "9a4fd34504b247ef48c12f0b97421803363b823b986dd2f0ed098b93bd593fb1"
}
```

### Sample 15: `2bd68346bc9f4497`

| Field | Value |
|---|---|
| SHA-256 | `2bd68346bc9f4497af2fca3b7d4a2f3ef19494fe46b9ee55adee0e15e1b3ba4b` |
| Family label | `Mirai` |
| File name | `nklx86` |
| File type | `elf` |
| First seen | `2026-12-14 13:42:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c5eec02ea17745543c18e25fd85eb91` |
| SHA-1 | `1e5e560aa93addbec2bb95ea2b1527c6f74c69fb` |
| SHA-256 | `2bd68346bc9f4497af2fca3b7d4a2f3ef19494fe46b9ee55adee0e15e1b3ba4b` |
| SHA3-384 | `c3fbbe0a92c0ca0bd806df9c3b12bcfe0646cb9348d296c3e595d30c3835b5c9db631967871f5dca95c1bd47d9bb6fb7` |
| TLSH | `T11CB37CC5E783D0F5E81645712127F733A732F67E4015EA97D3A8AD33EC22982962636C` |
| TELFHASH | `t11541fbb9beb60ce8bfd0a903e78e56319d2f697b25203ab509fa251035e7041513dc3d` |
| SSDEEP | `3072:rxG2TEIV+djKBKOJ63kwZKUJNRCJ2TsmX6qLyT:rxGcIdjKBKLJtJNRpeqLyT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_2bd68346
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bd68346bc9f4497af2fca3b7d4a2f3ef19494fe46b9ee55adee0e15e1b3ba4b"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-14 13:42:31"
  condition:
    hash.sha256(0, filesize) == "2bd68346bc9f4497af2fca3b7d4a2f3ef19494fe46b9ee55adee0e15e1b3ba4b"
}
```

### Sample 16: `ad145e3423ac6c86`

| Field | Value |
|---|---|
| SHA-256 | `ad145e3423ac6c86390b3b750a5f37590ff6040fb480d0586b43f80994f88ddc` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 13:41:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e3e92fdc94fa60778b5d6d0a6cc5c55` |
| SHA-1 | `fdd3772c1c0e3b4bc6bdf22b8b66b43c278b9ccc` |
| SHA-256 | `ad145e3423ac6c86390b3b750a5f37590ff6040fb480d0586b43f80994f88ddc` |
| SHA3-384 | `44ea8cfffcd7912456010eaeba4d8d20a524d0251a8c745460dc11a612ced04aba4c956b92b25203a49c65b91c3d91e3` |
| TLSH | `T145556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSL:SDjxB4m5n8XlaPWi+d+a4TjxQP49` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_016_ad145e34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad145e3423ac6c86390b3b750a5f37590ff6040fb480d0586b43f80994f88ddc"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:41:31"
  condition:
    hash.sha256(0, filesize) == "ad145e3423ac6c86390b3b750a5f37590ff6040fb480d0586b43f80994f88ddc"
}
```

### Sample 17: `33596a0d724faca6`

| Field | Value |
|---|---|
| SHA-256 | `33596a0d724faca68f4ae83f5ac479079fa4a5ce2858260ad7ba79f262a6f04f` |
| Family label | `Mirai` |
| File name | `zerarm5` |
| File type | `elf` |
| First seen | `2026-12-14 13:40:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68cc962576b9105de85c366937de2b21` |
| SHA-1 | `7a5d69ac7589b6bc40acdaa24e4e4499dd60ccce` |
| SHA-256 | `33596a0d724faca68f4ae83f5ac479079fa4a5ce2858260ad7ba79f262a6f04f` |
| SHA3-384 | `48d15eff86a9a9cbc3e82c6ca835e54006c2fd005ef4382df38b8f374a1b4ba8567adc8d14f3ca9719f7065fd4b27cb6` |
| TLSH | `T10FC34A55BD419A22C6D625B7FB1E438C3B2717B8D3DE72079D292F20278B8260F3B542` |
| TELFHASH | `t19701cb3bdf422e6c7585449461bdb81642d8b1cc122108ebaa789b0a9b22d87723d15a` |
| SSDEEP | `3072:siuDePH7GQWHKpxikhlHUvJjnAFmYJomg6lnVYR3:sirjGRqp9SRAF1JomdnVYR3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_33596a0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33596a0d724faca68f4ae83f5ac479079fa4a5ce2858260ad7ba79f262a6f04f"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-14 13:40:33"
  condition:
    hash.sha256(0, filesize) == "33596a0d724faca68f4ae83f5ac479079fa4a5ce2858260ad7ba79f262a6f04f"
}
```

### Sample 18: `f14e246de8ad2190`

| Field | Value |
|---|---|
| SHA-256 | `f14e246de8ad2190eab343a16b1aa63f6f9f5ba9c73f3b6b88e5d6704facf6ae` |
| Family label | `Mirai` |
| File name | `nabmpsl` |
| File type | `elf` |
| First seen | `2026-12-14 13:39:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d7cb9872ca89259b3c7c87a665de6f41` |
| SHA-1 | `706973d38f9df9d48e733078c2a19ece6c21224a` |
| SHA-256 | `f14e246de8ad2190eab343a16b1aa63f6f9f5ba9c73f3b6b88e5d6704facf6ae` |
| SHA3-384 | `2c1370dc66a58f68799affe04e2c40c34476fa4a4db765a4a4322fb07462598abea376480cfe5c82d94ef9043195ded2` |
| TLSH | `T14D04170ABF210FFBD86FDD3746E90B06258D555322B87B753674C928F64A60B0AE3C64` |
| SSDEEP | `3072:2qSEssJim8OBUNP6Pt8spiJ686AerPivqLvr:2TmZU06spiJUAejivqLvr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_f14e246d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f14e246de8ad2190eab343a16b1aa63f6f9f5ba9c73f3b6b88e5d6704facf6ae"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-14 13:39:31"
  condition:
    hash.sha256(0, filesize) == "f14e246de8ad2190eab343a16b1aa63f6f9f5ba9c73f3b6b88e5d6704facf6ae"
}
```

### Sample 19: `26f93a1f33b44e95`

| Field | Value |
|---|---|
| SHA-256 | `26f93a1f33b44e95eb228ac66bf4baf5d461c90aedd55b49fd83a88f8167b885` |
| Family label | `Mirai` |
| File name | `splarm7` |
| File type | `elf` |
| First seen | `2026-12-14 13:36:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a57beb8e9461cb465817debaa4447467` |
| SHA-1 | `2325946190e5fc9008c786677e72669dea8cf1d3` |
| SHA-256 | `26f93a1f33b44e95eb228ac66bf4baf5d461c90aedd55b49fd83a88f8167b885` |
| SHA3-384 | `19b18bf6fb45b3f017dfb21ed7053e4a326a1fae1f71f6d055701e041e7d51e947f8786f88376f4c65cef31a62612dea` |
| TLSH | `T1EFE34A59BD815B11D5D236BAFE5E528E33131BB8E3EA71129D206F2063CB91B0F7B901` |
| TELFHASH | `t153f07d06e7400ef477d104a9c0f07c29a6ea745f632449a6be9ad94faf17cc1b43094b` |
| SSDEEP | `3072:kiCCIlybyosy9RtCy8d5nazD0ZclmWauFRZ6h9tIr/D+jHiqLzmE:kiFIlCyosy9RtCy8BiQWauFRZ6LtI2H1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_26f93a1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "26f93a1f33b44e95eb228ac66bf4baf5d461c90aedd55b49fd83a88f8167b885"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:36:30"
  condition:
    hash.sha256(0, filesize) == "26f93a1f33b44e95eb228ac66bf4baf5d461c90aedd55b49fd83a88f8167b885"
}
```

### Sample 20: `aa955e006554c245`

| Field | Value |
|---|---|
| SHA-256 | `aa955e006554c245634d7528a3dd618acd1dfb245d4b47875483393496c3efea` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 13:35:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `15609094d9c183dba8019d9c76f76432` |
| SHA-1 | `e2700bdeec4e9496cb334db08dc0a5f67caba2b4` |
| SHA-256 | `aa955e006554c245634d7528a3dd618acd1dfb245d4b47875483393496c3efea` |
| SHA3-384 | `e7f562d7baac94d523fb8f72d74ad28e3836f91666f474cc3aff9da5f9a5ee795ebd05fcb28f31dc56c7c325b35af4de` |
| TLSH | `T198556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSo:SDjxB4m5n8XlaPWi+d+a4TjxQP4u` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_020_aa955e00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa955e006554c245634d7528a3dd618acd1dfb245d4b47875483393496c3efea"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:35:33"
  condition:
    hash.sha256(0, filesize) == "aa955e006554c245634d7528a3dd618acd1dfb245d4b47875483393496c3efea"
}
```

### Sample 21: `f60bf85e1b54b279`

| Field | Value |
|---|---|
| SHA-256 | `f60bf85e1b54b279b04f893d3f7c35643cabdd4a34c9007e5bd3fc1e9b4e1c82` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-14 13:32:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82b74dc5dd9b84d46db29d4c0113bd1e` |
| SHA-1 | `e0b697675bbd4272ddc5c14f18d5df6faa6df5dd` |
| SHA-256 | `f60bf85e1b54b279b04f893d3f7c35643cabdd4a34c9007e5bd3fc1e9b4e1c82` |
| SHA3-384 | `4e1d65d368912fb7aaf544f4f3d46d5e912ad941d85ecc9000fa7d88238dda85883bf934d4c36c767d11b614eb2501f8` |
| TLSH | `T19FD37BE6F501CE3EFC0FD73B85534609B231A3B506832A356267B967E9361A40973F86` |
| SSDEEP | `3072:+Vx/MCSmJO1Yz1VwfU/rYYipUcdzNM0Qqv8peqYCuv2KBqLwcC:c/J1pVwfU/8YipU8zIqQeqYCW2qqLwcC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_f60bf85e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f60bf85e1b54b279b04f893d3f7c35643cabdd4a34c9007e5bd3fc1e9b4e1c82"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:32:32"
  condition:
    hash.sha256(0, filesize) == "f60bf85e1b54b279b04f893d3f7c35643cabdd4a34c9007e5bd3fc1e9b4e1c82"
}
```

### Sample 22: `155e51f30dfede76`

| Field | Value |
|---|---|
| SHA-256 | `155e51f30dfede760a2812a3f3cb18a3243c079f6c72bc7f98b4166c2442190a` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-14 13:31:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d8a61672fb131444032cdbcbfb1b995d` |
| SHA-1 | `8c1f4145a60cb7d99775fe9e8d403f68b9dee164` |
| SHA-256 | `155e51f30dfede760a2812a3f3cb18a3243c079f6c72bc7f98b4166c2442190a` |
| SHA3-384 | `93d396bc02531fa146eb8f0e013b438a7ddedb6f99072aa772d66831b56ab141a115fc40f3eb6a2ffdf97433f883beb3` |
| TLSH | `T1D7C3C033D95A2E98D1595A70B0B1DF395F23B0F446471FB5A8E8C2AE60C3EC4B1497B8` |
| SSDEEP | `3072:LsFGd65nxqgcZN0D7uD+/HVMo9wd3/MhgqLCL:L7d6iguNsz/1MbRMhgqLCL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_022_155e51f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "155e51f30dfede760a2812a3f3cb18a3243c079f6c72bc7f98b4166c2442190a"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-14 13:31:36"
  condition:
    hash.sha256(0, filesize) == "155e51f30dfede760a2812a3f3cb18a3243c079f6c72bc7f98b4166c2442190a"
}
```

### Sample 23: `0abccaed04b7b259`

| Field | Value |
|---|---|
| SHA-256 | `0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8` |
| Family label | `Mirai` |
| File name | `0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8` |
| File type | `elf` |
| First seen | `2026-12-14 13:30:41` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d66a63c11c37362b6eca1889dd18b24d` |
| SHA-1 | `1bd1cc4e8289dbc94a95e02e5c2984a996069250` |
| SHA-256 | `0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8` |
| SHA3-384 | `fc5f06147d9d3046e18b31db98057f5264160508374e36fd3e5df3350f4d9b62fb3be4cdfa759542719c578a85f4769e` |
| TLSH | `T17DA3124AFF359D0ADB1009B71BDA9E9E9C6D7B6B42CBB8A429C1D48F53910CE7C53204` |
| SSDEEP | `1536:pxpJNlEYvXndUt/afLuZmVelu9eoCtcCCzNbC4RWC0CQFW3RLlNCzgb0OmfPn+VZ:phNlHuBafLeBtfCzpta8xlBIOdVZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_0abccaed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8"
    family = "Mirai"
    file_name = "0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8"
    file_type = "elf"
    first_seen = "2026-12-14 13:30:41"
  condition:
    hash.sha256(0, filesize) == "0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8"
}
```

### Sample 24: `b61542bc6f59668a`

| Field | Value |
|---|---|
| SHA-256 | `b61542bc6f59668a4b9565d66d2b9dc6013f5eb922a373ab5b7a55e17f0bd98f` |
| Family label | `unknown` |
| File name | `9e3363f017c60726bf610a2a472040144T.` |
| File type | `elf` |
| First seen | `2026-12-14 13:30:37` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb17efd68e14d2d1f3b5ad95abc66fea` |
| SHA-1 | `ee1439fbeb505ea920f8226a4d77459fd9c1775b` |
| SHA-256 | `b61542bc6f59668a4b9565d66d2b9dc6013f5eb922a373ab5b7a55e17f0bd98f` |
| SHA3-384 | `46c008f5050a162d4f5da716b559a1b717dfd321cd6197a2f17918e580315796fb5952ba4da34f9b4662754043c876d4` |
| TLSH | `T13D336F1E1D625F2DF768873447B74E749B6923EB2AD6D580E0ECD1002E6064EB41FFA8` |
| SSDEEP | `1536:nONHdJK8USMwsc7ZydVk2VxDAUHxJs+zpvJ+3UQ:nON9c8UCsc7cHbNL+h` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_b61542bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b61542bc6f59668a4b9565d66d2b9dc6013f5eb922a373ab5b7a55e17f0bd98f"
    family = "unknown"
    file_name = "9e3363f017c60726bf610a2a472040144T."
    file_type = "elf"
    first_seen = "2026-12-14 13:30:37"
  condition:
    hash.sha256(0, filesize) == "b61542bc6f59668a4b9565d66d2b9dc6013f5eb922a373ab5b7a55e17f0bd98f"
}
```

### Sample 25: `f19605a4ea4cba57`

| Field | Value |
|---|---|
| SHA-256 | `f19605a4ea4cba5704647459f851ed893890dc60550f9c358d9e71bf12cab9a2` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 13:30:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a68e6fee4a1ab8a96714bd4b85cfbe4` |
| SHA-1 | `9cf303b7ca83dfcbff172d585f5df33e9cacfbb1` |
| SHA-256 | `f19605a4ea4cba5704647459f851ed893890dc60550f9c358d9e71bf12cab9a2` |
| SHA3-384 | `5e2906370af89e657a410e59b149656af9d44a937dbc97414330ce10084d241a0b9718deaace4ba9642ec706ec0e28dd` |
| TLSH | `T11F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSM:SDjxB4m5n8XlaPWi+d+a4TjxQP42` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_025_f19605a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f19605a4ea4cba5704647459f851ed893890dc60550f9c358d9e71bf12cab9a2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:30:35"
  condition:
    hash.sha256(0, filesize) == "f19605a4ea4cba5704647459f851ed893890dc60550f9c358d9e71bf12cab9a2"
}
```

### Sample 26: `1904a0fc93dc581c`

| Field | Value |
|---|---|
| SHA-256 | `1904a0fc93dc581cd976527c2869e47d3599803a979ae9d84a240034bda9bb97` |
| Family label | `VisionBot` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-14 13:29:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b2e658fbda0497446f6ae0fad3204892` |
| SHA-1 | `935e304c53b6be0d481b56fbd7e776992882765b` |
| SHA-256 | `1904a0fc93dc581cd976527c2869e47d3599803a979ae9d84a240034bda9bb97` |
| SHA3-384 | `fddbed16dd5cc4c0c9aefe22e2cd94eac3c05ae04e12363be96a689f37f4e2e280cd12ae3b2e2006cee15639d41ba1e4` |
| TLSH | `T1CA663942FA482FA5C924893385F34E5127726D546B319B83E704F2BFA8F63460F56F98` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:esGjwIJUNwkwXtexnQHpNGOsDOWZyrGPy5nHRRfo1koNPE35EE:3GjwIJUKkwXtOnApNGOsREfCQEE` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_026_1904a0fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1904a0fc93dc581cd976527c2869e47d3599803a979ae9d84a240034bda9bb97"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-14 13:29:16"
  condition:
    hash.sha256(0, filesize) == "1904a0fc93dc581cd976527c2869e47d3599803a979ae9d84a240034bda9bb97"
}
```

### Sample 27: `515d6a7c1b7d2dff`

| Field | Value |
|---|---|
| SHA-256 | `515d6a7c1b7d2dff5793692b496e511ef8e9b33309437578895ab966189ea4bf` |
| Family label | `unknown` |
| File name | `12` |
| File type | `elf` |
| First seen | `2026-12-14 13:28:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5ecf5b34c89e242ca66465eb5fac2018` |
| SHA-1 | `6183b83e0cf9e3c43f5b43e0f5e9b8e99edc8a64` |
| SHA-256 | `515d6a7c1b7d2dff5793692b496e511ef8e9b33309437578895ab966189ea4bf` |
| SHA3-384 | `d62b95c8f28fb0a253347f9b19ba09f525ac6a9ae77d40e07b05249b1c0b37b14d63e3da86829812ca46ec5de8ff69f8` |
| TLSH | `T1659533E4F200F564F42A859A5EDBB474A25CB379BF9EDC324A02446B99FDCB0E0391D4` |
| SSDEEP | `49152:i95ifIlzjF0lKmvsGvr1fD4RmwRtwAB+5Cq/kSTRY:i9VZ0wYDv9WDACq/PTRY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_515d6a7c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "515d6a7c1b7d2dff5793692b496e511ef8e9b33309437578895ab966189ea4bf"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-14 13:28:35"
  condition:
    hash.sha256(0, filesize) == "515d6a7c1b7d2dff5793692b496e511ef8e9b33309437578895ab966189ea4bf"
}
```

### Sample 28: `9bc68a467d6eb56e`

| Field | Value |
|---|---|
| SHA-256 | `9bc68a467d6eb56e8ebc038879442a1e6c1d8fa0bd08f486ed5a6fa40a8bb982` |
| Family label | `VisionBot` |
| File name | `7` |
| File type | `elf` |
| First seen | `2026-12-14 13:28:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f89a52e439cc02b4fe6982250fe5d08c` |
| SHA-1 | `31408a001875216efb55ca83889894f16f14b8e6` |
| SHA-256 | `9bc68a467d6eb56e8ebc038879442a1e6c1d8fa0bd08f486ed5a6fa40a8bb982` |
| SHA3-384 | `c646a66eab2368e3b1fa052ed73665c08fc481df10b906af6c53570db15329f7023fe0b6dc5ba6d8fd5b24bdbf5c60cb` |
| TLSH | `T1F57607137A68EB4EC62831345DB2CA9427691C9641D79927B385F30DE9F20BC896FCF1` |
| TELFHASH | `t1a59002120485580c65640c74493cf20256e0dc127038141a7a141d85001c428321c469` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:1GOxF60TxsbzgXILCq7y8nsgBbZkVhyOLfGrYoGQwEqK0+zOjj8ReIDPl9HHEt5c:r8QV5GrYo8EqK0+xkQl9nEjE3` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_028_9bc68a46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9bc68a467d6eb56e8ebc038879442a1e6c1d8fa0bd08f486ed5a6fa40a8bb982"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-14 13:28:32"
  condition:
    hash.sha256(0, filesize) == "9bc68a467d6eb56e8ebc038879442a1e6c1d8fa0bd08f486ed5a6fa40a8bb982"
}
```

### Sample 29: `21c7da12f1fb578a`

| Field | Value |
|---|---|
| SHA-256 | `21c7da12f1fb578abf7b23fd0a6ad215ee154d7c06bc02fadaf0cfee82060e6a` |
| Family label | `Mirai` |
| File name | `splmips` |
| File type | `elf` |
| First seen | `2026-12-14 13:27:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fc391b65a28736c01d40ebfa4f389816` |
| SHA-1 | `5cf875a01249d4f24b4e71bc4d122231cc73e77b` |
| SHA-256 | `21c7da12f1fb578abf7b23fd0a6ad215ee154d7c06bc02fadaf0cfee82060e6a` |
| SHA3-384 | `5b964f42a7c4ea91b8dcf974fc35dd6653d69e124c1162be817fa76b8a8f1fdbb3ba093ddae3cab160509e69f2f9873d` |
| TLSH | `T13EF3D81E7E118F6DF76887344BB78B35A75933E626E1CA80E1ACD5001E2434E646FF68` |
| TELFHASH | `t1c731804c497813e057750da95adeff73e5a130df4a222e378e11ac6ea6bdc825d04c1c` |
| SSDEEP | `3072:WkPB1jrSAsttbK0ed5jfQ3SOp6Njsnxnk9qLL/6:WYLrSzbK0edJQ3SOCg29qLL/6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_21c7da12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "21c7da12f1fb578abf7b23fd0a6ad215ee154d7c06bc02fadaf0cfee82060e6a"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:27:33"
  condition:
    hash.sha256(0, filesize) == "21c7da12f1fb578abf7b23fd0a6ad215ee154d7c06bc02fadaf0cfee82060e6a"
}
```

### Sample 30: `f9ca8cf00dedd1f0`

| Field | Value |
|---|---|
| SHA-256 | `f9ca8cf00dedd1f06162830c6c335ff3722c300c746570b9d8a0dc2c84586d0b` |
| Family label | `Mirai` |
| File name | `nklspc` |
| File type | `elf` |
| First seen | `2026-12-14 13:27:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `90a04a3eba2543a8135c205cfa8dd2d6` |
| SHA-1 | `16feae3486e5252eed03ba1342e3498674eec6e8` |
| SHA-256 | `f9ca8cf00dedd1f06162830c6c335ff3722c300c746570b9d8a0dc2c84586d0b` |
| SHA3-384 | `292dc6fb6be7cc2e3a4aaaffa79b7461c4082a15cd83222ce0a929b334ae4010779f9415fdbf0570a21306fc8b06c317` |
| TLSH | `T18FD36C21BD7A1D1BC4C478B662F78321F1F6538524BC8A1D7DA20E8DEF6561032A37AD` |
| SSDEEP | `1536:e2F/IvKPy1i3l0HcVMqj0C84euo5c2BTeXb1QaitaxPt3NWj5Lr5wRyZ2cLEWp:FmGeyFW4xZN+L+qLEWp` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_030_f9ca8cf0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9ca8cf00dedd1f06162830c6c335ff3722c300c746570b9d8a0dc2c84586d0b"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:27:30"
  condition:
    hash.sha256(0, filesize) == "f9ca8cf00dedd1f06162830c6c335ff3722c300c746570b9d8a0dc2c84586d0b"
}
```

### Sample 31: `75145e033337b829`

| Field | Value |
|---|---|
| SHA-256 | `75145e033337b82914ce9bf4c2dd9504f04a15cf4f19a7e26a64bfce9c8df786` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-14 13:25:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2f135ecfbffffc21c067c8c88ddc6d55` |
| SHA-1 | `246f70b06df813fd3bb6c0773b22b95906db24d2` |
| SHA-256 | `75145e033337b82914ce9bf4c2dd9504f04a15cf4f19a7e26a64bfce9c8df786` |
| SHA3-384 | `98db35a16251fd00b34904a1e5b00529e8c227f68bbbc244c5a5d0b9fecebcec13b373328de55ef604a9744ec2a377a7` |
| TLSH | `T1D2E33959BC815B11D5D636BAFE5E528E33131BB8E3EA71129D206F2063CB91B0F7B901` |
| TELFHASH | `t164416156db940fecb7c5458482daa42757f831aa1b341856ff2da72f8a83dc1702c817` |
| SSDEEP | `3072:WqTdjxygvG1QRbLPOUgTt/TfglmWaqFRZ6l9tIr7vMjHYqLznO:WqRjxFvG1QRbLPUIQWaqFRZ6HtIkHYq3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_75145e03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75145e033337b82914ce9bf4c2dd9504f04a15cf4f19a7e26a64bfce9c8df786"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:25:34"
  condition:
    hash.sha256(0, filesize) == "75145e033337b82914ce9bf4c2dd9504f04a15cf4f19a7e26a64bfce9c8df786"
}
```

### Sample 32: `5b8a252fce6ef728`

| Field | Value |
|---|---|
| SHA-256 | `5b8a252fce6ef72891c1e4d119996dcba2b793d3a63ebd73253f5b2f46e723df` |
| Family label | `VisionBot` |
| File name | `l9` |
| File type | `elf` |
| First seen | `2026-12-14 13:24:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d856521797928fbb66c54a066c0f7549` |
| SHA-1 | `9ada65e92c62f9dd15b424d467e26447f1ca5400` |
| SHA-256 | `5b8a252fce6ef72891c1e4d119996dcba2b793d3a63ebd73253f5b2f46e723df` |
| SHA3-384 | `b5be95c31e4200895f23180d633f3c7228e57dfc60183047e98a4c43021aea2e79b96aa8e067c91448c4dc8d9cfcf781` |
| TLSH | `T14C7607527F88DE1FD29431354AA7C23863C57D01C2B065339A6AF71D1EBF2A0991BDE8` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:TMlMdELwJy3uP4CBe86XJYgMgcblnQC2zHHEt5E4:LJSCBfnjqC2znEjE4` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_032_5b8a252f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b8a252fce6ef72891c1e4d119996dcba2b793d3a63ebd73253f5b2f46e723df"
    family = "VisionBot"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-14 13:24:36"
  condition:
    hash.sha256(0, filesize) == "5b8a252fce6ef72891c1e4d119996dcba2b793d3a63ebd73253f5b2f46e723df"
}
```

### Sample 33: `315cada36ea875d8`

| Field | Value |
|---|---|
| SHA-256 | `315cada36ea875d8d32ed962e47dcbfedb8abda0c30c3fc2c085e44cc5d5be8a` |
| Family label | `Mirai` |
| File name | `zerspc` |
| File type | `elf` |
| First seen | `2026-12-14 13:24:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3d0f4df69a3303464b5cd77f2bfc016c` |
| SHA-1 | `5bdd17135653266c5e56bc27c225427c798756a1` |
| SHA-256 | `315cada36ea875d8d32ed962e47dcbfedb8abda0c30c3fc2c085e44cc5d5be8a` |
| SHA3-384 | `7c3ac44e5b184fd5654b9abbd4cde31d0b4e20a81e6a04935264b6e6dc7b2252c78a48fa663064d6aac6d196c4d3d43d` |
| TLSH | `T146D36C21BD7A1D1BC4C168B662F38331F2F6538624BC891D7DA10E8DEF6961032677B9` |
| SSDEEP | `1536:1DrTXjDPcvYHxZzvF4uOA4bgZuo5qMpTeXb8EattblAt3NWj5HrRwRyZ2cLE2I:1qYRC8qoVlsN+HWqLE2I` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_315cada3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "315cada36ea875d8d32ed962e47dcbfedb8abda0c30c3fc2c085e44cc5d5be8a"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:24:32"
  condition:
    hash.sha256(0, filesize) == "315cada36ea875d8d32ed962e47dcbfedb8abda0c30c3fc2c085e44cc5d5be8a"
}
```

### Sample 34: `d73e2ca377f4ec48`

| Field | Value |
|---|---|
| SHA-256 | `d73e2ca377f4ec48e241fef9bf47679594675ec36d552296e6c8c2b612263b6f` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2026-12-14 13:24:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddbf074833dcdfd1bf87dbb361b51f2a` |
| SHA-1 | `f56760b3eb8e00bf930b8a8e9139822407659127` |
| SHA-256 | `d73e2ca377f4ec48e241fef9bf47679594675ec36d552296e6c8c2b612263b6f` |
| SHA3-384 | `1f4c90f2a9da432fad9596adf00eeff5b7fd17addb21d7f4ea58c5b747f6bec1a2043559c15859a0f8a77389baba6f90` |
| TLSH | `T198C39ECAE7C3D4F5E8160571312BF3739735E27A0055E987D7A8AD33ECA1642920A7AC` |
| TELFHASH | `t1f541f5fd9e7218acbbc0a807f68e2b11de2d757b302076ba09b6155036e30415379c39` |
| SSDEEP | `3072:pRSpf8m9/D2OKf+YQv43IN6clKfIKErsqLSP:pzmdD2OKKrN6cFAqLSP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_d73e2ca3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d73e2ca377f4ec48e241fef9bf47679594675ec36d552296e6c8c2b612263b6f"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-14 13:24:30"
  condition:
    hash.sha256(0, filesize) == "d73e2ca377f4ec48e241fef9bf47679594675ec36d552296e6c8c2b612263b6f"
}
```

### Sample 35: `023f074c1e41cd10`

| Field | Value |
|---|---|
| SHA-256 | `023f074c1e41cd104f9daa38036d6348222a92564903c2c7f92145a6b63c061e` |
| Family label | `unknown` |
| File name | `023f074c1e41.elf` |
| File type | `elf` |
| First seen | `2026-12-14 13:23:27` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d387fa8ad83e82adc336997997b25214` |
| SHA-1 | `db1f3d0ae1bb9bfbb49469ad7bf8a597c315286d` |
| SHA-256 | `023f074c1e41cd104f9daa38036d6348222a92564903c2c7f92145a6b63c061e` |
| SHA3-384 | `c05293d73200d7e0148319716e376fc3e03820d68ffff21bae24ea38d2cdd4366faefc5faa6d569ffb91891b3941b7b9` |
| TLSH | `T11E31034B6F719FF8F169D53C87378B3563AF921842C04189D2ACD9005E8030D88DE7E9` |
| SSDEEP | `24:3u44RD8AmyT/z2HdllPDMqtWB4u37I8pa8+Ddz3N9l5zBkEp7ilAGnEMrTAfDnT3:eaQ2H7m1ErD/9LuEp8nn2Tqs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_023f074c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "023f074c1e41cd104f9daa38036d6348222a92564903c2c7f92145a6b63c061e"
    family = "unknown"
    file_name = "023f074c1e41.elf"
    file_type = "elf"
    first_seen = "2026-12-14 13:23:27"
  condition:
    hash.sha256(0, filesize) == "023f074c1e41cd104f9daa38036d6348222a92564903c2c7f92145a6b63c061e"
}
```

### Sample 36: `00f40f5832d146e7`

| Field | Value |
|---|---|
| SHA-256 | `00f40f5832d146e7343018b321520c0c10d4d925db67a65f6012b97a70a62a20` |
| Family label | `unknown` |
| File name | `1` |
| File type | `elf` |
| First seen | `2026-12-14 13:22:34` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e769a2b1c2dd9fcd43a091f07bc6eda` |
| SHA-1 | `9bc0f85c73fdbf51c903e12ad7e77fbd8eb32401` |
| SHA-256 | `00f40f5832d146e7343018b321520c0c10d4d925db67a65f6012b97a70a62a20` |
| SHA3-384 | `8adc7949a8e9d4ccc5eb5b70d75a36be0307881c38efc01dbe4724d80d6a5327836e9378810759f759b0dec2c0f6aa94` |
| TLSH | `T18F9533E7E0B64B2D91B6B63E5C6B1627F7C056F24B142CCE6147C94970B21AC3E48AB4` |
| TELFHASH | `t1c8b0112f0b08c2c0200f8a8008820e02033e0a238e2800082ac202cc200a2ba0822200` |
| SSDEEP | `49152:La3IktcuCWkGzkaRLTts8n5B/poOMYXJy4ZSpPvD:LaYktcOkaBTtn5DzDJyma3D` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_00f40f58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00f40f5832d146e7343018b321520c0c10d4d925db67a65f6012b97a70a62a20"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-14 13:22:34"
  condition:
    hash.sha256(0, filesize) == "00f40f5832d146e7343018b321520c0c10d4d925db67a65f6012b97a70a62a20"
}
```

### Sample 37: `469a2afdd52e5ed8`

| Field | Value |
|---|---|
| SHA-256 | `469a2afdd52e5ed8d8f7d2cff2dff24772d835bda148ee4191a48455987e3fb0` |
| Family label | `Mirai` |
| File name | `nabmips` |
| File type | `elf` |
| First seen | `2026-12-14 13:22:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06bbc6955584601f05f094db6f0f27d6` |
| SHA-1 | `5d4c90a77bfff6a5be530a2025c353a806558cf0` |
| SHA-256 | `469a2afdd52e5ed8d8f7d2cff2dff24772d835bda148ee4191a48455987e3fb0` |
| SHA3-384 | `ca64ab71a05b2f304a4722d427a310272940adc7497d430fa2e89602b0de17a6680941585d641a1d1dd5dea602403b61` |
| TLSH | `T17EF3D71E7E118F7DF66887344BB78B35A75933E226E1CA81E1ACD5001E2434E646FF68` |
| TELFHASH | `t17431914c497813e457750da91adeff73e5a130df4a222e378e11ac6ea6bdc825d04c1c` |
| SSDEEP | `3072:gtOwEROo9j+5S04z+ZWQ3S+A+SjWjtnPqLL/5:gQGo8S04z9Q3S+WihPqLL/5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_037_469a2afd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "469a2afdd52e5ed8d8f7d2cff2dff24772d835bda148ee4191a48455987e3fb0"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:22:31"
  condition:
    hash.sha256(0, filesize) == "469a2afdd52e5ed8d8f7d2cff2dff24772d835bda148ee4191a48455987e3fb0"
}
```

### Sample 38: `d63b02a93ca056b4`

| Field | Value |
|---|---|
| SHA-256 | `d63b02a93ca056b43716bc911f9cbf0f527fc1ec55923fb28e6f9f4bf704382a` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-14 13:21:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cddc6de786d677593f0df4d8160f8400` |
| SHA-1 | `7217296f149ba4207553acca43fa2a77bed7ad10` |
| SHA-256 | `d63b02a93ca056b43716bc911f9cbf0f527fc1ec55923fb28e6f9f4bf704382a` |
| SHA3-384 | `1271567ed4c5c6982e4cef249673717d42cce6ea87218df888706dae54349487a004f505b35028f2ae347ea92c5bfda9` |
| TLSH | `T1E4D33A56BD419622C6D625B7FF1E438C372717B8D3EA72039D246F24278A8270F3B646` |
| TELFHASH | `t1ff710f66ff543adcabd180b582afa026a7fd359c133974868a19db4f4a82dc3712d413` |
| SSDEEP | `3072:c/g7CYYcZvvPM8bpwgRnRi2kEvuEYqpoMbV3tzwYi0:c/ofYSvXM8l4WWzqpoO9zwYi0` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_d63b02a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d63b02a93ca056b43716bc911f9cbf0f527fc1ec55923fb28e6f9f4bf704382a"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-14 13:21:27"
  condition:
    hash.sha256(0, filesize) == "d63b02a93ca056b43716bc911f9cbf0f527fc1ec55923fb28e6f9f4bf704382a"
}
```

### Sample 39: `71b8279163aaaba5`

| Field | Value |
|---|---|
| SHA-256 | `71b8279163aaaba59245ae4be261b16a154ccc5be2e97b64ed15ab56a5523e92` |
| Family label | `VisionBot` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-14 13:19:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6302e8afeed3b6581153abf1f47369e` |
| SHA-1 | `1057e286f08062b3c4e0d4c3f4aafc6bb67dafb6` |
| SHA-256 | `71b8279163aaaba59245ae4be261b16a154ccc5be2e97b64ed15ab56a5523e92` |
| SHA3-384 | `5dd4555c06476440083a2c69f2d320a441ffe3d0667c7fc006ad6e0c6a840a6dd19bf5507f722b79d12d622b8c7c1608` |
| TLSH | `T114661897B9C25942C4E83637BCBE81C433630EB99B8652666D05FE383EBE1D90E35714` |
| TELFHASH | `t134d05eb2cf5c238c73c04461994d136956d47efc27506f198e4e024e0a754ca34ce067` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:UWF2JcXX5PEM5tXoVOHuYTd9ZQ1OozYYe/+GUFhBlEg5EC:UWFZn2m4VyaLe/+VEC` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_039_71b82791
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71b8279163aaaba59245ae4be261b16a154ccc5be2e97b64ed15ab56a5523e92"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-14 13:19:19"
  condition:
    hash.sha256(0, filesize) == "71b8279163aaaba59245ae4be261b16a154ccc5be2e97b64ed15ab56a5523e92"
}
```

### Sample 40: `f604633ad2967e08`

| Field | Value |
|---|---|
| SHA-256 | `f604633ad2967e08a860602b7121b7b55bcb0682bb2ab256768a0f574c583aa1` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-14 13:18:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5ff4abb9118fe119a51ebbc0ce0d0fc0` |
| SHA-1 | `71deb1cc5732eeeeaa6ee7e6f47fd0e3bcf4f62a` |
| SHA-256 | `f604633ad2967e08a860602b7121b7b55bcb0682bb2ab256768a0f574c583aa1` |
| SHA3-384 | `1ecdeb803411a82cf6074014957e57938bfa4073d58fb8fa26d842f483bfad088adfdba7b69cd3f603fddc1f3052421a` |
| TLSH | `T126D35B45BD419A12C6D615B7FB1E828C3B2713B8D3DE72079D292F20678B82B0F3B546` |
| TELFHASH | `t1d7619817ef001f6c67ea40e540aaa41616ec34de272828a7ea1c9b4f1e83cd5743dc2f` |
| SSDEEP | `3072:Xv5kCjhag6cLgOzDgpjyBXYgApQHYorDmrtUTFYR/:XvHjUhmPCgOQ4orD8OTFYR/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_f604633a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f604633ad2967e08a860602b7121b7b55bcb0682bb2ab256768a0f574c583aa1"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-14 13:18:31"
  condition:
    hash.sha256(0, filesize) == "f604633ad2967e08a860602b7121b7b55bcb0682bb2ab256768a0f574c583aa1"
}
```

### Sample 41: `d77382c218ab6e99`

| Field | Value |
|---|---|
| SHA-256 | `d77382c218ab6e998f41ba0cbbee653c707b3f5752a370172851903b6a3d95c5` |
| Family label | `VisionBot` |
| File name | `5` |
| File type | `elf` |
| First seen | `2026-12-14 13:18:28` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5cc829810bce56d351abbd3c25fb05db` |
| SHA-1 | `0422b1831b2efdac8a32b03eaca3d8844387bc4a` |
| SHA-256 | `d77382c218ab6e998f41ba0cbbee653c707b3f5752a370172851903b6a3d95c5` |
| SHA3-384 | `65fb4fe2c62fc2acde022c03ffe839d346d8e0ea0da897678dc294c3745a5e26a0ffdef5c115f69c0e49755022f2b212` |
| TLSH | `T1C58533C018B210E74D550E2B6948201DB9F68126A717A87629D43EFFAF07F5E4B7A7C3` |
| SSDEEP | `49152:rwhKkYPS1QjHKi4iiQQOP3hiLX4KRlEeR:rw0wr/iiQQd74KRlEe` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_041_d77382c2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d77382c218ab6e998f41ba0cbbee653c707b3f5752a370172851903b6a3d95c5"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-14 13:18:28"
  condition:
    hash.sha256(0, filesize) == "d77382c218ab6e998f41ba0cbbee653c707b3f5752a370172851903b6a3d95c5"
}
```

### Sample 42: `ad230ddc3ec2d3ca`

| Field | Value |
|---|---|
| SHA-256 | `ad230ddc3ec2d3ca3f4ae168456b80a367feaf148dc7aefc445b6b8bf3314e21` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-14 13:15:30` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5be22ac8b33f5682f31ac0942b676829` |
| SHA-1 | `ee06ee6b8eaa5b1d19dceb16a49d14fd0e168972` |
| SHA-256 | `ad230ddc3ec2d3ca3f4ae168456b80a367feaf148dc7aefc445b6b8bf3314e21` |
| SHA3-384 | `961c6822e142331071106f2f0b23f8ba6d245b175bc821a72baf12b0cd93f010e2725ae15c87c08811ecb4f4869e23be` |
| TLSH | `T182E34A59BD805F11D9D235BAFE5E128E33131BB8E3EA71129D246B2463CB91B0F7B901` |
| TELFHASH | `t19741361aff550dbcb7d68564c2ed58266eb430581f251883966ddf0f8e43cc2711e812` |
| SSDEEP | `3072:9xTApPDmOKAyN0LDMgK+lg9bBDOMNFNkoKBaV/mNeSWLoMVvHYqLc6tE:9xEJDmi00LDMgK+lgrjkhBaV/mNe5LBW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_042_ad230ddc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad230ddc3ec2d3ca3f4ae168456b80a367feaf148dc7aefc445b6b8bf3314e21"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:15:30"
  condition:
    hash.sha256(0, filesize) == "ad230ddc3ec2d3ca3f4ae168456b80a367feaf148dc7aefc445b6b8bf3314e21"
}
```

### Sample 43: `447f59f590dbb574`

| Field | Value |
|---|---|
| SHA-256 | `447f59f590dbb574b19bfb0ad27ca67dccbcb0c30ab6314219770ba4eca94607` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-14 13:14:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `810f6d38568ea2f644769a97cb1fbc9c` |
| SHA-1 | `037ada72c4bbcfff657ab51c18992880d8c006c9` |
| SHA-256 | `447f59f590dbb574b19bfb0ad27ca67dccbcb0c30ab6314219770ba4eca94607` |
| SHA3-384 | `1ce743801b333b9f60e4987d366c032b9528252c15ea3d2501ddb98002facf0b8280b944d56c12a7c28f5965e2dc0e03` |
| TLSH | `T1EAD35B55BD419A12C6D51AB7FF1E428C372713B8D3EA72079D296F2063CB82B0E3B546` |
| TELFHASH | `t1a4710066fb543fdc77d9407943afa011bbf8319d232a348a862d974f4a82d93712d817` |
| SSDEEP | `3072:q6e6W8IRB00bceNg+ZtETteSgAinRjiOYvbcI9kx3cYia:q6HbIoI7NLtzJRm9vbc93cYia` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_447f59f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "447f59f590dbb574b19bfb0ad27ca67dccbcb0c30ab6314219770ba4eca94607"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-14 13:14:31"
  condition:
    hash.sha256(0, filesize) == "447f59f590dbb574b19bfb0ad27ca67dccbcb0c30ab6314219770ba4eca94607"
}
```

### Sample 44: `ce70c5f4e39e5513`

| Field | Value |
|---|---|
| SHA-256 | `ce70c5f4e39e5513dcba3f3ef8517c88affe6b0b8f39416594497e439d0e3a2f` |
| Family label | `VisionBot` |
| File name | `10` |
| File type | `elf` |
| First seen | `2026-12-14 13:13:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a21de3edf4a3eae307b888bf2e7042d2` |
| SHA-1 | `ae38e1179b14fca03710d21fa7692e7cfde66d8a` |
| SHA-256 | `ce70c5f4e39e5513dcba3f3ef8517c88affe6b0b8f39416594497e439d0e3a2f` |
| SHA3-384 | `3d14c500a70036231913f462719874376b473a50c780ca7fe39d165151b981a1d03ff1ef69785f80458674ab376def10` |
| TLSH | `T12C761965ADC22B26C1DC037845ED626A62503E454B91076327F4EBEC3B77B3CAF5AC48` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:gHKJp0vVREuqiHm7WfQakI88JYU5glbD7jqEg5E8:gqDwzEuqiHTDygE8` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_044_ce70c5f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce70c5f4e39e5513dcba3f3ef8517c88affe6b0b8f39416594497e439d0e3a2f"
    family = "VisionBot"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-14 13:13:32"
  condition:
    hash.sha256(0, filesize) == "ce70c5f4e39e5513dcba3f3ef8517c88affe6b0b8f39416594497e439d0e3a2f"
}
```

### Sample 45: `8170ef52054d2a82`

| Field | Value |
|---|---|
| SHA-256 | `8170ef52054d2a82b2bb82dda0cde9058d9ebc01a52d0a6d8571da1e9f44996b` |
| Family label | `Mirai` |
| File name | `zersh4` |
| File type | `elf` |
| First seen | `2026-12-14 13:13:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fe8f19ab1dbd1792aa4272e862eef214` |
| SHA-1 | `cb6d5ff7b8c55276b02be9b505941de827803705` |
| SHA-256 | `8170ef52054d2a82b2bb82dda0cde9058d9ebc01a52d0a6d8571da1e9f44996b` |
| SHA3-384 | `8e53597f2503c02bd77653a3e9e48b8e83d5fe9ddf1f94dd46270bfab9629f216868b4fc586fdb695d8e97b0b5db5920` |
| TLSH | `T185C3BF32CD680F98D0695A70B0B2DF399B23B5B4459B2EB694F5C53DA0C3E88B1457F8` |
| SSDEEP | `3072:W33UlyQ14j+Vc/P0iwe6uvjA+iQGY8hYqLxn:WnU0QCjYwP+xejq48hYqLxn` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_8170ef52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8170ef52054d2a82b2bb82dda0cde9058d9ebc01a52d0a6d8571da1e9f44996b"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-14 13:13:29"
  condition:
    hash.sha256(0, filesize) == "8170ef52054d2a82b2bb82dda0cde9058d9ebc01a52d0a6d8571da1e9f44996b"
}
```

### Sample 46: `77912c7296d34ff4`

| Field | Value |
|---|---|
| SHA-256 | `77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3` |
| Family label | `Mirai` |
| File name | `77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3` |
| File type | `elf` |
| First seen | `2026-12-14 13:12:38` |
| Reporter | `tc033` |
| Tags | `cowrie, elf, honeypot, mips, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cbf76ee80cd6b179fb8c9268e93021ca` |
| SHA-1 | `425744f9b27fb59ecbd4349baaa319c1a025856d` |
| SHA-256 | `77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3` |
| SHA3-384 | `e50d1716b7c55798608581b2705c7e528efaa2b581827c4531e593698f386e4593cb18f269ef52ee9bdddca40238b6c7` |
| TLSH | `T11331D21E6F801F37DE72CD32054B27512ACC942B716A63915334E960FD2FA55A7E3CA8` |
| SSDEEP | `24:uY23H/ki9mpHRWIixZuDa9mCt5lJL4mmlZ9GpeIgO/qM+UT5XZkt:kff2MpnuDW3l6df9HOScT5XZM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_77912c72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3"
    family = "Mirai"
    file_name = "77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3"
    file_type = "elf"
    first_seen = "2026-12-14 13:12:38"
  condition:
    hash.sha256(0, filesize) == "77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3"
}
```

### Sample 47: `1e43a3688cf924b2`

| Field | Value |
|---|---|
| SHA-256 | `1e43a3688cf924b238e50e78b75f1cc95383440824d527b555fb38dda821def5` |
| Family label | `AgentTesla` |
| File name | `ABOY.cmd` |
| File type | `cmd` |
| First seen | `2026-12-14 13:11:42` |
| Reporter | `James_inthe_box` |
| Tags | `AgentTesla, cmd, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e6a920e492f57b7d607844979ecb3bf6` |
| SHA-1 | `034abc543be34a26511e6f20c8c79d45d03eb3c1` |
| SHA-256 | `1e43a3688cf924b238e50e78b75f1cc95383440824d527b555fb38dda821def5` |
| SHA3-384 | `c7120dcf6acccdb476f575c89b276f5a0c6c815702f2b7c11ad9deacd1913eda85f3f9b18a6638f2f81003c042f12c64` |
| TLSH | `T1A1E42386704E1AA2BFA7D7908B7532197B75CC98E0A34484F707B7D88BF89F0F650958` |
| SSDEEP | `12288:Gp5mzVUdR3KaBWSDTrq96iSA9p9HvGTnrHw27uEbzObJUN6J+d7oVZZmmbEfZRt:Gp5mBcR9z7qorA9pFKrHw8bzUJUN6JYf` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `cmd`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_047_1e43a368
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e43a3688cf924b238e50e78b75f1cc95383440824d527b555fb38dda821def5"
    family = "AgentTesla"
    file_name = "ABOY.cmd"
    file_type = "cmd"
    first_seen = "2026-12-14 13:11:42"
  condition:
    hash.sha256(0, filesize) == "1e43a3688cf924b238e50e78b75f1cc95383440824d527b555fb38dda821def5"
}
```

### Sample 48: `da6f2efb0ce49943`

| Field | Value |
|---|---|
| SHA-256 | `da6f2efb0ce49943dc7a3c4b71b1ebd02a0ffe641eb9145a27dbf65fd8a2c5f2` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-14 13:11:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `569c0c2ac3b005d54f59d37824c1ec84` |
| SHA-1 | `28a15f7a56ec28a5612e53c714f61de6e1034cdf` |
| SHA-256 | `da6f2efb0ce49943dc7a3c4b71b1ebd02a0ffe641eb9145a27dbf65fd8a2c5f2` |
| SHA3-384 | `1f645134c1fec658cdb9872cd701b91c73738fbdcf4bddb720fa5660464f2d48c06a190e3a27b6476c772dad1cd2ef8b` |
| TLSH | `T1A6D37D05B7180943E1671EF03A3F27E1E7EA9AD010F0E689355EBB4A9276E360585FCD` |
| SSDEEP | `3072:BQHCVMiDHoW79CjMQKxk0qRheXwSiqL+vC:BQiVDH57sKxk0qRheXHiqL+vC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_da6f2efb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da6f2efb0ce49943dc7a3c4b71b1ebd02a0ffe641eb9145a27dbf65fd8a2c5f2"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-14 13:11:38"
  condition:
    hash.sha256(0, filesize) == "da6f2efb0ce49943dc7a3c4b71b1ebd02a0ffe641eb9145a27dbf65fd8a2c5f2"
}
```

### Sample 49: `576bf5e9feed57fd`

| Field | Value |
|---|---|
| SHA-256 | `576bf5e9feed57fd48daf3d51f4f4306d61a4c7594021a52c08319fa39a2850f` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-14 13:11:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a15a62381b3fe0d962708f2d547a412` |
| SHA-1 | `a0268129170d3595a204243db754d5701043443c` |
| SHA-256 | `576bf5e9feed57fd48daf3d51f4f4306d61a4c7594021a52c08319fa39a2850f` |
| SHA3-384 | `da79f2f2b2a9f28fc8d7009bfdedcc0df8326316bb94e7f33ca47de4869f4a21275fd2b9f74b9685f5dd7b8594b27a7a` |
| TLSH | `T1E7C38DCAE7C3D4F5E81A05713127F3339735E67A0055E987D7A8AD33ECA1642920A7AC` |
| TELFHASH | `t1344118fd9eb24cadbbc09807f29d6711de2da577343076ba09f2259036e60416339c39` |
| SSDEEP | `3072:SNwfBxJB2u/CgpojmbYQX43Id6clav4KErsqLSP:S6ph2SCgpojCzd6cVAqLSP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_576bf5e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "576bf5e9feed57fd48daf3d51f4f4306d61a4c7594021a52c08319fa39a2850f"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-14 13:11:35"
  condition:
    hash.sha256(0, filesize) == "576bf5e9feed57fd48daf3d51f4f4306d61a4c7594021a52c08319fa39a2850f"
}
```

### Sample 50: `e9773645462b7eed`

| Field | Value |
|---|---|
| SHA-256 | `e9773645462b7eedd1f64c87074aff4e3df95069394aac3a7d3802004d85cff4` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-14 13:10:45` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13fc6c246d6adbec04ad9989966dc210` |
| SHA-1 | `5b30909391510d3dac08ecaef2df5b681322ce53` |
| SHA-256 | `e9773645462b7eedd1f64c87074aff4e3df95069394aac3a7d3802004d85cff4` |
| SHA3-384 | `d6f331ba78f127a37d933f23bc78871acf9f2ccf1e1e02b1e287d9fa776593024bb72a9987621477b5460f26f988caa0` |
| TLSH | `T146D35B22BD7A0D2BC4D475B662E74331F1F2538624BC8A1D7DE10E8DEF696003257BA9` |
| SSDEEP | `1536:ei0DDt841Yu/ifP02akkPFCc1Ne23ZsBFhGd0XQZ4PiE78O3QxKGTtNx+t3NW55/:elH8rak3XFG6/WDxmNw4VqLdZs/e` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_050_e9773645
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9773645462b7eedd1f64c87074aff4e3df95069394aac3a7d3802004d85cff4"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:10:45"
  condition:
    hash.sha256(0, filesize) == "e9773645462b7eedd1f64c87074aff4e3df95069394aac3a7d3802004d85cff4"
}
```

### Sample 51: `e07cfc6cde12d56d`

| Field | Value |
|---|---|
| SHA-256 | `e07cfc6cde12d56d628f75d8159218fb0b8aecb2cdb3e370c2f3050ad36093b2` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-14 13:10:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `831ca4589d1ee65232b6ec000a583e3f` |
| SHA-1 | `a7acd373072650b7aaf92a845f0af41ae033f738` |
| SHA-256 | `e07cfc6cde12d56d628f75d8159218fb0b8aecb2cdb3e370c2f3050ad36093b2` |
| SHA3-384 | `670bb81394cd2b7f5e9c248c5b4701784bfbf30ec7bfbebe6394e43be9500a87d25b2f395efc39d89dd586dc32518150` |
| TLSH | `T174D37D05B7190943E1671EF03A3F27E1E7EA9AD010F0E689355EBB4A9276E360185FCD` |
| SSDEEP | `3072:BQHuHMiDHoW79CjMQKxk0qRheXwSiqL+vu:BQOHDH57sKxk0qRheXHiqL+vu` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_e07cfc6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e07cfc6cde12d56d628f75d8159218fb0b8aecb2cdb3e370c2f3050ad36093b2"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-14 13:10:42"
  condition:
    hash.sha256(0, filesize) == "e07cfc6cde12d56d628f75d8159218fb0b8aecb2cdb3e370c2f3050ad36093b2"
}
```

### Sample 52: `271af79ef6955f33`

| Field | Value |
|---|---|
| SHA-256 | `271af79ef6955f337bd08da8aa9541a2c26fb868cab15b99954884df9758e6cb` |
| Family label | `unknown` |
| File name | `agent-linux-amd64` |
| File type | `elf` |
| First seen | `2026-12-14 13:10:37` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0073450513dd3c0a01407a40731ee7fc` |
| SHA-1 | `9051fe278448c8e62b7095224c2da447240014ac` |
| SHA-256 | `271af79ef6955f337bd08da8aa9541a2c26fb868cab15b99954884df9758e6cb` |
| SHA3-384 | `7eb8c5640d253a3166120c97d5fa895400942708efa485b8950b77f1e68e2c0cd29bdc9e25c00ccf16fa113a8b246f40` |
| TLSH | `T1EB665A07EC9515E8C1AEE6348966A223BF717C8A1B3123D31B50F6293F37BD0A979354` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:gwe4+cjE/C5wc89IUAjvX6MX91kCK5XvcSrUO9mLYl0ngAXHIV2zjS7mhh+hEF8q:gwgcjGdIUAhUEMpS5SyF6XjEL` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_271af79e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "271af79ef6955f337bd08da8aa9541a2c26fb868cab15b99954884df9758e6cb"
    family = "unknown"
    file_name = "agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-14 13:10:37"
  condition:
    hash.sha256(0, filesize) == "271af79ef6955f337bd08da8aa9541a2c26fb868cab15b99954884df9758e6cb"
}
```

### Sample 53: `5850939dca32ef72`

| Field | Value |
|---|---|
| SHA-256 | `5850939dca32ef72d234933b9058399dff410c71a3b954502ae19ba061f5d4b0` |
| Family label | `Mirai` |
| File name | `jklmips` |
| File type | `elf` |
| First seen | `2026-12-14 13:09:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `50ee32399eaf33deaa84a22c72a17fca` |
| SHA-1 | `33d74c26171fbc85acc62d21f37bdec444686d53` |
| SHA-256 | `5850939dca32ef72d234933b9058399dff410c71a3b954502ae19ba061f5d4b0` |
| SHA3-384 | `c17e7b9adaea88046905cac7b88d951d1fecfb7b53f457e6e471ee75552e75fe545f1747bdabc5904b14f0221ee6e594` |
| TLSH | `T1B3F3D81E7E118F6DF76887344BB78B35A75933E626E1CA80E1ACD5001E2434E646FF68` |
| TELFHASH | `t1c731804c497813e057750da95adeff73e5a130df4a222e378e11ac6ea6bdc825d04c1c` |
| SSDEEP | `3072:WkPB1jrSLsttbK0ed5jfQ3SOp6Njsnxnk9qLL/Z:WYLrSqbK0edJQ3SOCg29qLL/Z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_5850939d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5850939dca32ef72d234933b9058399dff410c71a3b954502ae19ba061f5d4b0"
    family = "Mirai"
    file_name = "jklmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:09:32"
  condition:
    hash.sha256(0, filesize) == "5850939dca32ef72d234933b9058399dff410c71a3b954502ae19ba061f5d4b0"
}
```

### Sample 54: `f9cf889d2e817a08`

| Field | Value |
|---|---|
| SHA-256 | `f9cf889d2e817a0846410f6b84b4333575ef6665ee07d7477f6a3659ef2e1e77` |
| Family label | `Mirai` |
| File name | `nklmips` |
| File type | `elf` |
| First seen | `2026-12-14 13:08:29` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cc591fa1877c0c63ccf7008710ee0b06` |
| SHA-1 | `052d1b547a268d2644922ff5fd8df0f7968014fe` |
| SHA-256 | `f9cf889d2e817a0846410f6b84b4333575ef6665ee07d7477f6a3659ef2e1e77` |
| SHA3-384 | `8ee29c4349827fce7b19a60344a9a0245967510139eb7425ec20df31ce51d53dcd9fca3bb8ea26a4a310830ed2e22839` |
| TLSH | `T14EF3FA5E7E218F6DF368833147B38B35A75923D626E1D681D2ACD6011F2438D642FFA8` |
| TELFHASH | `t151218d1c497813e0a7350daa1bedff77e5a030de4a212e278e14a8bda67cd825e00c1c` |
| SSDEEP | `3072:u2nBOMVdSD7ikTc2o3eqD4UuIyhVsvm/qLAiRH:u2MMA7ikTxo3eqDN6se/qLAiR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_f9cf889d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9cf889d2e817a0846410f6b84b4333575ef6665ee07d7477f6a3659ef2e1e77"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:08:29"
  condition:
    hash.sha256(0, filesize) == "f9cf889d2e817a0846410f6b84b4333575ef6665ee07d7477f6a3659ef2e1e77"
}
```

### Sample 55: `663f891c026737c2`

| Field | Value |
|---|---|
| SHA-256 | `663f891c026737c2dcd07f90691f82279acb29ed928f1bbd3559cd22c1c908ad` |
| Family label | `Mirai` |
| File name | `nklm68k` |
| File type | `elf` |
| First seen | `2026-12-14 13:07:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `52f340f5141de8de754230f9b564af8b` |
| SHA-1 | `dd3fdbd11b1869803741d780132864aaf41730c4` |
| SHA-256 | `663f891c026737c2dcd07f90691f82279acb29ed928f1bbd3559cd22c1c908ad` |
| SHA3-384 | `1702c12313e8d2455fa4516f715aa65f60737086bd54557e9258975a67d2bb1d54f9475add3c15a7550578451ea2be5f` |
| TLSH | `T133D37BE6F400CE7EF80FD77B44530A09B631A3F516831A31626B7963E9361A44D77E8A` |
| SSDEEP | `3072:PQEhtY+xSrrkUfBzVCYi2/Hd5WWdam6e32v5TUTyReqLcmz:P7U4grkUfBzsYi2/95wmp2v5TAysqLc8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_055_663f891c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "663f891c026737c2dcd07f90691f82279acb29ed928f1bbd3559cd22c1c908ad"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:07:33"
  condition:
    hash.sha256(0, filesize) == "663f891c026737c2dcd07f90691f82279acb29ed928f1bbd3559cd22c1c908ad"
}
```

### Sample 56: `264dbab0fe4b8922`

| Field | Value |
|---|---|
| SHA-256 | `264dbab0fe4b8922e62bfce0c4242624f2167d923c614a565bd877669d3191ee` |
| Family label | `Mirai` |
| File name | `nabarm` |
| File type | `elf` |
| First seen | `2026-12-14 13:06:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b1b1d31433f6eeea417618b41c1e2f9` |
| SHA-1 | `0d9da99e7b8966c252c9956c0a275e44991aa29d` |
| SHA-256 | `264dbab0fe4b8922e62bfce0c4242624f2167d923c614a565bd877669d3191ee` |
| SHA3-384 | `0ccd1cf9230cccf6267866c815b0d34c6ab2321c332fab6d8fb8be7a497cbd853cd776b68bbb7d480a5e74d9843535ea` |
| TLSH | `T1BED35C45BC519A22C6D516B7FF1E428C3B2713B8D3EA72039D255F24638B82B0F7B646` |
| TELFHASH | `t1e771016aff542bdcabd584b582dfa016a6f9349c1339344aca0d9b4f4e42dd3312d817` |
| SSDEEP | `3072:fSCOUYtjnw+GMUoNg7IDlteSgAinRoakYPbcIR+xfEYia:fSCDYJwz8NMIgJRxTPbcDfEYia` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_264dbab0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "264dbab0fe4b8922e62bfce0c4242624f2167d923c614a565bd877669d3191ee"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-14 13:06:35"
  condition:
    hash.sha256(0, filesize) == "264dbab0fe4b8922e62bfce0c4242624f2167d923c614a565bd877669d3191ee"
}
```

### Sample 57: `9daa3cd019e569e9`

| Field | Value |
|---|---|
| SHA-256 | `9daa3cd019e569e98378ef3cdff548b684f4b7132a0caa728ffdcba978c1cb73` |
| Family label | `Mirai` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-14 13:06:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1591515c41e8e6637a251180e6a9cd6` |
| SHA-1 | `3da59bb107dd5e67b458938b47d7f8f18becf55b` |
| SHA-256 | `9daa3cd019e569e98378ef3cdff548b684f4b7132a0caa728ffdcba978c1cb73` |
| SHA3-384 | `b3bf6fffa3bb56a64dfb3df65317d1e9ef25169f6985fff44e774c0e3f18a61ce2d06d8d067083ae329b48efd21f6fc4` |
| TLSH | `T1DBE34A5ABD815B11D5D236BAFE5E528D33131BB8E3EA71129D205F2063CB91B0F7B902` |
| TELFHASH | `t11041742edf940dfcbbc8451492d5643f7ae130ad0b2418a7e668db2faa43cc27028c17` |
| SSDEEP | `3072:boGP/VHOyCuxEyCIE08i5nazDnlclmWauFRZ6h9tIr/D+jHnqLzuEl:sGnVHOLuxEyCIE08JmQWauFRZ6LtI2Hk` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_9daa3cd0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9daa3cd019e569e98378ef3cdff548b684f4b7132a0caa728ffdcba978c1cb73"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-14 13:06:32"
  condition:
    hash.sha256(0, filesize) == "9daa3cd019e569e98378ef3cdff548b684f4b7132a0caa728ffdcba978c1cb73"
}
```

### Sample 58: `6d4f1c2afa5c2738`

| Field | Value |
|---|---|
| SHA-256 | `6d4f1c2afa5c27381264b8ead977535904a4a191a061ac7720b0576a316e9671` |
| Family label | `AgentTesla` |
| File name | `Purchase Order PO-00001528.js` |
| File type | `js` |
| First seen | `2026-12-14 13:06:25` |
| Reporter | `James_inthe_box` |
| Tags | `AgentTesla, exe, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1bfbfbf48078673f310b2cf1c5b14ac1` |
| SHA-1 | `ced4de9bd4ca673595a65e0825fcc6faf1638c87` |
| SHA-256 | `6d4f1c2afa5c27381264b8ead977535904a4a191a061ac7720b0576a316e9671` |
| SHA3-384 | `cf3c45d45af891846054d4c4723d2772100ed49c689d79446e2c4e71d1ab12cd428e102219388823ed117927340686e0` |
| TLSH | `T13674C3C627FD1D54A17A4F0C64E92803F6E338E1BA78ECBF74AC085C4FA74825459B69` |
| SSDEEP | `3072:lId3V6L0k/rhOwK9iL8IlY79RlmpOl4wb:KKI/` |

#### Technical Assessment

- The sample is tracked as `AgentTesla` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AgentTesla_058_6d4f1c2a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d4f1c2afa5c27381264b8ead977535904a4a191a061ac7720b0576a316e9671"
    family = "AgentTesla"
    file_name = "Purchase Order PO-00001528.js"
    file_type = "js"
    first_seen = "2026-12-14 13:06:25"
  condition:
    hash.sha256(0, filesize) == "6d4f1c2afa5c27381264b8ead977535904a4a191a061ac7720b0576a316e9671"
}
```

### Sample 59: `f8b18f97020af2b4`

| Field | Value |
|---|---|
| SHA-256 | `f8b18f97020af2b4acdd4c204650cc1bd4a62322e5d58e12561edc951925a760` |
| Family label | `Mirai` |
| File name | `zerppc` |
| File type | `elf` |
| First seen | `2026-12-14 13:05:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9701e33d4e7a9bd4990812b351e874a` |
| SHA-1 | `bd89e0df366237ab9ba246610eea60c5ed356046` |
| SHA-256 | `f8b18f97020af2b4acdd4c204650cc1bd4a62322e5d58e12561edc951925a760` |
| SHA3-384 | `7222458f42cc40dffe3ab7201007d0795989e2eb7332ff3cc8d71bc270e58716f4dfc067874f5f812c3bd4f3c1c5d14d` |
| TLSH | `T146C38D45771C0983E1A75EF03B3F27D1E7EE9A9010F0E685355EBA4A9272E360486ECD` |
| SSDEEP | `3072:YJVAn4zRiRinZK3z/sXHZFRLkdaT5PaqLgCh:Ybe4F04ZK3z/sX5FRLkdGdaqLgCh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_f8b18f97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8b18f97020af2b4acdd4c204650cc1bd4a62322e5d58e12561edc951925a760"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-14 13:05:35"
  condition:
    hash.sha256(0, filesize) == "f8b18f97020af2b4acdd4c204650cc1bd4a62322e5d58e12561edc951925a760"
}
```

### Sample 60: `99c72b42bb2386c2`

| Field | Value |
|---|---|
| SHA-256 | `99c72b42bb2386c2c327ef36b3ca1598a1a11cf1dede2d25d6716195367d73b7` |
| Family label | `Mirai` |
| File name | `x86` |
| File type | `elf` |
| First seen | `2026-12-14 13:05:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c44315f66b76ac2320dcd58b25bf610d` |
| SHA-1 | `c0f8c64bd02aa22f770587458934ee5b8484ba98` |
| SHA-256 | `99c72b42bb2386c2c327ef36b3ca1598a1a11cf1dede2d25d6716195367d73b7` |
| SHA3-384 | `1be788386e5676cda9e3cac3dd79365fbf694088a0165f74e639e8f6c99b5f765e28e3927411ff3fe255d9dbfd368f70` |
| TLSH | `T10CC39ECAE7C3D4F5E8160571312BF3739731E27A0055E987D7A8AD33ECA1642960A7AC` |
| TELFHASH | `t1f541f5fd9e7218acbbc0a807f68e2b11de2d757b302076ba09b6155036e30415379c39` |
| SSDEEP | `3072:pRSpf8m9//2pKf+YQv43IN6clKfIKErsqLSP:pzmd/2pKKrN6cFAqLSP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_99c72b42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99c72b42bb2386c2c327ef36b3ca1598a1a11cf1dede2d25d6716195367d73b7"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-14 13:05:33"
  condition:
    hash.sha256(0, filesize) == "99c72b42bb2386c2c327ef36b3ca1598a1a11cf1dede2d25d6716195367d73b7"
}
```

### Sample 61: `b9e0277c4cfb2e7e`

| Field | Value |
|---|---|
| SHA-256 | `b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0` |
| Family label | `SalatStealer` |
| File name | `Stealthintel.exe` |
| File type | `exe` |
| First seen | `2026-12-14 13:05:21` |
| Reporter | `abuse_ch` |
| Tags | `exe, SalatStealer, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01ace8f9431fe71da20c76db33cdf6f6` |
| SHA-1 | `90b64075b062d241be20cf76cc40ed04c1bd7806` |
| SHA-256 | `b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0` |
| SHA3-384 | `c1199ea727bb100874b18a13b977f34d696fe668cbad34cc06ec5283cbb19c62e2c2f0d1b7a21882298a73d3339f3c2d` |
| IMPHASH | `929b4648e3739a83ea48fdec261ccbae` |
| TLSH | `T11A667D03F69581E8C0AEC178835B9773EA72B88D0A34B6AF1BD44B112F66F506F5D718` |
| SSDEEP | `98304:pbkWbllzkQMzU1Wf1E6qCw92L3MWDX6dZeFs7sgv8NoY6t37sa49kAe+8ojePoBg:XUe+dXQ73gVHTOcdjw` |

#### Technical Assessment

- The sample is tracked as `SalatStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SalatStealer_061_b9e0277c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0"
    family = "SalatStealer"
    file_name = "Stealthintel.exe"
    file_type = "exe"
    first_seen = "2026-12-14 13:05:21"
  condition:
    hash.sha256(0, filesize) == "b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0"
}
```

### Sample 62: `dc080c82ba8513c8`

| Field | Value |
|---|---|
| SHA-256 | `dc080c82ba8513c80ab08e644b929fea4905e14debc24866ed0fed99902fd878` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-14 13:04:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a085c63f5b6369ff7c9f3a0e644aaa2b` |
| SHA-1 | `2eb6bbce882eee9e4a08b3fa1189657a697d8055` |
| SHA-256 | `dc080c82ba8513c80ab08e644b929fea4905e14debc24866ed0fed99902fd878` |
| SHA3-384 | `75e992bbc2f751b6a52d9efaaa839627469284af64a3d5d802d682c0e0982f6f50687e774f3c25ffe7ab6793b534a290` |
| TLSH | `T136661897B8D25982C4E43677BCBE81C433630EB99B8A52566D05FE383EBE1D90E34714` |
| TELFHASH | `t161d05e598f4d27ccebd054e0445c02294ac47efc1350bf899e9e268a0a165cb309b454` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:iIzGefoKd8086nWMfLE4IiQBLmkdcwVbYdV99slEg5E/:1zAMWGLrkbYdP9AE/` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_062_dc080c82
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc080c82ba8513c80ab08e644b929fea4905e14debc24866ed0fed99902fd878"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-14 13:04:27"
  condition:
    hash.sha256(0, filesize) == "dc080c82ba8513c80ab08e644b929fea4905e14debc24866ed0fed99902fd878"
}
```

### Sample 63: `b348158da6a7159d`

| Field | Value |
|---|---|
| SHA-256 | `b348158da6a7159d9994189dd7c6b20ed7c6c7ee3c2b7af39da9d20bd4f23d98` |
| Family label | `VisionBot` |
| File name | `l4` |
| File type | `elf` |
| First seen | `2026-12-14 13:03:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `61bccf483ddebdf886d8a3333026f32c` |
| SHA-1 | `544913e0ce085750dc532055a50c04c019721049` |
| SHA-256 | `b348158da6a7159d9994189dd7c6b20ed7c6c7ee3c2b7af39da9d20bd4f23d98` |
| SHA3-384 | `235e6cf45ddc3e0f89f3658d6348c1d0571fc86ed337111869aafba571ce573e8e9cba1c251d1259a7a2564ed8650a37` |
| TLSH | `T10585334B664EDC79AB1C0B7ECCAD91870192205A81637DFCDB64EC28EEC7B0095A7D47` |
| SSDEEP | `49152:X5c/2gMUAdR7oCLiR3LtjLwHP09Tkp+qN5rdF:3g9gJLSjsH8I5rdF` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_063_b348158d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b348158da6a7159d9994189dd7c6b20ed7c6c7ee3c2b7af39da9d20bd4f23d98"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:42"
  condition:
    hash.sha256(0, filesize) == "b348158da6a7159d9994189dd7c6b20ed7c6c7ee3c2b7af39da9d20bd4f23d98"
}
```

### Sample 64: `c1e311f4232039aa`

| Field | Value |
|---|---|
| SHA-256 | `c1e311f4232039aae9f5e989b9d0120fb8dc9e46475c906034dc055ecbd48d95` |
| Family label | `Mirai` |
| File name | `jklm68k` |
| File type | `elf` |
| First seen | `2026-12-14 13:03:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb2e45d0e1778c97873ea6e146840fb8` |
| SHA-1 | `f34d3e33b619cfe813081fb2a55e0be51df5e3ef` |
| SHA-256 | `c1e311f4232039aae9f5e989b9d0120fb8dc9e46475c906034dc055ecbd48d95` |
| SHA3-384 | `eed93dd709f290879dd7e593d5ecd8f69c710c1f99a204ce9d77c3903dc85fc7ffe929c787d6a37a5b5619b5027c25c1` |
| TLSH | `T1C8D37BE6F501CE3EFC0FE73B81534A09B230A3B556C32A356167B967A8361A40977F85` |
| SSDEEP | `3072:SK3gYA0hPV4fIz/QYiaLdGFMkUSU9eaUKRH2G+qLwsJ:H3k0pV4fIzoYiaZGcSMeaUKB25qLwsJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_c1e311f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1e311f4232039aae9f5e989b9d0120fb8dc9e46475c906034dc055ecbd48d95"
    family = "Mirai"
    file_name = "jklm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:39"
  condition:
    hash.sha256(0, filesize) == "c1e311f4232039aae9f5e989b9d0120fb8dc9e46475c906034dc055ecbd48d95"
}
```

### Sample 65: `da6ac14757ffdf6d`

| Field | Value |
|---|---|
| SHA-256 | `da6ac14757ffdf6dba6487ee369c2745f982c0f48ad1733eca8f9c6afdeb47bf` |
| Family label | `Mirai` |
| File name | `nabarm6` |
| File type | `elf` |
| First seen | `2026-12-14 13:03:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `da97f28718657a84581567f463522911` |
| SHA-1 | `e765b93230854c9627882d3229c6302d5a01dbf4` |
| SHA-256 | `da6ac14757ffdf6dba6487ee369c2745f982c0f48ad1733eca8f9c6afdeb47bf` |
| SHA3-384 | `1f2332b53e7d8e89bfba7c039c87aa2589db2a3eb430372e849e4bc1aaaec2ac931bb6dd46d6e9427756ae67ab6aebec` |
| TLSH | `T1B2D32B56BD919B11D5C126B7FE1E528D33131BB8E3EE72129D246F24638B82B0F3B905` |
| TELFHASH | `t1e441447aeba40fdd53da819862d6602bd7fa316d1b353416ba2de74f8a01dc1342c403` |
| SSDEEP | `3072:iswDnxyilTiJIZks1QOsfNvtD4Zqo8yZa1EtGrSHpqLzX:isSnxrViJIZ/1QZsoovaCXHpqLzX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_da6ac147
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da6ac14757ffdf6dba6487ee369c2745f982c0f48ad1733eca8f9c6afdeb47bf"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:36"
  condition:
    hash.sha256(0, filesize) == "da6ac14757ffdf6dba6487ee369c2745f982c0f48ad1733eca8f9c6afdeb47bf"
}
```

### Sample 66: `a3b49381fa18ed61`

| Field | Value |
|---|---|
| SHA-256 | `a3b49381fa18ed611e8a96bc1cd383a7799fb9af5293b35c2604a908aa5d7d25` |
| Family label | `Mirai` |
| File name | `nklmpsl` |
| File type | `elf` |
| First seen | `2026-12-14 13:03:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `69c5b6e00ea74de24fa5b371131ab8eb` |
| SHA-1 | `01a2449c027b71447aee47afb87a7efa8000e168` |
| SHA-256 | `a3b49381fa18ed611e8a96bc1cd383a7799fb9af5293b35c2604a908aa5d7d25` |
| SHA3-384 | `5a0871600224ad98a7a8b9f82de5a838abbef8757aca10779ade38bbcbf916321c152006ddbc22ee9c1691a23aefc042` |
| TLSH | `T11DF32A09FF610FFBD86FCD3746A80B0624CC555622E87B793674D928F60A64B4AE3C64` |
| SSDEEP | `3072:Pl0K0EZ3OX0PvPtzmVVV2Tzc16vqL8W+:dBOkPvdml2TQ16vqL8W` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_a3b49381
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3b49381fa18ed611e8a96bc1cd383a7799fb9af5293b35c2604a908aa5d7d25"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:34"
  condition:
    hash.sha256(0, filesize) == "a3b49381fa18ed611e8a96bc1cd383a7799fb9af5293b35c2604a908aa5d7d25"
}
```

### Sample 67: `7ee6c9f49237db4f`

| Field | Value |
|---|---|
| SHA-256 | `7ee6c9f49237db4fd56c27f874df0b3e2381b51808fb2c2aba4ccf4d74e614ae` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-14 13:02:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b2e652377e6f72b75d1d4461927159b` |
| SHA-1 | `d841ab3e19c5bb4ea658f8f9244aee770a521a94` |
| SHA-256 | `7ee6c9f49237db4fd56c27f874df0b3e2381b51808fb2c2aba4ccf4d74e614ae` |
| SHA3-384 | `6f949dbe54c32cfdf14d2b73dddfb105a8d796e0c3f1e7ddf0b9acffd3fb236053a411a5be498de3a4e5d49d537cfd83` |
| TLSH | `T1A3D37C22BD7A1D1BC4D474B662E74331F1F6938524BC8A0D7DE20E8DEF656003297BA9` |
| SSDEEP | `1536:bXuDVUwIOYc+ikMPI66U39LAYzks16gm+/Z+lx83QZ4PVsM78O3v0Kmztax+t3N2:YJl6W1BImfV6ExmNwn8qLdsY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_7ee6c9f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ee6c9f49237db4fd56c27f874df0b3e2381b51808fb2c2aba4ccf4d74e614ae"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:02:34"
  condition:
    hash.sha256(0, filesize) == "7ee6c9f49237db4fd56c27f874df0b3e2381b51808fb2c2aba4ccf4d74e614ae"
}
```

### Sample 68: `bf745a6610dca5e3`

| Field | Value |
|---|---|
| SHA-256 | `bf745a6610dca5e34cd7e86a57dcc92b0de2eef80e0ddab58887966ee9596e95` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-14 13:02:31` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c85603fe76b8a0270201ab3d8dc9779` |
| SHA-1 | `c7378cdaf5fb09576f68b61c3c6ba0a28fa7ec88` |
| SHA-256 | `bf745a6610dca5e34cd7e86a57dcc92b0de2eef80e0ddab58887966ee9596e95` |
| SHA3-384 | `e8a070173de61bb78b988e8fc47515cd43ba61da009a7174bcc4074da2c0b6b6fbf4139b99d2eddd0c3e5bf4e6b6ef3c` |
| TLSH | `T13BD33B55BD919B11D5C126B7FE1E528D33131BB8E3EE72129E246F20638B86B0F3B905` |
| TELFHASH | `t189c01267fdd4afd88390801908d6a9608654f5ae032034da1358ae7d0c21996b009354` |
| SSDEEP | `3072:kQnNYoyQts9edKvThozCu/EMVtxOIqo8yZa1gt75nSHTqLzO:kQNYoFts9edKvNozCUkfovaGBQHTqLzO` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_bf745a66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf745a6610dca5e34cd7e86a57dcc92b0de2eef80e0ddab58887966ee9596e95"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-14 13:02:31"
  condition:
    hash.sha256(0, filesize) == "bf745a6610dca5e34cd7e86a57dcc92b0de2eef80e0ddab58887966ee9596e95"
}
```

### Sample 69: `8b61bf10b7a7fe7a`

| Field | Value |
|---|---|
| SHA-256 | `8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5` |
| Family label | `unknown` |
| File name | `python314.dll` |
| File type | `exe` |
| First seen | `2026-12-14 13:01:36` |
| Reporter | `SquiblydooBlog` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e14edd2ab433cd3910847901c2a11edb` |
| SHA-1 | `044230e527b26e526310747723181aa35c7850fb` |
| SHA-256 | `8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5` |
| SHA3-384 | `407e271ea7105d2823fde9b7aff55bd8becf01a787e0bd7120f5fe91c554a5a1a14c7bd42b62be1669a2d52bc0e71910` |
| IMPHASH | `db805b5f1402bb3a3f36978bef3eb6be` |
| TLSH | `T15B259D769A426334D815F6B95A14D032F286F1BC7B1FA172F8CE606A72025EC8B74DD3` |
| SSDEEP | `12288:S+DkxS20QTeglSS+sIbq2bDhb4/Km78gIyuSwr6wKsBrgdO3nmc5zfLTcMI8U+:rYjtlScB2bD9Ywfn7fLTcO` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_8b61bf10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5"
    family = "unknown"
    file_name = "python314.dll"
    file_type = "exe"
    first_seen = "2026-12-14 13:01:36"
  condition:
    hash.sha256(0, filesize) == "8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5"
}
```

### Sample 70: `b238959c32ad4bdb`

| Field | Value |
|---|---|
| SHA-256 | `b238959c32ad4bdb322a16488fbd65d510f42d59db169208f08d617599c0c6de` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-14 13:01:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dbb3708f7258db943bd22701482b641b` |
| SHA-1 | `6a19d1dd0db3b1ef5435e87ffa81db97c0a3c258` |
| SHA-256 | `b238959c32ad4bdb322a16488fbd65d510f42d59db169208f08d617599c0c6de` |
| SHA3-384 | `2473bd5b19d04f49d7ddf08558c46c6a127ad3033c5f5447326eef67169a844799ec722721d22f0fdcf8ac8a522c7141` |
| TLSH | `T155D37BE6F501CE3EFC0FE77B41534609B231A3B506C32A352267B967E9361A40973E89` |
| SSDEEP | `3072:Fe8OcBB+GoYD0Wd0tNTVwfkv7YYiSsdONsUgaU5eKoCdv2aTqLw8e:l+GdD0WdgpVwfkvsYiSsOYageKoCF2Ul` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_b238959c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b238959c32ad4bdb322a16488fbd65d510f42d59db169208f08d617599c0c6de"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:01:34"
  condition:
    hash.sha256(0, filesize) == "b238959c32ad4bdb322a16488fbd65d510f42d59db169208f08d617599c0c6de"
}
```

### Sample 71: `6f58e41b8ccb836f`

| Field | Value |
|---|---|
| SHA-256 | `6f58e41b8ccb836f9479175267fbdf557b4fdda17cee96f9fda6ce2535d0dcad` |
| Family label | `Mirai` |
| File name | `nklarm7` |
| File type | `elf` |
| First seen | `2026-12-14 13:00:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `52229e46f964bab5f14a4411bb85f67e` |
| SHA-1 | `2f033b06c6a7e5e77d8959309b06ca2f1ad3cc9a` |
| SHA-256 | `6f58e41b8ccb836f9479175267fbdf557b4fdda17cee96f9fda6ce2535d0dcad` |
| SHA3-384 | `ea03d4f57f3977bf927e2d53cf484ecda6c3c386b56c9dc735fa6049ac68c93777588b775c3b0759f2dcf37cbca2ede5` |
| TLSH | `T118E34A59BD819F11D5D535BAFE5E128E33131BB8E3EA71129D242B2463CB81B0F7B902` |
| TELFHASH | `t13cc0c911fa4544ace6104840c2b6662b64b0e1b7172829e59849aa5ad6a39969105203` |
| SSDEEP | `3072:gAkQLryyViu7xL9ZypRyWq5KsSprhkoKBa5/mNemWLoEBhHhqLcn:gABLrDVF7xL9ZypBpFkhBa5/mNelLjHH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_6f58e41b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f58e41b8ccb836f9479175267fbdf557b4fdda17cee96f9fda6ce2535d0dcad"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:00:43"
  condition:
    hash.sha256(0, filesize) == "6f58e41b8ccb836f9479175267fbdf557b4fdda17cee96f9fda6ce2535d0dcad"
}
```

### Sample 72: `124a2eb744477394`

| Field | Value |
|---|---|
| SHA-256 | `124a2eb7444773943e42a46f21b34d1360e8e33ed5b26c39b102a5df6d0155f0` |
| Family label | `Mirai` |
| File name | `jklarm7` |
| File type | `elf` |
| First seen | `2026-12-14 13:00:39` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `733ba1d3fce11ab65a851ad6db80225f` |
| SHA-1 | `28f6d5e1bb2bbcff0a4244f0075bc25725870da4` |
| SHA-256 | `124a2eb7444773943e42a46f21b34d1360e8e33ed5b26c39b102a5df6d0155f0` |
| SHA3-384 | `2236f5d18c102141665c42f98b4d5efa993fa04c2ceef5125a68b1c85670d1b85701c1a1c16bb3b1b91337a747ec5ab4` |
| TLSH | `T110E34A5ABD819B11D5D635BAFE1E528D33131BB8E3EA71029D246F2063CB91B0F7B901` |
| TELFHASH | `t192c01205df0189fcb7519844d0d7b95ba1f0e2fa260518955d8dae43a9e2cd76140a17` |
| SSDEEP | `3072:d+agB7yb8cRw2ALJhKut97YvYlmWauFRZ699tIrwXwjHnqLzd:d+7B7S8cRw2ALJ2gQWauFRZ6/tIVHnqN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_124a2eb7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "124a2eb7444773943e42a46f21b34d1360e8e33ed5b26c39b102a5df6d0155f0"
    family = "Mirai"
    file_name = "jklarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:00:39"
  condition:
    hash.sha256(0, filesize) == "124a2eb7444773943e42a46f21b34d1360e8e33ed5b26c39b102a5df6d0155f0"
}
```

### Sample 73: `e5255f6e39894e61`

| Field | Value |
|---|---|
| SHA-256 | `e5255f6e39894e614dbdd5bb0ae27a9030d6260838e156da4152e58fceae9c07` |
| Family label | `VisionBot` |
| File name | `l13` |
| File type | `elf` |
| First seen | `2026-12-14 12:59:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9cb45b75b80afdc4f23651c622a93e03` |
| SHA-1 | `11c00390080901c48edee2c96f4fb5b331dcd99c` |
| SHA-256 | `e5255f6e39894e614dbdd5bb0ae27a9030d6260838e156da4152e58fceae9c07` |
| SHA3-384 | `d49ec004dbe48f74179c60dba2c1ee3eb1f86c7e7c962529d2216f1e574c4ddce622da813f8cc5e98d9e18f8a380cdd4` |
| TLSH | `T1ED66F6C1ED91D24AC63D6D31EFEAEFD8D2262E315D885A4AC9D8F73E5CB214480F54A0` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:WMMGjKWabarVvhzaZiw4x+2fSSu77c6OU30EcmJvgDQ7NCDXzGAo1HHDt5Ez:WMMGjKWabaZvNaZgDQiCx1nDjEz` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_073_e5255f6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e5255f6e39894e614dbdd5bb0ae27a9030d6260838e156da4152e58fceae9c07"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:43"
  condition:
    hash.sha256(0, filesize) == "e5255f6e39894e614dbdd5bb0ae27a9030d6260838e156da4152e58fceae9c07"
}
```

### Sample 74: `e038fd0dfbc1cc3a`

| Field | Value |
|---|---|
| SHA-256 | `e038fd0dfbc1cc3a938fcf09e89097a67e631622c4130bc031521ea1138c2e89` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 12:59:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d528ef5a9f8d8d11d4c6477bb3c98743` |
| SHA-1 | `11165f41ad5ebb7eaa6aba2b906e77688ead0db1` |
| SHA-256 | `e038fd0dfbc1cc3a938fcf09e89097a67e631622c4130bc031521ea1138c2e89` |
| SHA3-384 | `6885bd2e4887c967eb92770af89fca77bcb1460b440c4b30121950141204fda0fadbf4aec8626828054401134045b9dc` |
| TLSH | `T1E0556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSR:SDjxB4m5n8XlaPWi+d+a4TjxQP4T` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_e038fd0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e038fd0dfbc1cc3a938fcf09e89097a67e631622c4130bc031521ea1138c2e89"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:40"
  condition:
    hash.sha256(0, filesize) == "e038fd0dfbc1cc3a938fcf09e89097a67e631622c4130bc031521ea1138c2e89"
}
```

### Sample 75: `82ebf877baff40eb`

| Field | Value |
|---|---|
| SHA-256 | `82ebf877baff40eb4499c8f63b4f68d8ee025a31fa1a12ba07194c416808f8a8` |
| Family label | `Mirai` |
| File name | `splmpsl` |
| File type | `elf` |
| First seen | `2026-12-14 12:59:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e00bcc6e0a2e7477b8ba0119740fe9e` |
| SHA-1 | `4f4da66433a2a9ade5c36df889f47603d00dc389` |
| SHA-256 | `82ebf877baff40eb4499c8f63b4f68d8ee025a31fa1a12ba07194c416808f8a8` |
| SHA3-384 | `b75c11c8bb57da58d3daef6e08a5e1b4a217f3a5ac46fec248dc1f96a0a007b3ad8a2d6b9dc9538123de376d7b427c9e` |
| TLSH | `T11804180ABF210FFBD86FDD3746E80B16258D555322B87B793674C928F64A60B09E3C64` |
| SSDEEP | `3072:7qrGssorZ7d7pdznPtqEzXCp4iX+P2vqLvr:7OZBpF4EzXJiX+2vqLvr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_82ebf877
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82ebf877baff40eb4499c8f63b4f68d8ee025a31fa1a12ba07194c416808f8a8"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:37"
  condition:
    hash.sha256(0, filesize) == "82ebf877baff40eb4499c8f63b4f68d8ee025a31fa1a12ba07194c416808f8a8"
}
```

### Sample 76: `b64a5f666c13cc56`

| Field | Value |
|---|---|
| SHA-256 | `b64a5f666c13cc568fd1053cd2030a9d5aa1dea8f1d472c072c809a11a0aa5b2` |
| Family label | `Mirai` |
| File name | `jklarm6` |
| File type | `elf` |
| First seen | `2026-12-14 12:59:34` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a8c739bde6e58d2a66b4857c5f268a0` |
| SHA-1 | `7adf4dd9bf91a6898fd160c81276f9dbf3b8300d` |
| SHA-256 | `b64a5f666c13cc568fd1053cd2030a9d5aa1dea8f1d472c072c809a11a0aa5b2` |
| SHA3-384 | `1a4a3a66af90e6d33d6f77fec89810594b9362a35701888b990d06c3b656fb00ada81da185c42d8f34069152bbf10be1` |
| TLSH | `T133D33B56BD919B11D5C126B7FE1E528D33131BB8E3EE72129D246F20638B82B0F7B905` |
| TELFHASH | `t169415526ffa41fdca3c98109929d902a9af8317d1b2a2c52b73d975f9d02dc2342d427` |
| SSDEEP | `3072:QMowPXDOyn2+Jc6sAyQyhDrtUeGqo8yZa1st/5TSHOqLzJ:/o2DO+2+Jc6sAyhLBovaKqHOqLzJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_b64a5f66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b64a5f666c13cc568fd1053cd2030a9d5aa1dea8f1d472c072c809a11a0aa5b2"
    family = "Mirai"
    file_name = "jklarm6"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:34"
  condition:
    hash.sha256(0, filesize) == "b64a5f666c13cc568fd1053cd2030a9d5aa1dea8f1d472c072c809a11a0aa5b2"
}
```

### Sample 77: `9e1e606e2a76d13f`

| Field | Value |
|---|---|
| SHA-256 | `9e1e606e2a76d13fb1ce05dc727b2004c728c7cbaddd049bc649e1fd447eb25d` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-14 12:59:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bfe5318108616f410740ab19a148cb11` |
| SHA-1 | `e59b8c22f04d98ff324c6820007db9129ee60fbb` |
| SHA-256 | `9e1e606e2a76d13fb1ce05dc727b2004c728c7cbaddd049bc649e1fd447eb25d` |
| SHA3-384 | `d6036054a96efccba81d01548df110e1aa7809b065d9ad33b1eff7ad62a503ed098e26b526bfe5993089e3ef54dd180e` |
| TLSH | `T1D6D32B55BD919B11D5C226B7FE1E528E33131BB8E3EE72129D245F60638B82B0F3B905` |
| TELFHASH | `t18b417352dfa40dfc4bd681acd19964155ae931bd1b291843ff2ddb0f8a82ed2703c807` |
| SSDEEP | `3072:8lWowuHtAylS9N4jN3mApf1l8tsm+Hm/ZaOrl5ePHaWqLcG:8lWhuHKkS9N4jN3T8f8mhaYSHaWqLcG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_9e1e606e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e1e606e2a76d13fb1ce05dc727b2004c728c7cbaddd049bc649e1fd447eb25d"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:32"
  condition:
    hash.sha256(0, filesize) == "9e1e606e2a76d13fb1ce05dc727b2004c728c7cbaddd049bc649e1fd447eb25d"
}
```

### Sample 78: `dd156307b8d717cd`

| Field | Value |
|---|---|
| SHA-256 | `dd156307b8d717cdc8b4b68b9ded2454115b06ead1fbb6dca354cebaa1971941` |
| Family label | `unknown` |
| File name | `.u` |
| File type | `elf` |
| First seen | `2026-12-14 12:59:08` |
| Reporter | `Jerry1113` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `baa05e4ac84f9dcfa7dd33e0ff72a553` |
| SHA-1 | `5fefcb9b7b2cb8a91bdc686673fd26a05914a2d9` |
| SHA-256 | `dd156307b8d717cdc8b4b68b9ded2454115b06ead1fbb6dca354cebaa1971941` |
| SHA3-384 | `16f0b4cad989aab9e5faae4f6722a89f79fb7ebfae03850311ca89224258d812b742757b29d619e7cd3766d89899e668` |
| TLSH | `T197E2D6E4BAAEB051DACEEEFCBB229294B12AF2458785C975AD018782C5C53F4CF50171` |
| SSDEEP | `768:MsnHq97v4QDBqYfW8cuAQB7NSNEZUMAIIPbT1KM5+a:MsnHqJvTDBqTuA87NSypAvPbToc+a` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_dd156307
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd156307b8d717cdc8b4b68b9ded2454115b06ead1fbb6dca354cebaa1971941"
    family = "unknown"
    file_name = ".u"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:08"
  condition:
    hash.sha256(0, filesize) == "dd156307b8d717cdc8b4b68b9ded2454115b06ead1fbb6dca354cebaa1971941"
}
```

### Sample 79: `eac9846387bd6477`

| Field | Value |
|---|---|
| SHA-256 | `eac9846387bd64779501f522b94a5b606e2293759083a3a3437031e61ef8ab3a` |
| Family label | `Mirai` |
| File name | `sh4` |
| File type | `elf` |
| First seen | `2026-12-14 12:58:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `32a72633928592a43a8646056edc0572` |
| SHA-1 | `98b943b2398157387c8a54981fd1c21e17d6214a` |
| SHA-256 | `eac9846387bd64779501f522b94a5b606e2293759083a3a3437031e61ef8ab3a` |
| SHA3-384 | `802992f508327c71810475a7b5fa91aaa68897a7081f41e664e462a592ec580f8f3f742e1077e07dd57602376b16438e` |
| TLSH | `T133C3CF33CA691E98D0585A70B0F5DF398F23A1E449875FB658E4C77E5083E84B2897F8` |
| SSDEEP | `3072:imC3LHpGNcCy0fGiknsMpDkBidZs2qLCG:PCTe9yFxsM+EZs2qLCG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_eac98463
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eac9846387bd64779501f522b94a5b606e2293759083a3a3437031e61ef8ab3a"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-14 12:58:38"
  condition:
    hash.sha256(0, filesize) == "eac9846387bd64779501f522b94a5b606e2293759083a3a3437031e61ef8ab3a"
}
```

### Sample 80: `03440bcf60fffa8e`

| Field | Value |
|---|---|
| SHA-256 | `03440bcf60fffa8e8ff7d8fec8ce12d6e3fece9de96e4520685ba0764d8b5108` |
| Family label | `VisionBot` |
| File name | `11` |
| File type | `elf` |
| First seen | `2026-12-14 12:58:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3e50b385b175c46f0a7132d836e25bcd` |
| SHA-1 | `091a5f8e3e2a773cd01caa04ef6979c61016ac50` |
| SHA-256 | `03440bcf60fffa8e8ff7d8fec8ce12d6e3fece9de96e4520685ba0764d8b5108` |
| SHA3-384 | `3490edba8de8d5614c202d2eb296ee2ad04ada9dd63983bea00b204ec347265873441e265ffb27ac951a21125c08c90b` |
| TLSH | `T11F666B81FB08A126DA4B0A7248A30F60B3916D46C2F4C96F4309F76F59B16F7694FED4` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:vus8t9dsC9PRyekX5DE+f9ggd/gfVnEjE0:CXeCNwe65DEEratnf0` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_080_03440bcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03440bcf60fffa8e8ff7d8fec8ce12d6e3fece9de96e4520685ba0764d8b5108"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-14 12:58:35"
  condition:
    hash.sha256(0, filesize) == "03440bcf60fffa8e8ff7d8fec8ce12d6e3fece9de96e4520685ba0764d8b5108"
}
```

### Sample 81: `98d6f54343334c38`

| Field | Value |
|---|---|
| SHA-256 | `98d6f54343334c387e7ce004d2f7d7683ac6f67884a6a409a42ab632ea65af29` |
| Family label | `Mirai` |
| File name | `zermpsl` |
| File type | `elf` |
| First seen | `2026-12-14 12:57:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f95dabbbff9bfad0afa78b98f3dc9da9` |
| SHA-1 | `58d696e64e49eeacb70317c0380f426ecac0a5c7` |
| SHA-256 | `98d6f54343334c387e7ce004d2f7d7683ac6f67884a6a409a42ab632ea65af29` |
| SHA3-384 | `2689077fac2f07e3e7a051599a44ac528a5103d912a7134a8bb8522224246f4f712f7ca4e9977a448e93f20a1d063a9c` |
| TLSH | `T123F32A09FF610FFBD86FCD3746A80B06348C555222E87B793674D928F64A64B4AE3C64` |
| SSDEEP | `3072:fb6hq0EwBejQ8eoPtY81UQfpMnmvqL8W:zQBe88eoS8Tf+nmvqL8W` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_98d6f543
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98d6f54343334c387e7ce004d2f7d7683ac6f67884a6a409a42ab632ea65af29"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:43"
  condition:
    hash.sha256(0, filesize) == "98d6f54343334c387e7ce004d2f7d7683ac6f67884a6a409a42ab632ea65af29"
}
```

### Sample 82: `a358582ca1fdf28d`

| Field | Value |
|---|---|
| SHA-256 | `a358582ca1fdf28db54307e3f566b0478cef35e4478e0b8cb088eff6f7a45c5c` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-14 12:57:41` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `90dbb6fbeaf2ac63abb784b0dc320a1e` |
| SHA-1 | `69e31f54d14052639f601a5964e70125e0c8f1d4` |
| SHA-256 | `a358582ca1fdf28db54307e3f566b0478cef35e4478e0b8cb088eff6f7a45c5c` |
| SHA3-384 | `80ee61b803cabe7146b4760c7dc5d5317ebaa895746db8dc5bc64ccff57277d77b02968c69d8b1a30ab1f405ee5199c5` |
| TLSH | `T127D37CE6F401CE3EFC0EE77B80534608B234A3B555822B366267B967EC761A40977F85` |
| SSDEEP | `3072:UiOw/KzZc9fmkRXYiiCdwd8Xd+u9V2Xtfd9ywmqLc+l:n/Im9fmkNYiiaw6+Q2XtfPyfqLc+l` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_a358582c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a358582ca1fdf28db54307e3f566b0478cef35e4478e0b8cb088eff6f7a45c5c"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:41"
  condition:
    hash.sha256(0, filesize) == "a358582ca1fdf28db54307e3f566b0478cef35e4478e0b8cb088eff6f7a45c5c"
}
```

### Sample 83: `8987cab70a53a47f`

| Field | Value |
|---|---|
| SHA-256 | `8987cab70a53a47f6d01d0a6aac5c0de52d1ac95fbda41d27b3513877f05e291` |
| Family label | `Mirai` |
| File name | `jklarm5` |
| File type | `elf` |
| First seen | `2026-12-14 12:57:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2ddedb045f5ed65a4f062bb48a4fe33` |
| SHA-1 | `8dca45aa1056d360e5b4d1ec5597716f497d8ce1` |
| SHA-256 | `8987cab70a53a47f6d01d0a6aac5c0de52d1ac95fbda41d27b3513877f05e291` |
| SHA3-384 | `0911aa3ca214708368c1187342375f90dc399b7b652eb10eb8affc4b94cf33723dcf31cb479245fcb3adfdacda6ea0ae` |
| TLSH | `T127D34B55BD429612C6D626B7FF1E428C372717B8D3EA72039E256F20238B8670F3B546` |
| TELFHASH | `t19a711126ff903ecca7d9806942afa412a7e835dc5729348b8a3d9b4f4a43cd7702d417` |
| SSDEEP | `3072:czdXdBTjMgnq8tDmPRW4i2k4R4+YMtfGiALnNYioK:czR7TwUq8ptSONMtfKnNYioK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_8987cab7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8987cab70a53a47f6d01d0a6aac5c0de52d1ac95fbda41d27b3513877f05e291"
    family = "Mirai"
    file_name = "jklarm5"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:38"
  condition:
    hash.sha256(0, filesize) == "8987cab70a53a47f6d01d0a6aac5c0de52d1ac95fbda41d27b3513877f05e291"
}
```

### Sample 84: `ad5d01abd8c42ed0`

| Field | Value |
|---|---|
| SHA-256 | `ad5d01abd8c42ed0d18fea4703d5628ceac5bb959ff6a3860a5943c108d75010` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-14 12:57:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b2d6c6065a421e2de89c46c2eb5e4d1` |
| SHA-1 | `c44d00fc913228ee046c8cc15e84ad74e1d9a8ee` |
| SHA-256 | `ad5d01abd8c42ed0d18fea4703d5628ceac5bb959ff6a3860a5943c108d75010` |
| SHA3-384 | `0890daeee98a99c5692f0ee4c376433baedbab48316f7ca3268da1060cf17a538f76ebc6d4aa1ef35d076adf6e1cb0df` |
| TLSH | `T1CBD38D45771C0983E1A75EB03B3F27D1E3EE99D021F4E685255EBB4A9232E360186ECD` |
| SSDEEP | `3072:s8OLtFWSGRcT8FWLUZlWfHcLk6a48qLg87t:s9ZFwRQOoUZlQHcLk6v8qLg85` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_ad5d01ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad5d01abd8c42ed0d18fea4703d5628ceac5bb959ff6a3860a5943c108d75010"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:36"
  condition:
    hash.sha256(0, filesize) == "ad5d01abd8c42ed0d18fea4703d5628ceac5bb959ff6a3860a5943c108d75010"
}
```

### Sample 85: `027db182443a46f7`

| Field | Value |
|---|---|
| SHA-256 | `027db182443a46f7f55f1c7117b90e578494c212e44a89b17a50bc956bf4377a` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-14 12:57:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9829e77a9afadffe53a169e378f619d3` |
| SHA-1 | `b40e61966a7d93b776e90e3d7bb3bd32dc1379c2` |
| SHA-256 | `027db182443a46f7f55f1c7117b90e578494c212e44a89b17a50bc956bf4377a` |
| SHA3-384 | `da0d348332c9ce2055af65b6f90bd5380a18f98d69ed177dfd19dc71cb33e675917fb4a2af2afaaba97a6c0929c0f341` |
| TLSH | `T11CD35B54BD519A22C6D516B7FF1E428C3B2713B8D2EA32079D296F24738B8270F3B546` |
| TELFHASH | `t15f615555df401aac67ce80d951fe701552f830de131e2896a72e574f4d92dc6743c827` |
| SSDEEP | `3072:26Lqr3qhRNUqft+gmg0syBXYUFGjxY+eZKwLSxYR7:26Lw3qwTJCUQj6+eZ/SxYR7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_027db182
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "027db182443a46f7f55f1c7117b90e578494c212e44a89b17a50bc956bf4377a"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:33"
  condition:
    hash.sha256(0, filesize) == "027db182443a46f7f55f1c7117b90e578494c212e44a89b17a50bc956bf4377a"
}
```

### Sample 86: `8f3de2d0620318ab`

| Field | Value |
|---|---|
| SHA-256 | `8f3de2d0620318ab1c2c077310d161d81a1621fe76fbb2182916c79daa194e94` |
| Family label | `Mirai` |
| File name | `kla.sh` |
| File type | `sh` |
| First seen | `2026-12-14 12:56:49` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0309c8749a4d815c5b60ce104dd7f2f0` |
| SHA-1 | `30a87c7a2ad52cd645d341b778ae8533f98fb36d` |
| SHA-256 | `8f3de2d0620318ab1c2c077310d161d81a1621fe76fbb2182916c79daa194e94` |
| SHA3-384 | `e88410c4d96dc7a0b0e4d036f1eff9c8c41e3b2496db03dab4daec76c3972b1c6fc91a0b3dc334e4f33229fba5a2b7a6` |
| TLSH | `T1A65132A1F4794B33AECA2E39DBD628950143341B22323814747FF5543FB8527B527A3A` |
| SSDEEP | `48:ishK00Kv1v4YFYEnJgqtsEfwvC2V9m0IN+NbDWJ81W:9jUuyuY1WSw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_8f3de2d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f3de2d0620318ab1c2c077310d161d81a1621fe76fbb2182916c79daa194e94"
    family = "Mirai"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-14 12:56:49"
  condition:
    hash.sha256(0, filesize) == "8f3de2d0620318ab1c2c077310d161d81a1621fe76fbb2182916c79daa194e94"
}
```

### Sample 87: `556be5282a16e4d7`

| Field | Value |
|---|---|
| SHA-256 | `556be5282a16e4d715b5afee65db33fa21784d9dbc6e7ba97dd49448ddedd890` |
| Family label | `Mirai` |
| File name | `nklarm6` |
| File type | `elf` |
| First seen | `2026-12-14 12:56:45` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd1b97175e1f0b578a2686a038e94a99` |
| SHA-1 | `2876d07b533ff9604a018764140b50e904811d8c` |
| SHA-256 | `556be5282a16e4d715b5afee65db33fa21784d9dbc6e7ba97dd49448ddedd890` |
| SHA3-384 | `f63af067d875f37031b37b98a57ca59605bd48982de7b1053c0c8593669d99dc3fb7603eb323609db8c94221049cd947` |
| TLSH | `T118D33C55BD919B11D5D126BAFE2E124E33131BBCE3EE72129D245B20638B82B0F7B905` |
| TELFHASH | `t1bd41531adfa00edc53d68948d1cdb4156bec31fd2b397842b61d4b9f4a22dd17438507` |
| SSDEEP | `3072:TVuVGX4eHqylbEvbmNIQQy/OtaYzvK/vaQ5/lR3vHdqLc+:TVuA4eHqgbEvbmNIzT7Kna+/rHdqLc+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_556be528
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "556be5282a16e4d715b5afee65db33fa21784d9dbc6e7ba97dd49448ddedd890"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:45"
  condition:
    hash.sha256(0, filesize) == "556be5282a16e4d715b5afee65db33fa21784d9dbc6e7ba97dd49448ddedd890"
}
```

### Sample 88: `1ae6ad622755e0f4`

| Field | Value |
|---|---|
| SHA-256 | `1ae6ad622755e0f4ff92c74406cbdaf626733141724a11d179c468d02e520547` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 12:56:42` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c5b0807a1804b427135361df67e2fb6a` |
| SHA-1 | `0ecf5214d16fd5684aba9a747dc3189f11ce6d74` |
| SHA-256 | `1ae6ad622755e0f4ff92c74406cbdaf626733141724a11d179c468d02e520547` |
| SHA3-384 | `c718405d50936d18c7a5ad7f43adc9c889b881da46e28a9cbc147e6634d7f20d9c8c9b2714532b76bb442b2f703d4c37` |
| TLSH | `T184556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSo:SDjxB4m5n8XlaPWi+d+a4TjxQP4m` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_088_1ae6ad62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ae6ad622755e0f4ff92c74406cbdaf626733141724a11d179c468d02e520547"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:42"
  condition:
    hash.sha256(0, filesize) == "1ae6ad622755e0f4ff92c74406cbdaf626733141724a11d179c468d02e520547"
}
```

### Sample 89: `b94f9b36b1b047cc`

| Field | Value |
|---|---|
| SHA-256 | `b94f9b36b1b047ccbedb4109b6eac04ffe6bf2fe2f73fab72bb50d1a2d70ea9a` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-14 12:56:39` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c72ffedb2d41bbc8fa5b824eb4302ad1` |
| SHA-1 | `5737d5671729f57d48053e4904ff4aef6564e236` |
| SHA-256 | `b94f9b36b1b047ccbedb4109b6eac04ffe6bf2fe2f73fab72bb50d1a2d70ea9a` |
| SHA3-384 | `d263a882ceed12ef32f99fe307a5a638bac4b50a706da2e2ef8288aa6b7ae6bcb201f8e0f9a0ac41003b8ec914d2a909` |
| TLSH | `T1B2C59E07F5B144ACD5BAC838834FE5B3E658B8954216752B3FD09B002F7AE509F0DBA6` |
| SSDEEP | `49152:uiQBpcPy0oYeXWR2Bq8qPNL/nYejZMVwIU6i95M:ubycBq9NLYZVP+XM` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_b94f9b36
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b94f9b36b1b047ccbedb4109b6eac04ffe6bf2fe2f73fab72bb50d1a2d70ea9a"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:39"
  condition:
    hash.sha256(0, filesize) == "b94f9b36b1b047ccbedb4109b6eac04ffe6bf2fe2f73fab72bb50d1a2d70ea9a"
}
```

### Sample 90: `b89dabfcd23a40d8`

| Field | Value |
|---|---|
| SHA-256 | `b89dabfcd23a40d8972759b2a14db7b7982cdb66e8a6ff024174b2946cce628f` |
| Family label | `Mirai` |
| File name | `nklsh4` |
| File type | `elf` |
| First seen | `2026-12-14 12:56:36` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `86f2d879397d047994ea2c127d21b634` |
| SHA-1 | `c15624db18537b865dd14cb0e87e78140eb0e94c` |
| SHA-256 | `b89dabfcd23a40d8972759b2a14db7b7982cdb66e8a6ff024174b2946cce628f` |
| SHA3-384 | `5fe2d0d14113e61536cd43c1c0ba634f06ba02aec5bb788cc00a2bbc6ca77eb5ef2609216a2ad9ce8bf81ef492d5e7b3` |
| TLSH | `T1C6C3CF73CD791EA8D0590AB0B0F5DF385F23B4E445872EB558EAC26D5083E88B2467F8` |
| SSDEEP | `1536:RcfW+pScDWf2vkqh0k4BAXdTI8Kw+Kly72n3oT3CvRj4irwRyZ2cLxhL:e3Svf2cqh0k42XGj11EYT3o4hqLxh` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_b89dabfc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b89dabfcd23a40d8972759b2a14db7b7982cdb66e8a6ff024174b2946cce628f"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:36"
  condition:
    hash.sha256(0, filesize) == "b89dabfcd23a40d8972759b2a14db7b7982cdb66e8a6ff024174b2946cce628f"
}
```

### Sample 91: `cf0dc2f372e1f3c5`

| Field | Value |
|---|---|
| SHA-256 | `cf0dc2f372e1f3c5a5b61bfab4e8a0d87ac7765645cfe991357305d01bf80c15` |
| Family label | `VisionBot` |
| File name | `l8` |
| File type | `elf` |
| First seen | `2026-12-14 12:56:33` |
| Reporter | `abuse_ch` |
| Tags | `elf, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `17e31b6d5770624cbb134916230bdadd` |
| SHA-1 | `b5d3ffade4426aab25881daff6f774dd2b8d438f` |
| SHA-256 | `cf0dc2f372e1f3c5a5b61bfab4e8a0d87ac7765645cfe991357305d01bf80c15` |
| SHA3-384 | `ce3b78c12811198f48fbb0c029432b490e976b51a158ff9c83ace63377e2f4f3c67bc6e2ddadeff63d9eceab1f9f1428` |
| TLSH | `T1BD76EA08AD843BEAC42C8B7494EEC95622B05D144AF1463625A0FFE9FC776797F0789C` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:sRvH1pYztLZEl/Jy0V8e3VsIN/+KIDCDdAnjJC6LCK8nkJXtFEg5EMh:t6/JbCINO1p3VVEy` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_091_cf0dc2f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf0dc2f372e1f3c5a5b61bfab4e8a0d87ac7765645cfe991357305d01bf80c15"
    family = "VisionBot"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:33"
  condition:
    hash.sha256(0, filesize) == "cf0dc2f372e1f3c5a5b61bfab4e8a0d87ac7765645cfe991357305d01bf80c15"
}
```

### Sample 92: `2650917f219535e8`

| Field | Value |
|---|---|
| SHA-256 | `2650917f219535e828e34e73acd5ff2d9e3a12d7a2d70fc327e19fc6d329f5ef` |
| Family label | `VisionBot` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-14 12:56:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec, VisionBot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2230e95c797102d7bcbe37ce164b8822` |
| SHA-1 | `45a10893003971beb290d54434642a08b196e3af` |
| SHA-256 | `2650917f219535e828e34e73acd5ff2d9e3a12d7a2d70fc327e19fc6d329f5ef` |
| SHA3-384 | `021e8e5e35808dd5e0fa4e8cbc82c9440c1808d172331cc0a3e07230ccaf1eeb2d4d3903e6d9dd702527add005f0d837` |
| TLSH | `T1B6565B56FC1D7422E5C976742F6652883238BC449F81C3272614BB7DBEF27688F632A1` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:UuDGPNwTph2AzyE8rWAL6zcPLT49F4tkV461Kw8tAf08WE35Ep5:UuGPNwr9yE8rWy6zcjT4L4tkeJ3EEr` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_092_2650917f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2650917f219535e828e34e73acd5ff2d9e3a12d7a2d70fc327e19fc6d329f5ef"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:21"
  condition:
    hash.sha256(0, filesize) == "2650917f219535e828e34e73acd5ff2d9e3a12d7a2d70fc327e19fc6d329f5ef"
}
```

### Sample 93: `a116192010fc4845`

| Field | Value |
|---|---|
| SHA-256 | `a116192010fc4845ced396fd55ed0643346e5473526d30f905289f7cf0e8570e` |
| Family label | `VisionBot` |
| File name | `6` |
| File type | `elf` |
| First seen | `2026-12-14 12:55:43` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `34ea65c5cf986f036ee2a8aaf4fb2b7d` |
| SHA-1 | `953d85f70bde590d50a3ab1608c1fba14379a161` |
| SHA-256 | `a116192010fc4845ced396fd55ed0643346e5473526d30f905289f7cf0e8570e` |
| SHA3-384 | `ab107de76cb3aaa054d808150559ac7302b20518e6d6d7d4ea9c50fae9de8d54629b615922545e65603ba514aa2103d0` |
| TLSH | `T1E38533C57D23BF46E1C5E5BBC4F94D56EC0A69E971120E2F1022AFC83B494EC80F6999` |
| SSDEEP | `49152:esY9c6lXDnSI7w0m/VR9G+B5nxGrSbJGbMCWjo82:esEBXzSAJmVR9G+dGmbIICW8b` |

#### Technical Assessment

- The sample is tracked as `VisionBot` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VisionBot_093_a1161920
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a116192010fc4845ced396fd55ed0643346e5473526d30f905289f7cf0e8570e"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:43"
  condition:
    hash.sha256(0, filesize) == "a116192010fc4845ced396fd55ed0643346e5473526d30f905289f7cf0e8570e"
}
```

### Sample 94: `f3fd40e66e148b38`

| Field | Value |
|---|---|
| SHA-256 | `f3fd40e66e148b38cf1c86154a7a74fb6f65ea9cbdaa21223a3b6ca6e050e6db` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-14 12:55:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dd4542d36095952346fa88877de9d490` |
| SHA-1 | `6590bfbd4976ceb53dd22503e0749f78089400de` |
| SHA-256 | `f3fd40e66e148b38cf1c86154a7a74fb6f65ea9cbdaa21223a3b6ca6e050e6db` |
| SHA3-384 | `64c7c8712d10f40d67f7025b082e6b7d41353167b65aefa26f2443fc265727cc85707c6acccd4c19691c22b0d725e6ee` |
| TLSH | `T154B37DC6E787D0FAE80605712627F3375B31F67A0025E997D7A8ED33EC21A41921A76C` |
| TELFHASH | `t1674163f4beb71cf8b7c0ac07a68d57329d2d7a7b25203ab60df2255136e20429179c35` |
| SSDEEP | `3072:fA1WE4By8qKrbj19WZJhMGYMCb222IqLyJ:fSqBpqKLaBMG4PqLyJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_f3fd40e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3fd40e66e148b38cf1c86154a7a74fb6f65ea9cbdaa21223a3b6ca6e050e6db"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:40"
  condition:
    hash.sha256(0, filesize) == "f3fd40e66e148b38cf1c86154a7a74fb6f65ea9cbdaa21223a3b6ca6e050e6db"
}
```

### Sample 95: `91b6dacc9bb3a2b7`

| Field | Value |
|---|---|
| SHA-256 | `91b6dacc9bb3a2b7349e8480ca31649633f21bd57eb6cb20341ed37ebd3e41e6` |
| Family label | `Mirai` |
| File name | `jklarm` |
| File type | `elf` |
| First seen | `2026-12-14 12:55:38` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3a853bfae68cb82131e9bd13196abf04` |
| SHA-1 | `bb26db61d6921bd058eb1c74ceb16a23072d3f47` |
| SHA-256 | `91b6dacc9bb3a2b7349e8480ca31649633f21bd57eb6cb20341ed37ebd3e41e6` |
| SHA3-384 | `7bf0dad7504f36b7a4a54911c001043e554da492e2699db19091d98dd21f0c19adcc48a2391608b500726bd55e116478` |
| TLSH | `T1FBD35B45BD419A12C6D61AB7FF1E428C3B2713B8D3EA72079D256F24638B8270F3B546` |
| TELFHASH | `t12d71f02afb542fdc67d984b993af9051b7e4349d172a34469a2dc74f4a82d83b02d813` |
| SSDEEP | `3072:O6PDybkWWRxOWNMVXNyVK4xqtpLgAinFJmYY2RsdWmWU3cYia:O6wkdWnNNJ4TJFEfKsdMU3cYia` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_91b6dacc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91b6dacc9bb3a2b7349e8480ca31649633f21bd57eb6cb20341ed37ebd3e41e6"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:38"
  condition:
    hash.sha256(0, filesize) == "91b6dacc9bb3a2b7349e8480ca31649633f21bd57eb6cb20341ed37ebd3e41e6"
}
```

### Sample 96: `34238df9e026adbc`

| Field | Value |
|---|---|
| SHA-256 | `34238df9e026adbc9d9f0a45c5efbd9b53614d38d75a679ca5de65beab7644c0` |
| Family label | `Mirai` |
| File name | `spc` |
| File type | `elf` |
| First seen | `2026-12-14 12:55:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b698010be3048871aeb23dcc814f10c` |
| SHA-1 | `d5b5169762c54850b1e0b9aa082e5c9982c3b253` |
| SHA-256 | `34238df9e026adbc9d9f0a45c5efbd9b53614d38d75a679ca5de65beab7644c0` |
| SHA3-384 | `96dfe8f37777fba216970f0fa7b3103118179c8bbe2dcf0c3e23cc24f91b1a2e351f746e6af6d312970e2ad2d283af95` |
| TLSH | `T1A6D35B22BD7A0D2BC4D475B662E74331F1F2538624BC8A1D7DE10E8DEF696003257BA9` |
| SSDEEP | `1536:ei0DDt841Yu/ifP02aknPaCc1Ne23ZsBFhGd0XQZ4PiE78O3QxKGTtNx+t3NW55M:elH8rak7XFG6/WDxmNw4VqLdZJ/e` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_34238df9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34238df9e026adbc9d9f0a45c5efbd9b53614d38d75a679ca5de65beab7644c0"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:35"
  condition:
    hash.sha256(0, filesize) == "34238df9e026adbc9d9f0a45c5efbd9b53614d38d75a679ca5de65beab7644c0"
}
```

### Sample 97: `f3aeb587bc8c1d55`

| Field | Value |
|---|---|
| SHA-256 | `f3aeb587bc8c1d55930be0bf2c9c4369236a3949495ed71fb2be036edf05b5a2` |
| Family label | `Mirai` |
| File name | `mpsl` |
| File type | `elf` |
| First seen | `2026-12-14 12:54:40` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bd90a5ff0eccd80ddafb78b58d24afdb` |
| SHA-1 | `331a133bf0fbc2cd71037e96945e7bd42f487b48` |
| SHA-256 | `f3aeb587bc8c1d55930be0bf2c9c4369236a3949495ed71fb2be036edf05b5a2` |
| SHA3-384 | `2a5b99e88ba65e0f3a6b199083cefc11193dde73e1da8df1350122ced89b17ff461e641bda7df4331538ba630b2c5dbb` |
| TLSH | `T1A804180ABF210FFBD86FDD3746E80B16258D555322B87B793674C928F64A60B09E3C64` |
| SSDEEP | `3072:7qrGssoMZ7d7pdznPtqEzXCp4iX+P2vqLvr:7tZBpF4EzXJiX+2vqLvr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_f3aeb587
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3aeb587bc8c1d55930be0bf2c9c4369236a3949495ed71fb2be036edf05b5a2"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:40"
  condition:
    hash.sha256(0, filesize) == "f3aeb587bc8c1d55930be0bf2c9c4369236a3949495ed71fb2be036edf05b5a2"
}
```

### Sample 98: `d2f73f1f2df1f4b8`

| Field | Value |
|---|---|
| SHA-256 | `d2f73f1f2df1f4b8e73e47f97d380fe9269cf5a36b88d0a3ba948919f411352a` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-14 12:54:37` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `04a683cbaa583fc051ac09d7acf88ded` |
| SHA-1 | `beb7d2425751cfffbc6d1ecae138c73123a48d50` |
| SHA-256 | `d2f73f1f2df1f4b8e73e47f97d380fe9269cf5a36b88d0a3ba948919f411352a` |
| SHA3-384 | `aa154c7d67d777ba33a425a16b6ce4a2307e7bc3aefd3ce58a48fcd173a7fd064eefd87b6d100c16fb67cbbe194815be` |
| TLSH | `T140D33A56BD419622C6D625B7FF1E428C3B2717B8D3EA72079D246F20638B8270F3B546` |
| TELFHASH | `t17e713216fb542fdc77d5807542afa021a7f835ac1326349a862ddb4f8a83d82712d817` |
| SSDEEP | `3072:N3AXe4bgQ2V5KrBXbU8b7hJRnRi2kEPGsYLEosb1tbWYiZ:N3+Jy5+BLU8v2We7LEogbWYiZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_d2f73f1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2f73f1f2df1f4b8e73e47f97d380fe9269cf5a36b88d0a3ba948919f411352a"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:37"
  condition:
    hash.sha256(0, filesize) == "d2f73f1f2df1f4b8e73e47f97d380fe9269cf5a36b88d0a3ba948919f411352a"
}
```

### Sample 99: `c5e4a97228efab30`

| Field | Value |
|---|---|
| SHA-256 | `c5e4a97228efab304b1b8bb1b1e1032ec2a418f441cfc99e4a952b352675275d` |
| Family label | `Mirai` |
| File name | `zermips` |
| File type | `elf` |
| First seen | `2026-12-14 12:54:35` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `170f280dcb0a15c0e4aa9b45937831c3` |
| SHA-1 | `ce6a55f3bb368fda532dba387e8aeb01ca750a16` |
| SHA-256 | `c5e4a97228efab304b1b8bb1b1e1032ec2a418f441cfc99e4a952b352675275d` |
| SHA3-384 | `036406945a0132de815b1dc0465bc26ddf3f17d87cabb62e8154bc15fdd1d543337fa8d8b4da9a7c3970bc304fca91cc` |
| TLSH | `T1CDF3FA5E7E218F7DF368833547B38B35A75923D626E1C681D2ACD6011E2438D642FFA8` |
| TELFHASH | `t17a218d1c497813e0a7350daa1aedff77d5a130de4a212e278e14e8bda67cd825d00c1c` |
| SSDEEP | `3072:3/MZZODWLjDiISVSo3epT4DYuoys3W1qLAiD9w:3/MCD6iISAo3epTdasG1qLAiq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_c5e4a972
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5e4a97228efab304b1b8bb1b1e1032ec2a418f441cfc99e4a952b352675275d"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:35"
  condition:
    hash.sha256(0, filesize) == "c5e4a97228efab304b1b8bb1b1e1032ec2a418f441cfc99e4a952b352675275d"
}
```

### Sample 100: `3613c5d56208d2e8`

| Field | Value |
|---|---|
| SHA-256 | `3613c5d56208d2e85f4ec31c950c1fe2565d147639f0eff8b5e583ce9d643dd2` |
| Family label | `Mirai` |
| File name | `ppc` |
| File type | `elf` |
| First seen | `2026-12-14 12:54:32` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4ecd9e43160fba0390710741a83cd211` |
| SHA-1 | `71e47efd395891f1d894087b4bbe23725de313e7` |
| SHA-256 | `3613c5d56208d2e85f4ec31c950c1fe2565d147639f0eff8b5e583ce9d643dd2` |
| SHA3-384 | `0fde25d5eaa30cd21d795d853c4b4677917077fce43ea0b53e07e09ea18e5cb9be1eca491c904d2ecd573d132ccb403b` |
| TLSH | `T112D37D05B7180943E1671EF03A3F27E1E7EA9AD010F0E689355EBB4A9276E360585FCD` |
| SSDEEP | `3072:BQHksMiDHoW79CjMQKxk0qRheXwSiqL+vN:BQEsDH57sKxk0qRheXHiqL+vN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_100_3613c5d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3613c5d56208d2e85f4ec31c950c1fe2565d147639f0eff8b5e583ce9d643dd2"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:32"
  condition:
    hash.sha256(0, filesize) == "3613c5d56208d2e85f4ec31c950c1fe2565d147639f0eff8b5e583ce9d643dd2"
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
 * Generated: 2026-12-14T14:28:51.358071+00:00
 */

rule MalwareBazaar_unknown_001_270cfd9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "270cfd9a429cd574a499ff64de6e814d3150c66a9ebdaa93914b7be9cc99d4c9"
    family = "unknown"
    file_name = "hik.sh"
    file_type = "sh"
    first_seen = "2026-12-14 14:21:09"
  condition:
    hash.sha256(0, filesize) == "270cfd9a429cd574a499ff64de6e814d3150c66a9ebdaa93914b7be9cc99d4c9"
}

rule MalwareBazaar_unknown_002_cbe9a529
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cbe9a529fa88588b488c7844e0bb585cc88f85286f6440a53edd8f848e53eba9"
    family = "unknown"
    file_name = "dvr.sh"
    file_type = "sh"
    first_seen = "2026-12-14 14:21:06"
  condition:
    hash.sha256(0, filesize) == "cbe9a529fa88588b488c7844e0bb585cc88f85286f6440a53edd8f848e53eba9"
}

rule MalwareBazaar_Mirai_003_bff138ea
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bff138ea62141fe40829f44fc2cae4acc4fc3e7498d64f4270ad8ea17661e014"
    family = "Mirai"
    file_name = "armv7pp"
    file_type = "elf"
    first_seen = "2026-12-14 14:21:02"
  condition:
    hash.sha256(0, filesize) == "bff138ea62141fe40829f44fc2cae4acc4fc3e7498d64f4270ad8ea17661e014"
}

rule MalwareBazaar_Mirai_004_99b69bf7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99b69bf78159c5d9cf58a602b04790f40d1e19ef86481ccce5d062cad0c47073"
    family = "Mirai"
    file_name = "armv5pp"
    file_type = "elf"
    first_seen = "2026-12-14 14:20:58"
  condition:
    hash.sha256(0, filesize) == "99b69bf78159c5d9cf58a602b04790f40d1e19ef86481ccce5d062cad0c47073"
}

rule MalwareBazaar_Mirai_005_fbb05fdd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fbb05fdd8c96af2ab4db60525117942449b06993203581256a996b499157e8c1"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-14 14:20:54"
  condition:
    hash.sha256(0, filesize) == "fbb05fdd8c96af2ab4db60525117942449b06993203581256a996b499157e8c1"
}

rule MalwareBazaar_Mirai_006_5444cef2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5444cef2c985ad15ac7a5a1200ead2815c65e5531297845b30b62ba0721d54e5"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-14 14:20:51"
  condition:
    hash.sha256(0, filesize) == "5444cef2c985ad15ac7a5a1200ead2815c65e5531297845b30b62ba0721d54e5"
}

rule MalwareBazaar_unknown_007_c82daf0f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1"
    family = "unknown"
    file_name = "c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1.bin"
    file_type = "exe"
    first_seen = "2026-12-14 14:16:36"
  condition:
    hash.sha256(0, filesize) == "c82daf0f4f5a1c49fd2f1b62c9763a198f5b03f6a561d5c83a5a8fba012375d1"
}

rule MalwareBazaar_unknown_008_5a4bdf22
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab"
    family = "unknown"
    file_name = "5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab"
    file_type = "elf"
    first_seen = "2026-12-14 14:02:48"
  condition:
    hash.sha256(0, filesize) == "5a4bdf228cf2da9ab1d6e8f61475356ffff48d68c8fc0df7545aff1f4d31cbab"
}

rule MalwareBazaar_unknown_009_877b5002
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8"
    family = "unknown"
    file_name = "877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8"
    file_type = "elf"
    first_seen = "2026-12-14 13:56:07"
  condition:
    hash.sha256(0, filesize) == "877b5002571f898ad4c97511186b002f0b9ea0e5fd4dfee12ee4c42ec8797ae8"
}

rule MalwareBazaar_Prometei_010_47e297b6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "47e297b685f53cda6fe9167c571275d64a53c3aa3178b35059f026f740b3cc60"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:50:34"
  condition:
    hash.sha256(0, filesize) == "47e297b685f53cda6fe9167c571275d64a53c3aa3178b35059f026f740b3cc60"
}

rule MalwareBazaar_Mirai_011_20481f9e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "20481f9e236bd71766907eaf811ceff92f49a6fd90a77a0121723ae75a144f1a"
    family = "Mirai"
    file_name = "jklmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:49:30"
  condition:
    hash.sha256(0, filesize) == "20481f9e236bd71766907eaf811ceff92f49a6fd90a77a0121723ae75a144f1a"
}

rule MalwareBazaar_Prometei_012_6a38f880
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a38f88084b59254afec18628e5a5b9ea7b2155258c83022f13707423178c064"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:47:32"
  condition:
    hash.sha256(0, filesize) == "6a38f88084b59254afec18628e5a5b9ea7b2155258c83022f13707423178c064"
}

rule MalwareBazaar_Mirai_013_4397493d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4397493d6b3680eb0f1a3997ad83c8eefb8f5adbb33da84c0ada93d0527d45c3"
    family = "Mirai"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:46:32"
  condition:
    hash.sha256(0, filesize) == "4397493d6b3680eb0f1a3997ad83c8eefb8f5adbb33da84c0ada93d0527d45c3"
}

rule MalwareBazaar_unknown_014_9a4fd345
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9a4fd34504b247ef48c12f0b97421803363b823b986dd2f0ed098b93bd593fb1"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-14 13:44:35"
  condition:
    hash.sha256(0, filesize) == "9a4fd34504b247ef48c12f0b97421803363b823b986dd2f0ed098b93bd593fb1"
}

rule MalwareBazaar_Mirai_015_2bd68346
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bd68346bc9f4497af2fca3b7d4a2f3ef19494fe46b9ee55adee0e15e1b3ba4b"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-14 13:42:31"
  condition:
    hash.sha256(0, filesize) == "2bd68346bc9f4497af2fca3b7d4a2f3ef19494fe46b9ee55adee0e15e1b3ba4b"
}

rule MalwareBazaar_Prometei_016_ad145e34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad145e3423ac6c86390b3b750a5f37590ff6040fb480d0586b43f80994f88ddc"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:41:31"
  condition:
    hash.sha256(0, filesize) == "ad145e3423ac6c86390b3b750a5f37590ff6040fb480d0586b43f80994f88ddc"
}

rule MalwareBazaar_Mirai_017_33596a0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33596a0d724faca68f4ae83f5ac479079fa4a5ce2858260ad7ba79f262a6f04f"
    family = "Mirai"
    file_name = "zerarm5"
    file_type = "elf"
    first_seen = "2026-12-14 13:40:33"
  condition:
    hash.sha256(0, filesize) == "33596a0d724faca68f4ae83f5ac479079fa4a5ce2858260ad7ba79f262a6f04f"
}

rule MalwareBazaar_Mirai_018_f14e246d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f14e246de8ad2190eab343a16b1aa63f6f9f5ba9c73f3b6b88e5d6704facf6ae"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-14 13:39:31"
  condition:
    hash.sha256(0, filesize) == "f14e246de8ad2190eab343a16b1aa63f6f9f5ba9c73f3b6b88e5d6704facf6ae"
}

rule MalwareBazaar_Mirai_019_26f93a1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "26f93a1f33b44e95eb228ac66bf4baf5d461c90aedd55b49fd83a88f8167b885"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:36:30"
  condition:
    hash.sha256(0, filesize) == "26f93a1f33b44e95eb228ac66bf4baf5d461c90aedd55b49fd83a88f8167b885"
}

rule MalwareBazaar_Prometei_020_aa955e00
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa955e006554c245634d7528a3dd618acd1dfb245d4b47875483393496c3efea"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:35:33"
  condition:
    hash.sha256(0, filesize) == "aa955e006554c245634d7528a3dd618acd1dfb245d4b47875483393496c3efea"
}

rule MalwareBazaar_Mirai_021_f60bf85e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f60bf85e1b54b279b04f893d3f7c35643cabdd4a34c9007e5bd3fc1e9b4e1c82"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:32:32"
  condition:
    hash.sha256(0, filesize) == "f60bf85e1b54b279b04f893d3f7c35643cabdd4a34c9007e5bd3fc1e9b4e1c82"
}

rule MalwareBazaar_Mirai_022_155e51f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "155e51f30dfede760a2812a3f3cb18a3243c079f6c72bc7f98b4166c2442190a"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-14 13:31:36"
  condition:
    hash.sha256(0, filesize) == "155e51f30dfede760a2812a3f3cb18a3243c079f6c72bc7f98b4166c2442190a"
}

rule MalwareBazaar_Mirai_023_0abccaed
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8"
    family = "Mirai"
    file_name = "0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8"
    file_type = "elf"
    first_seen = "2026-12-14 13:30:41"
  condition:
    hash.sha256(0, filesize) == "0abccaed04b7b259b872d5972b0ef39abaeeaeb0950a4d9e13b18a1af5df06f8"
}

rule MalwareBazaar_unknown_024_b61542bc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b61542bc6f59668a4b9565d66d2b9dc6013f5eb922a373ab5b7a55e17f0bd98f"
    family = "unknown"
    file_name = "9e3363f017c60726bf610a2a472040144T."
    file_type = "elf"
    first_seen = "2026-12-14 13:30:37"
  condition:
    hash.sha256(0, filesize) == "b61542bc6f59668a4b9565d66d2b9dc6013f5eb922a373ab5b7a55e17f0bd98f"
}

rule MalwareBazaar_Prometei_025_f19605a4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f19605a4ea4cba5704647459f851ed893890dc60550f9c358d9e71bf12cab9a2"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 13:30:35"
  condition:
    hash.sha256(0, filesize) == "f19605a4ea4cba5704647459f851ed893890dc60550f9c358d9e71bf12cab9a2"
}

rule MalwareBazaar_VisionBot_026_1904a0fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1904a0fc93dc581cd976527c2869e47d3599803a979ae9d84a240034bda9bb97"
    family = "VisionBot"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-14 13:29:16"
  condition:
    hash.sha256(0, filesize) == "1904a0fc93dc581cd976527c2869e47d3599803a979ae9d84a240034bda9bb97"
}

rule MalwareBazaar_unknown_027_515d6a7c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "515d6a7c1b7d2dff5793692b496e511ef8e9b33309437578895ab966189ea4bf"
    family = "unknown"
    file_name = "12"
    file_type = "elf"
    first_seen = "2026-12-14 13:28:35"
  condition:
    hash.sha256(0, filesize) == "515d6a7c1b7d2dff5793692b496e511ef8e9b33309437578895ab966189ea4bf"
}

rule MalwareBazaar_VisionBot_028_9bc68a46
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9bc68a467d6eb56e8ebc038879442a1e6c1d8fa0bd08f486ed5a6fa40a8bb982"
    family = "VisionBot"
    file_name = "7"
    file_type = "elf"
    first_seen = "2026-12-14 13:28:32"
  condition:
    hash.sha256(0, filesize) == "9bc68a467d6eb56e8ebc038879442a1e6c1d8fa0bd08f486ed5a6fa40a8bb982"
}

rule MalwareBazaar_Mirai_029_21c7da12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "21c7da12f1fb578abf7b23fd0a6ad215ee154d7c06bc02fadaf0cfee82060e6a"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:27:33"
  condition:
    hash.sha256(0, filesize) == "21c7da12f1fb578abf7b23fd0a6ad215ee154d7c06bc02fadaf0cfee82060e6a"
}

rule MalwareBazaar_Mirai_030_f9ca8cf0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9ca8cf00dedd1f06162830c6c335ff3722c300c746570b9d8a0dc2c84586d0b"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:27:30"
  condition:
    hash.sha256(0, filesize) == "f9ca8cf00dedd1f06162830c6c335ff3722c300c746570b9d8a0dc2c84586d0b"
}

rule MalwareBazaar_Mirai_031_75145e03
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75145e033337b82914ce9bf4c2dd9504f04a15cf4f19a7e26a64bfce9c8df786"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:25:34"
  condition:
    hash.sha256(0, filesize) == "75145e033337b82914ce9bf4c2dd9504f04a15cf4f19a7e26a64bfce9c8df786"
}

rule MalwareBazaar_VisionBot_032_5b8a252f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b8a252fce6ef72891c1e4d119996dcba2b793d3a63ebd73253f5b2f46e723df"
    family = "VisionBot"
    file_name = "l9"
    file_type = "elf"
    first_seen = "2026-12-14 13:24:36"
  condition:
    hash.sha256(0, filesize) == "5b8a252fce6ef72891c1e4d119996dcba2b793d3a63ebd73253f5b2f46e723df"
}

rule MalwareBazaar_Mirai_033_315cada3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "315cada36ea875d8d32ed962e47dcbfedb8abda0c30c3fc2c085e44cc5d5be8a"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:24:32"
  condition:
    hash.sha256(0, filesize) == "315cada36ea875d8d32ed962e47dcbfedb8abda0c30c3fc2c085e44cc5d5be8a"
}

rule MalwareBazaar_Mirai_034_d73e2ca3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d73e2ca377f4ec48e241fef9bf47679594675ec36d552296e6c8c2b612263b6f"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-14 13:24:30"
  condition:
    hash.sha256(0, filesize) == "d73e2ca377f4ec48e241fef9bf47679594675ec36d552296e6c8c2b612263b6f"
}

rule MalwareBazaar_unknown_035_023f074c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "023f074c1e41cd104f9daa38036d6348222a92564903c2c7f92145a6b63c061e"
    family = "unknown"
    file_name = "023f074c1e41.elf"
    file_type = "elf"
    first_seen = "2026-12-14 13:23:27"
  condition:
    hash.sha256(0, filesize) == "023f074c1e41cd104f9daa38036d6348222a92564903c2c7f92145a6b63c061e"
}

rule MalwareBazaar_unknown_036_00f40f58
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00f40f5832d146e7343018b321520c0c10d4d925db67a65f6012b97a70a62a20"
    family = "unknown"
    file_name = "1"
    file_type = "elf"
    first_seen = "2026-12-14 13:22:34"
  condition:
    hash.sha256(0, filesize) == "00f40f5832d146e7343018b321520c0c10d4d925db67a65f6012b97a70a62a20"
}

rule MalwareBazaar_Mirai_037_469a2afd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "469a2afdd52e5ed8d8f7d2cff2dff24772d835bda148ee4191a48455987e3fb0"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:22:31"
  condition:
    hash.sha256(0, filesize) == "469a2afdd52e5ed8d8f7d2cff2dff24772d835bda148ee4191a48455987e3fb0"
}

rule MalwareBazaar_Mirai_038_d63b02a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d63b02a93ca056b43716bc911f9cbf0f527fc1ec55923fb28e6f9f4bf704382a"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-14 13:21:27"
  condition:
    hash.sha256(0, filesize) == "d63b02a93ca056b43716bc911f9cbf0f527fc1ec55923fb28e6f9f4bf704382a"
}

rule MalwareBazaar_VisionBot_039_71b82791
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71b8279163aaaba59245ae4be261b16a154ccc5be2e97b64ed15ab56a5523e92"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-14 13:19:19"
  condition:
    hash.sha256(0, filesize) == "71b8279163aaaba59245ae4be261b16a154ccc5be2e97b64ed15ab56a5523e92"
}

rule MalwareBazaar_Mirai_040_f604633a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f604633ad2967e08a860602b7121b7b55bcb0682bb2ab256768a0f574c583aa1"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-14 13:18:31"
  condition:
    hash.sha256(0, filesize) == "f604633ad2967e08a860602b7121b7b55bcb0682bb2ab256768a0f574c583aa1"
}

rule MalwareBazaar_VisionBot_041_d77382c2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d77382c218ab6e998f41ba0cbbee653c707b3f5752a370172851903b6a3d95c5"
    family = "VisionBot"
    file_name = "5"
    file_type = "elf"
    first_seen = "2026-12-14 13:18:28"
  condition:
    hash.sha256(0, filesize) == "d77382c218ab6e998f41ba0cbbee653c707b3f5752a370172851903b6a3d95c5"
}

rule MalwareBazaar_Mirai_042_ad230ddc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad230ddc3ec2d3ca3f4ae168456b80a367feaf148dc7aefc445b6b8bf3314e21"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:15:30"
  condition:
    hash.sha256(0, filesize) == "ad230ddc3ec2d3ca3f4ae168456b80a367feaf148dc7aefc445b6b8bf3314e21"
}

rule MalwareBazaar_Mirai_043_447f59f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "447f59f590dbb574b19bfb0ad27ca67dccbcb0c30ab6314219770ba4eca94607"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-14 13:14:31"
  condition:
    hash.sha256(0, filesize) == "447f59f590dbb574b19bfb0ad27ca67dccbcb0c30ab6314219770ba4eca94607"
}

rule MalwareBazaar_VisionBot_044_ce70c5f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce70c5f4e39e5513dcba3f3ef8517c88affe6b0b8f39416594497e439d0e3a2f"
    family = "VisionBot"
    file_name = "10"
    file_type = "elf"
    first_seen = "2026-12-14 13:13:32"
  condition:
    hash.sha256(0, filesize) == "ce70c5f4e39e5513dcba3f3ef8517c88affe6b0b8f39416594497e439d0e3a2f"
}

rule MalwareBazaar_Mirai_045_8170ef52
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8170ef52054d2a82b2bb82dda0cde9058d9ebc01a52d0a6d8571da1e9f44996b"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-14 13:13:29"
  condition:
    hash.sha256(0, filesize) == "8170ef52054d2a82b2bb82dda0cde9058d9ebc01a52d0a6d8571da1e9f44996b"
}

rule MalwareBazaar_Mirai_046_77912c72
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3"
    family = "Mirai"
    file_name = "77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3"
    file_type = "elf"
    first_seen = "2026-12-14 13:12:38"
  condition:
    hash.sha256(0, filesize) == "77912c7296d34ff422d20474f0b73420865266fe4f74a38ae27418250ba794d3"
}

rule MalwareBazaar_AgentTesla_047_1e43a368
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e43a3688cf924b238e50e78b75f1cc95383440824d527b555fb38dda821def5"
    family = "AgentTesla"
    file_name = "ABOY.cmd"
    file_type = "cmd"
    first_seen = "2026-12-14 13:11:42"
  condition:
    hash.sha256(0, filesize) == "1e43a3688cf924b238e50e78b75f1cc95383440824d527b555fb38dda821def5"
}

rule MalwareBazaar_Mirai_048_da6f2efb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da6f2efb0ce49943dc7a3c4b71b1ebd02a0ffe641eb9145a27dbf65fd8a2c5f2"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-14 13:11:38"
  condition:
    hash.sha256(0, filesize) == "da6f2efb0ce49943dc7a3c4b71b1ebd02a0ffe641eb9145a27dbf65fd8a2c5f2"
}

rule MalwareBazaar_Mirai_049_576bf5e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "576bf5e9feed57fd48daf3d51f4f4306d61a4c7594021a52c08319fa39a2850f"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-14 13:11:35"
  condition:
    hash.sha256(0, filesize) == "576bf5e9feed57fd48daf3d51f4f4306d61a4c7594021a52c08319fa39a2850f"
}

rule MalwareBazaar_Mirai_050_e9773645
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9773645462b7eedd1f64c87074aff4e3df95069394aac3a7d3802004d85cff4"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:10:45"
  condition:
    hash.sha256(0, filesize) == "e9773645462b7eedd1f64c87074aff4e3df95069394aac3a7d3802004d85cff4"
}

rule MalwareBazaar_Mirai_051_e07cfc6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e07cfc6cde12d56d628f75d8159218fb0b8aecb2cdb3e370c2f3050ad36093b2"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-14 13:10:42"
  condition:
    hash.sha256(0, filesize) == "e07cfc6cde12d56d628f75d8159218fb0b8aecb2cdb3e370c2f3050ad36093b2"
}

rule MalwareBazaar_unknown_052_271af79e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "271af79ef6955f337bd08da8aa9541a2c26fb868cab15b99954884df9758e6cb"
    family = "unknown"
    file_name = "agent-linux-amd64"
    file_type = "elf"
    first_seen = "2026-12-14 13:10:37"
  condition:
    hash.sha256(0, filesize) == "271af79ef6955f337bd08da8aa9541a2c26fb868cab15b99954884df9758e6cb"
}

rule MalwareBazaar_Mirai_053_5850939d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5850939dca32ef72d234933b9058399dff410c71a3b954502ae19ba061f5d4b0"
    family = "Mirai"
    file_name = "jklmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:09:32"
  condition:
    hash.sha256(0, filesize) == "5850939dca32ef72d234933b9058399dff410c71a3b954502ae19ba061f5d4b0"
}

rule MalwareBazaar_Mirai_054_f9cf889d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f9cf889d2e817a0846410f6b84b4333575ef6665ee07d7477f6a3659ef2e1e77"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-14 13:08:29"
  condition:
    hash.sha256(0, filesize) == "f9cf889d2e817a0846410f6b84b4333575ef6665ee07d7477f6a3659ef2e1e77"
}

rule MalwareBazaar_Mirai_055_663f891c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "663f891c026737c2dcd07f90691f82279acb29ed928f1bbd3559cd22c1c908ad"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:07:33"
  condition:
    hash.sha256(0, filesize) == "663f891c026737c2dcd07f90691f82279acb29ed928f1bbd3559cd22c1c908ad"
}

rule MalwareBazaar_Mirai_056_264dbab0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "264dbab0fe4b8922e62bfce0c4242624f2167d923c614a565bd877669d3191ee"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-14 13:06:35"
  condition:
    hash.sha256(0, filesize) == "264dbab0fe4b8922e62bfce0c4242624f2167d923c614a565bd877669d3191ee"
}

rule MalwareBazaar_Mirai_057_9daa3cd0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9daa3cd019e569e98378ef3cdff548b684f4b7132a0caa728ffdcba978c1cb73"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-14 13:06:32"
  condition:
    hash.sha256(0, filesize) == "9daa3cd019e569e98378ef3cdff548b684f4b7132a0caa728ffdcba978c1cb73"
}

rule MalwareBazaar_AgentTesla_058_6d4f1c2a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d4f1c2afa5c27381264b8ead977535904a4a191a061ac7720b0576a316e9671"
    family = "AgentTesla"
    file_name = "Purchase Order PO-00001528.js"
    file_type = "js"
    first_seen = "2026-12-14 13:06:25"
  condition:
    hash.sha256(0, filesize) == "6d4f1c2afa5c27381264b8ead977535904a4a191a061ac7720b0576a316e9671"
}

rule MalwareBazaar_Mirai_059_f8b18f97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8b18f97020af2b4acdd4c204650cc1bd4a62322e5d58e12561edc951925a760"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-14 13:05:35"
  condition:
    hash.sha256(0, filesize) == "f8b18f97020af2b4acdd4c204650cc1bd4a62322e5d58e12561edc951925a760"
}

rule MalwareBazaar_Mirai_060_99c72b42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99c72b42bb2386c2c327ef36b3ca1598a1a11cf1dede2d25d6716195367d73b7"
    family = "Mirai"
    file_name = "x86"
    file_type = "elf"
    first_seen = "2026-12-14 13:05:33"
  condition:
    hash.sha256(0, filesize) == "99c72b42bb2386c2c327ef36b3ca1598a1a11cf1dede2d25d6716195367d73b7"
}

rule MalwareBazaar_SalatStealer_061_b9e0277c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0"
    family = "SalatStealer"
    file_name = "Stealthintel.exe"
    file_type = "exe"
    first_seen = "2026-12-14 13:05:21"
  condition:
    hash.sha256(0, filesize) == "b9e0277c4cfb2e7ec2eb005f393cb1c62e27871f4c0921f79d3b9c245d2900d0"
}

rule MalwareBazaar_VisionBot_062_dc080c82
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc080c82ba8513c80ab08e644b929fea4905e14debc24866ed0fed99902fd878"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-14 13:04:27"
  condition:
    hash.sha256(0, filesize) == "dc080c82ba8513c80ab08e644b929fea4905e14debc24866ed0fed99902fd878"
}

rule MalwareBazaar_VisionBot_063_b348158d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b348158da6a7159d9994189dd7c6b20ed7c6c7ee3c2b7af39da9d20bd4f23d98"
    family = "VisionBot"
    file_name = "l4"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:42"
  condition:
    hash.sha256(0, filesize) == "b348158da6a7159d9994189dd7c6b20ed7c6c7ee3c2b7af39da9d20bd4f23d98"
}

rule MalwareBazaar_Mirai_064_c1e311f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1e311f4232039aae9f5e989b9d0120fb8dc9e46475c906034dc055ecbd48d95"
    family = "Mirai"
    file_name = "jklm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:39"
  condition:
    hash.sha256(0, filesize) == "c1e311f4232039aae9f5e989b9d0120fb8dc9e46475c906034dc055ecbd48d95"
}

rule MalwareBazaar_Mirai_065_da6ac147
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da6ac14757ffdf6dba6487ee369c2745f982c0f48ad1733eca8f9c6afdeb47bf"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:36"
  condition:
    hash.sha256(0, filesize) == "da6ac14757ffdf6dba6487ee369c2745f982c0f48ad1733eca8f9c6afdeb47bf"
}

rule MalwareBazaar_Mirai_066_a3b49381
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3b49381fa18ed611e8a96bc1cd383a7799fb9af5293b35c2604a908aa5d7d25"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-14 13:03:34"
  condition:
    hash.sha256(0, filesize) == "a3b49381fa18ed611e8a96bc1cd383a7799fb9af5293b35c2604a908aa5d7d25"
}

rule MalwareBazaar_Mirai_067_7ee6c9f4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ee6c9f49237db4fd56c27f874df0b3e2381b51808fb2c2aba4ccf4d74e614ae"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-14 13:02:34"
  condition:
    hash.sha256(0, filesize) == "7ee6c9f49237db4fd56c27f874df0b3e2381b51808fb2c2aba4ccf4d74e614ae"
}

rule MalwareBazaar_Mirai_068_bf745a66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bf745a6610dca5e34cd7e86a57dcc92b0de2eef80e0ddab58887966ee9596e95"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-14 13:02:31"
  condition:
    hash.sha256(0, filesize) == "bf745a6610dca5e34cd7e86a57dcc92b0de2eef80e0ddab58887966ee9596e95"
}

rule MalwareBazaar_unknown_069_8b61bf10
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5"
    family = "unknown"
    file_name = "python314.dll"
    file_type = "exe"
    first_seen = "2026-12-14 13:01:36"
  condition:
    hash.sha256(0, filesize) == "8b61bf10b7a7fe7a74e680c7870e90bc704fbd83c76077947ae4318b6aea9fd5"
}

rule MalwareBazaar_Mirai_070_b238959c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b238959c32ad4bdb322a16488fbd65d510f42d59db169208f08d617599c0c6de"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-14 13:01:34"
  condition:
    hash.sha256(0, filesize) == "b238959c32ad4bdb322a16488fbd65d510f42d59db169208f08d617599c0c6de"
}

rule MalwareBazaar_Mirai_071_6f58e41b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6f58e41b8ccb836f9479175267fbdf557b4fdda17cee96f9fda6ce2535d0dcad"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:00:43"
  condition:
    hash.sha256(0, filesize) == "6f58e41b8ccb836f9479175267fbdf557b4fdda17cee96f9fda6ce2535d0dcad"
}

rule MalwareBazaar_Mirai_072_124a2eb7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "124a2eb7444773943e42a46f21b34d1360e8e33ed5b26c39b102a5df6d0155f0"
    family = "Mirai"
    file_name = "jklarm7"
    file_type = "elf"
    first_seen = "2026-12-14 13:00:39"
  condition:
    hash.sha256(0, filesize) == "124a2eb7444773943e42a46f21b34d1360e8e33ed5b26c39b102a5df6d0155f0"
}

rule MalwareBazaar_VisionBot_073_e5255f6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e5255f6e39894e614dbdd5bb0ae27a9030d6260838e156da4152e58fceae9c07"
    family = "VisionBot"
    file_name = "l13"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:43"
  condition:
    hash.sha256(0, filesize) == "e5255f6e39894e614dbdd5bb0ae27a9030d6260838e156da4152e58fceae9c07"
}

rule MalwareBazaar_Prometei_074_e038fd0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e038fd0dfbc1cc3a938fcf09e89097a67e631622c4130bc031521ea1138c2e89"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:40"
  condition:
    hash.sha256(0, filesize) == "e038fd0dfbc1cc3a938fcf09e89097a67e631622c4130bc031521ea1138c2e89"
}

rule MalwareBazaar_Mirai_075_82ebf877
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "82ebf877baff40eb4499c8f63b4f68d8ee025a31fa1a12ba07194c416808f8a8"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:37"
  condition:
    hash.sha256(0, filesize) == "82ebf877baff40eb4499c8f63b4f68d8ee025a31fa1a12ba07194c416808f8a8"
}

rule MalwareBazaar_Mirai_076_b64a5f66
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b64a5f666c13cc568fd1053cd2030a9d5aa1dea8f1d472c072c809a11a0aa5b2"
    family = "Mirai"
    file_name = "jklarm6"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:34"
  condition:
    hash.sha256(0, filesize) == "b64a5f666c13cc568fd1053cd2030a9d5aa1dea8f1d472c072c809a11a0aa5b2"
}

rule MalwareBazaar_Mirai_077_9e1e606e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e1e606e2a76d13fb1ce05dc727b2004c728c7cbaddd049bc649e1fd447eb25d"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:32"
  condition:
    hash.sha256(0, filesize) == "9e1e606e2a76d13fb1ce05dc727b2004c728c7cbaddd049bc649e1fd447eb25d"
}

rule MalwareBazaar_unknown_078_dd156307
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dd156307b8d717cdc8b4b68b9ded2454115b06ead1fbb6dca354cebaa1971941"
    family = "unknown"
    file_name = ".u"
    file_type = "elf"
    first_seen = "2026-12-14 12:59:08"
  condition:
    hash.sha256(0, filesize) == "dd156307b8d717cdc8b4b68b9ded2454115b06ead1fbb6dca354cebaa1971941"
}

rule MalwareBazaar_Mirai_079_eac98463
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eac9846387bd64779501f522b94a5b606e2293759083a3a3437031e61ef8ab3a"
    family = "Mirai"
    file_name = "sh4"
    file_type = "elf"
    first_seen = "2026-12-14 12:58:38"
  condition:
    hash.sha256(0, filesize) == "eac9846387bd64779501f522b94a5b606e2293759083a3a3437031e61ef8ab3a"
}

rule MalwareBazaar_VisionBot_080_03440bcf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "03440bcf60fffa8e8ff7d8fec8ce12d6e3fece9de96e4520685ba0764d8b5108"
    family = "VisionBot"
    file_name = "11"
    file_type = "elf"
    first_seen = "2026-12-14 12:58:35"
  condition:
    hash.sha256(0, filesize) == "03440bcf60fffa8e8ff7d8fec8ce12d6e3fece9de96e4520685ba0764d8b5108"
}

rule MalwareBazaar_Mirai_081_98d6f543
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98d6f54343334c387e7ce004d2f7d7683ac6f67884a6a409a42ab632ea65af29"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:43"
  condition:
    hash.sha256(0, filesize) == "98d6f54343334c387e7ce004d2f7d7683ac6f67884a6a409a42ab632ea65af29"
}

rule MalwareBazaar_Mirai_082_a358582c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a358582ca1fdf28db54307e3f566b0478cef35e4478e0b8cb088eff6f7a45c5c"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:41"
  condition:
    hash.sha256(0, filesize) == "a358582ca1fdf28db54307e3f566b0478cef35e4478e0b8cb088eff6f7a45c5c"
}

rule MalwareBazaar_Mirai_083_8987cab7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8987cab70a53a47f6d01d0a6aac5c0de52d1ac95fbda41d27b3513877f05e291"
    family = "Mirai"
    file_name = "jklarm5"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:38"
  condition:
    hash.sha256(0, filesize) == "8987cab70a53a47f6d01d0a6aac5c0de52d1ac95fbda41d27b3513877f05e291"
}

rule MalwareBazaar_Mirai_084_ad5d01ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ad5d01abd8c42ed0d18fea4703d5628ceac5bb959ff6a3860a5943c108d75010"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:36"
  condition:
    hash.sha256(0, filesize) == "ad5d01abd8c42ed0d18fea4703d5628ceac5bb959ff6a3860a5943c108d75010"
}

rule MalwareBazaar_Mirai_085_027db182
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "027db182443a46f7f55f1c7117b90e578494c212e44a89b17a50bc956bf4377a"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-14 12:57:33"
  condition:
    hash.sha256(0, filesize) == "027db182443a46f7f55f1c7117b90e578494c212e44a89b17a50bc956bf4377a"
}

rule MalwareBazaar_Mirai_086_8f3de2d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f3de2d0620318ab1c2c077310d161d81a1621fe76fbb2182916c79daa194e94"
    family = "Mirai"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-14 12:56:49"
  condition:
    hash.sha256(0, filesize) == "8f3de2d0620318ab1c2c077310d161d81a1621fe76fbb2182916c79daa194e94"
}

rule MalwareBazaar_Mirai_087_556be528
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "556be5282a16e4d715b5afee65db33fa21784d9dbc6e7ba97dd49448ddedd890"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:45"
  condition:
    hash.sha256(0, filesize) == "556be5282a16e4d715b5afee65db33fa21784d9dbc6e7ba97dd49448ddedd890"
}

rule MalwareBazaar_Prometei_088_1ae6ad62
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1ae6ad622755e0f4ff92c74406cbdaf626733141724a11d179c468d02e520547"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:42"
  condition:
    hash.sha256(0, filesize) == "1ae6ad622755e0f4ff92c74406cbdaf626733141724a11d179c468d02e520547"
}

rule MalwareBazaar_unknown_089_b94f9b36
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b94f9b36b1b047ccbedb4109b6eac04ffe6bf2fe2f73fab72bb50d1a2d70ea9a"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:39"
  condition:
    hash.sha256(0, filesize) == "b94f9b36b1b047ccbedb4109b6eac04ffe6bf2fe2f73fab72bb50d1a2d70ea9a"
}

rule MalwareBazaar_Mirai_090_b89dabfc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b89dabfcd23a40d8972759b2a14db7b7982cdb66e8a6ff024174b2946cce628f"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:36"
  condition:
    hash.sha256(0, filesize) == "b89dabfcd23a40d8972759b2a14db7b7982cdb66e8a6ff024174b2946cce628f"
}

rule MalwareBazaar_VisionBot_091_cf0dc2f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cf0dc2f372e1f3c5a5b61bfab4e8a0d87ac7765645cfe991357305d01bf80c15"
    family = "VisionBot"
    file_name = "l8"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:33"
  condition:
    hash.sha256(0, filesize) == "cf0dc2f372e1f3c5a5b61bfab4e8a0d87ac7765645cfe991357305d01bf80c15"
}

rule MalwareBazaar_VisionBot_092_2650917f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2650917f219535e828e34e73acd5ff2d9e3a12d7a2d70fc327e19fc6d329f5ef"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-14 12:56:21"
  condition:
    hash.sha256(0, filesize) == "2650917f219535e828e34e73acd5ff2d9e3a12d7a2d70fc327e19fc6d329f5ef"
}

rule MalwareBazaar_VisionBot_093_a1161920
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a116192010fc4845ced396fd55ed0643346e5473526d30f905289f7cf0e8570e"
    family = "VisionBot"
    file_name = "6"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:43"
  condition:
    hash.sha256(0, filesize) == "a116192010fc4845ced396fd55ed0643346e5473526d30f905289f7cf0e8570e"
}

rule MalwareBazaar_Mirai_094_f3fd40e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3fd40e66e148b38cf1c86154a7a74fb6f65ea9cbdaa21223a3b6ca6e050e6db"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:40"
  condition:
    hash.sha256(0, filesize) == "f3fd40e66e148b38cf1c86154a7a74fb6f65ea9cbdaa21223a3b6ca6e050e6db"
}

rule MalwareBazaar_Mirai_095_91b6dacc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91b6dacc9bb3a2b7349e8480ca31649633f21bd57eb6cb20341ed37ebd3e41e6"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:38"
  condition:
    hash.sha256(0, filesize) == "91b6dacc9bb3a2b7349e8480ca31649633f21bd57eb6cb20341ed37ebd3e41e6"
}

rule MalwareBazaar_Mirai_096_34238df9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34238df9e026adbc9d9f0a45c5efbd9b53614d38d75a679ca5de65beab7644c0"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-14 12:55:35"
  condition:
    hash.sha256(0, filesize) == "34238df9e026adbc9d9f0a45c5efbd9b53614d38d75a679ca5de65beab7644c0"
}

rule MalwareBazaar_Mirai_097_f3aeb587
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3aeb587bc8c1d55930be0bf2c9c4369236a3949495ed71fb2be036edf05b5a2"
    family = "Mirai"
    file_name = "mpsl"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:40"
  condition:
    hash.sha256(0, filesize) == "f3aeb587bc8c1d55930be0bf2c9c4369236a3949495ed71fb2be036edf05b5a2"
}

rule MalwareBazaar_Mirai_098_d2f73f1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d2f73f1f2df1f4b8e73e47f97d380fe9269cf5a36b88d0a3ba948919f411352a"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:37"
  condition:
    hash.sha256(0, filesize) == "d2f73f1f2df1f4b8e73e47f97d380fe9269cf5a36b88d0a3ba948919f411352a"
}

rule MalwareBazaar_Mirai_099_c5e4a972
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5e4a97228efab304b1b8bb1b1e1032ec2a418f441cfc99e4a952b352675275d"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:35"
  condition:
    hash.sha256(0, filesize) == "c5e4a97228efab304b1b8bb1b1e1032ec2a418f441cfc99e4a952b352675275d"
}

rule MalwareBazaar_Mirai_100_3613c5d5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3613c5d56208d2e85f4ec31c950c1fe2565d147639f0eff8b5e583ce9d643dd2"
    family = "Mirai"
    file_name = "ppc"
    file_type = "elf"
    first_seen = "2026-12-14 12:54:32"
  condition:
    hash.sha256(0, filesize) == "3613c5d56208d2e85f4ec31c950c1fe2565d147639f0eff8b5e583ce9d643dd2"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
