# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-29

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 648 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 648 |
| Unique family labels | 11 |
| Unique file types | 7 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 59 |
| Mirai | 26 |
| njrat | 3 |
| Prometei | 3 |
| Dakkatoni | 2 |
| SNOWLIGHT | 2 |
| RevStealer | 1 |
| CoinMiner | 1 |
| AdaptixC2 | 1 |
| Hajime | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 56 |
| exe | 14 |
| zip | 12 |
| sh | 9 |
| macho | 6 |
| js | 2 |
| gz | 1 |

## Per-Sample Analysis

### Sample 1: `1a5223d2cf2cf766`

| Field | Value |
|---|---|
| SHA-256 | `1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3` |
| Family label | `unknown` |
| File name | `Setup.exe` |
| File type | `exe` |
| First seen | `2026-12-29 07:16:05` |
| Reporter | `josie` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `39f5e164d56b266e3548bdd85294654a` |
| SHA-1 | `062dceeda07df5aac17b30730c6162678d7b0d81` |
| SHA-256 | `1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3` |
| SHA3-384 | `c2347f8385f4f2bd0767989c77dbf6ca4a72dd06f40dc5486a0fe003599d52ffe6fb6412848bb0ba71be1f822203c862` |
| IMPHASH | `e424f518899821440aee8b4fd9c6b8d8` |
| TLSH | `T1FD27D905C8EDE8DAF1B949F3226A1449EC167FBE1E864235C23314F96953785A3BC8CD` |
| SSDEEP | `49152:OPc01+9bDNLHOWpMM6357N/yURdpMKbfZjQ8L7fjlvpJbUhM4A:OR18hHOQMM63lV7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_1a5223d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3"
    family = "unknown"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-29 07:16:05"
  condition:
    hash.sha256(0, filesize) == "1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3"
}
```

### Sample 2: `6a87a23df5724203`

| Field | Value |
|---|---|
| SHA-256 | `6a87a23df572420304ee76eedef2f1307e2fb47bab207be8937ecf383b3e3035` |
| Family label | `unknown` |
| File name | `年賀状_2027.exe` |
| File type | `exe` |
| First seen | `2026-12-29 07:01:43` |
| Reporter | `masaomi346` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a684d67a10242cfdc7193ae3cf86862` |
| SHA-1 | `ff1b12b05c55de6ff98b576790fef7bb1c54c7ae` |
| SHA-256 | `6a87a23df572420304ee76eedef2f1307e2fb47bab207be8937ecf383b3e3035` |
| SHA3-384 | `e12572d28ebfed4bef70353601c8695bcf0b9bf2a2ddeeb7653fec77af9a544e21b39596b678ff0bde9f5939b176e779` |
| IMPHASH | `4e2bd2c481372f7ab13b83b63b424e97` |
| TLSH | `T11D764817ECA558E9C0AEC13189669553BB717C485B3123D32BA0F2287F77BE0ADB9344` |
| SSDEEP | `49152:AiW4010L9UluORS82JaSIwE6szXhqXji+MZc13sn1xbwNpr/Xs/iOykQVKCK5Kqb:A3RG382JkJ2cU5/Xs1s5EH` |
| ICON-DHASH | `74e0c4c4d4d4c8d4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_6a87a23d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a87a23df572420304ee76eedef2f1307e2fb47bab207be8937ecf383b3e3035"
    family = "unknown"
    file_name = "年賀状_2027.exe"
    file_type = "exe"
    first_seen = "2026-12-29 07:01:43"
  condition:
    hash.sha256(0, filesize) == "6a87a23df572420304ee76eedef2f1307e2fb47bab207be8937ecf383b3e3035"
}
```

### Sample 3: `0333c900388fa27f`

| Field | Value |
|---|---|
| SHA-256 | `0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0` |
| Family label | `unknown` |
| File name | `0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0` |
| File type | `sh` |
| First seen | `2026-12-29 06:51:48` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c408f8bf4a578ecd8f9b9a624e05782` |
| SHA-1 | `88b296f19044ea981bf29298b9682c9a08fbb921` |
| SHA-256 | `0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0` |
| SHA3-384 | `61b6c45689573c4617d8d441fcf931022d2a77f02702b15b40a5e0324ea085872187493063559c2b72978b9e562d9bfb` |
| TLSH | `T1E87123F2B630DC3478ADA4BCE9D94DD9A9875D3E05F93984209FC8C4924E29D6318F39` |
| SSDEEP | `48:csGnuGnqGntIyan/1W1OBmDBPcmDBPxXRlGRlLIRl4ur5+DtVEgPcCic74S55Dt+:clf7UYRERtIRCuNCKg3X+` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_0333c900
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0"
    family = "unknown"
    file_name = "0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0"
    file_type = "sh"
    first_seen = "2026-12-29 06:51:48"
  condition:
    hash.sha256(0, filesize) == "0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0"
}
```

### Sample 4: `71fb97db4de6dcce`

| Field | Value |
|---|---|
| SHA-256 | `71fb97db4de6dccea5726c11876570070843943bf4c627fb60dddf59ed27a13a` |
| Family label | `unknown` |
| File name | `riscv32` |
| File type | `elf` |
| First seen | `2026-12-29 06:46:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6a81de140a542dd90e85c316740e583` |
| SHA-1 | `1eb8712aa32b9228a3e508e64ef08710b0cfd88b` |
| SHA-256 | `71fb97db4de6dccea5726c11876570070843943bf4c627fb60dddf59ed27a13a` |
| SHA3-384 | `04273a62bcd0723da89bb97474ed52e3a047c015c34672c8f4d7f452189e025b9a24498222b6cc3d7f642002f4d5bc35` |
| TLSH | `T1C5E3F178F8167E18D02965F505CCAD8F42B4393B2B76EA450A8534BE263E2F52F0CED5` |
| SSDEEP | `3072:AaOdyOwA5+/+1n+/WYjZ0wCrrYWWDOpyoIzAhVAROv+UVE3bK:AaOMo2w+OoZpZtoBhuy+USbK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_71fb97db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71fb97db4de6dccea5726c11876570070843943bf4c627fb60dddf59ed27a13a"
    family = "unknown"
    file_name = "riscv32"
    file_type = "elf"
    first_seen = "2026-12-29 06:46:04"
  condition:
    hash.sha256(0, filesize) == "71fb97db4de6dccea5726c11876570070843943bf4c627fb60dddf59ed27a13a"
}
```

### Sample 5: `3d6177c61ea6c1b9`

| Field | Value |
|---|---|
| SHA-256 | `3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078` |
| Family label | `unknown` |
| File name | `3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078` |
| File type | `elf` |
| First seen | `2026-12-29 06:43:48` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18a3fd10df461094d4234bd5f8ceb721` |
| SHA-1 | `b1bfda7c47efe72d4d1dba92981caa782a7d8be6` |
| SHA-256 | `3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078` |
| SHA3-384 | `4d2e33a54e990935fdfa564c71efb02712d9e4a7909888214108194b03e2c2c9d91b9a9ad1ca27e44df1bdfa4903adc6` |
| TLSH | `T1CCF020F85BD45E57D9F421BDD86D43712703C755D55BF757D01440281C03164AF5E690` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqPUAZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqMAsQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_3d6177c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078"
    family = "unknown"
    file_name = "3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078"
    file_type = "elf"
    first_seen = "2026-12-29 06:43:48"
  condition:
    hash.sha256(0, filesize) == "3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078"
}
```

### Sample 6: `ed949079a993f19d`

| Field | Value |
|---|---|
| SHA-256 | `ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372` |
| Family label | `Dakkatoni` |
| File name | `ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372` |
| File type | `elf` |
| First seen | `2026-12-29 06:42:26` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, Dakkatoni, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9436c3f3d25579b04796e19d79e8fbc6` |
| SHA-1 | `8975fb17f0f6e73ec3a64301d110326dddfaf6f4` |
| SHA-256 | `ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372` |
| SHA3-384 | `c3fdf8f64623d9b221ebe5c2c3e952399334f5686dc8463a282203f16761a6a0dc3f94ac1f4a30327b2b55c6e7537f68` |
| TLSH | `T17D23F1095F10EF56DF0108A31D8D96ADD9B7BA9A0B6B3471A8A0BD4F93A51971C9F300` |
| SSDEEP | `768:pwkyTc9pHiGJ7bLxlpuYPW55oXnOsUkAtkgP1NjSfLL5UZmVelHOQAe7r:pxpJNlEYvXndUt/afLuZmVelu9ef` |

#### Technical Assessment

- The sample is tracked as `Dakkatoni` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Dakkatoni_006_ed949079
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372"
    family = "Dakkatoni"
    file_name = "ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372"
    file_type = "elf"
    first_seen = "2026-12-29 06:42:26"
  condition:
    hash.sha256(0, filesize) == "ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372"
}
```

### Sample 7: `90b17aa4e3a4db6a`

| Field | Value |
|---|---|
| SHA-256 | `90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2` |
| Family label | `RevStealer` |
| File name | `90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2.exe` |
| File type | `exe` |
| First seen | `2026-12-29 06:32:25` |
| Reporter | `Tuxxin` |
| Tags | `exe, RevStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `346fead1745c7e8a3fe8fe3b29088021` |
| SHA-1 | `fb4c6b61cc6c9a68a74fcc02f678dd1cb730b118` |
| SHA-256 | `90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2` |
| SHA3-384 | `78226f6229020ad1fe669f2d683791693cf4f279134fcda0d2b843be365b265d9be4901248509ea4e767f70a117a66f9` |
| IMPHASH | `949f48e5bacd862a1761ba98f635b6f3` |
| TLSH | `T183C623EE46E592B090C34640758A53D7B4C1BA8D42F94D2E7DC72C426728CAF614EFBB` |
| SSDEEP | `196608:P7ls1H0MEN51PGELZooCbPpMiugxx4DD2tM8MwlhhlKjsifcB:Tl87K55GK2o42/oA2zNJB` |
| ICON-DHASH | `92a2a2b2b2b2aab2` |

#### Technical Assessment

- The sample is tracked as `RevStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RevStealer_007_90b17aa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2"
    family = "RevStealer"
    file_name = "90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2.exe"
    file_type = "exe"
    first_seen = "2026-12-29 06:32:25"
  condition:
    hash.sha256(0, filesize) == "90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2"
}
```

### Sample 8: `08c5cbe3050f0a5d`

| Field | Value |
|---|---|
| SHA-256 | `08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6` |
| Family label | `CoinMiner` |
| File name | `08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6.exe` |
| File type | `exe` |
| First seen | `2026-12-29 06:32:18` |
| Reporter | `Tuxxin` |
| Tags | `CoinMiner, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `65464de8fd9a9d6d90a05a1692f23e96` |
| SHA-1 | `994e11bb6bbd5ffa2c460016a9e52029d926994d` |
| SHA-256 | `08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6` |
| SHA3-384 | `a3ead55086c99787d013d720237e157f2aee8eb2fb3c7f9e18959ac96908e44610a2ce37d968e83bf2625457bf1b063b` |
| IMPHASH | `a64d3145e447db83572498fb3b87234e` |
| TLSH | `T150A733CBD6EAE769C84255883D87018BB9C820CDD1FA4B3927CE9C157691C7D02CE6F6` |
| SSDEEP | `786432:CP063F95Y5XImixYp86X1DCioxz1K2ssyJNL6mFcvEwB+xN:+D65x4kHFDCioV16sOd6oO+v` |
| ICON-DHASH | `00020890908a02a0` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_008_08c5cbe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6"
    family = "CoinMiner"
    file_name = "08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6.exe"
    file_type = "exe"
    first_seen = "2026-12-29 06:32:18"
  condition:
    hash.sha256(0, filesize) == "08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6"
}
```

### Sample 9: `ba4bb77f040adf24`

| Field | Value |
|---|---|
| SHA-256 | `ba4bb77f040adf24c15b17b98751f9a8ef01c9847c2f8e404219c4762fafa6ee` |
| Family label | `SNOWLIGHT` |
| File name | `ba4bb77f040adf24.bin` |
| File type | `macho` |
| First seen | `2026-12-29 06:24:39` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e455ebdbaf6de167e40a6efda3f63fee` |
| SHA-1 | `2e289174bf76f05a1339ed43d2c65ecb83d3ee74` |
| SHA-256 | `ba4bb77f040adf24c15b17b98751f9a8ef01c9847c2f8e404219c4762fafa6ee` |
| SHA3-384 | `cbad8e6dd1198f3d73f08bc7e4a89d29b11082e3de52ef1050f8a16918ba5dcff2d3f19809049681508986bba607be25` |
| TLSH | `T1A4E23E43AB4C8965C26D42301AF71BC6A615F5B09EE16B8B5750C7217FE13883C72E8F` |
| SSDEEP | `96:x94ZZh5vvUTVZqDDt0TOTLZ0BbFw2IHKk6XrMclSibFqAMcl:z4ZZXvvKVZMt0TO2bVY/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_009_ba4bb77f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba4bb77f040adf24c15b17b98751f9a8ef01c9847c2f8e404219c4762fafa6ee"
    family = "SNOWLIGHT"
    file_name = "ba4bb77f040adf24.bin"
    file_type = "macho"
    first_seen = "2026-12-29 06:24:39"
  condition:
    hash.sha256(0, filesize) == "ba4bb77f040adf24c15b17b98751f9a8ef01c9847c2f8e404219c4762fafa6ee"
}
```

### Sample 10: `edb42e9de74b5219`

| Field | Value |
|---|---|
| SHA-256 | `edb42e9de74b5219bbcc48bbe03fccefb8a94802aba4d6774efb01f0f5739e0a` |
| Family label | `unknown` |
| File name | `boot.js` |
| File type | `js` |
| First seen | `2026-12-29 06:22:07` |
| Reporter | `Root0ne` |
| Tags | `exploit, iOS, js` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd251a40f0fd3bf48df3958b2c604222` |
| SHA-1 | `7b6baa9ffb8b300d471bbc3ba6fcbe37277a0607` |
| SHA-256 | `edb42e9de74b5219bbcc48bbe03fccefb8a94802aba4d6774efb01f0f5739e0a` |
| SHA3-384 | `cd610c1672b3f0ef7b5be9f1190b91881f523409eb52e8ce7fe45249002ddb04eb2ae40eaa89ce61a18af57b166716c9` |
| TLSH | `T14C3293FA75C171320AD734B5849F6482A43FAA65684F84A0C26ED590ED7CCAFE437F44` |
| SSDEEP | `192:58dxc2Wnb9faFgI6nGBgj0QxqNpbbh3UQJzkIaXLAtAy0NNQm5CVyZXktEWy5AsD:58dxc2ipfaFNFQxwp3hEQJzEEs08ySnb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_edb42e9d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "edb42e9de74b5219bbcc48bbe03fccefb8a94802aba4d6774efb01f0f5739e0a"
    family = "unknown"
    file_name = "boot.js"
    file_type = "js"
    first_seen = "2026-12-29 06:22:07"
  condition:
    hash.sha256(0, filesize) == "edb42e9de74b5219bbcc48bbe03fccefb8a94802aba4d6774efb01f0f5739e0a"
}
```

### Sample 11: `0d67c512dbd66dab`

| Field | Value |
|---|---|
| SHA-256 | `0d67c512dbd66dabed45623acdbe03a0710f1e706bcab0509d1f12e7ca5fae6d` |
| Family label | `unknown` |
| File name | `xtz.js` |
| File type | `js` |
| First seen | `2026-12-29 06:22:02` |
| Reporter | `Root0ne` |
| Tags | `js, redirect, SEOPoisoning` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a45fa9bafb1fa8754952ec259e485544` |
| SHA-1 | `03108057c2b0bf3b87639bf626320247b27449d5` |
| SHA-256 | `0d67c512dbd66dabed45623acdbe03a0710f1e706bcab0509d1f12e7ca5fae6d` |
| SHA3-384 | `21f0ad580cef0e0e18d1134e0fc1dac1dac517ede4816d266518f32ac28b3dc749f89d1f373b8ef7fc266076526e3475` |
| TLSH | `T179F110992D8371795532277DDE3B850CF7B640330009D212BDACE8562FB0A6946BAFEC` |
| SSDEEP | `192:pzKjX+9q46P5gyo2c5oHzetfMMge9nSI3hWezbIUMdubsoceAcXZi:pzg+gt5sIo5n9n5vuduYzeAOU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `js`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_0d67c512
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d67c512dbd66dabed45623acdbe03a0710f1e706bcab0509d1f12e7ca5fae6d"
    family = "unknown"
    file_name = "xtz.js"
    file_type = "js"
    first_seen = "2026-12-29 06:22:02"
  condition:
    hash.sha256(0, filesize) == "0d67c512dbd66dabed45623acdbe03a0710f1e706bcab0509d1f12e7ca5fae6d"
}
```

### Sample 12: `6a087c8393577f18`

| Field | Value |
|---|---|
| SHA-256 | `6a087c8393577f187b576a510876b6a2c6f38918f19740e6f84daeb879990d7b` |
| Family label | `AdaptixC2` |
| File name | `agent.x64.exe` |
| File type | `exe` |
| First seen | `2026-12-29 06:21:56` |
| Reporter | `Root0ne` |
| Tags | `AdaptixC2, exe, loader` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `675e29e5c574e90444ff434ee352fb43` |
| SHA-1 | `7a5b08cd26770c95e1a3f3305bad70432a69afe8` |
| SHA-256 | `6a087c8393577f187b576a510876b6a2c6f38918f19740e6f84daeb879990d7b` |
| SHA3-384 | `24525dbf6600e45dcd453d09e865c496df9e6abbc052cba5e9f004525f8a7c477883824524a9b416fb9f15204be94336` |
| IMPHASH | `5054242c9b8865bf990e795b8dee6ef8` |
| TLSH | `T1CCB3029E350304C6EA49C73350F697B03E76BE669EE19A38026DF6311D74734B729352` |
| SSDEEP | `3072:zE9+0BaYpJVf4XSRlgYCLR7a/W28wH9OuzpEBNoyS:g+M7DUYClt2PH9Oui/S` |

#### Technical Assessment

- The sample is tracked as `AdaptixC2` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_AdaptixC2_012_6a087c83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a087c8393577f187b576a510876b6a2c6f38918f19740e6f84daeb879990d7b"
    family = "AdaptixC2"
    file_name = "agent.x64.exe"
    file_type = "exe"
    first_seen = "2026-12-29 06:21:56"
  condition:
    hash.sha256(0, filesize) == "6a087c8393577f187b576a510876b6a2c6f38918f19740e6f84daeb879990d7b"
}
```

### Sample 13: `e9fbaa34520af784`

| Field | Value |
|---|---|
| SHA-256 | `e9fbaa34520af7844724e9ca388d406ecb3e5ac56ec1e96bd18e4afff90dd3ed` |
| Family label | `unknown` |
| File name | `p?t=758eb9f417aadd4c848b67851acc5b5c_36e765784e9119642ad1fe0b31c31f129b868f7d` |
| File type | `exe` |
| First seen | `2026-12-29 06:12:42` |
| Reporter | `anonymous` |
| Tags | `ClickFix, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `14cfe6bf28062f496acbb5fe5700cfd7` |
| SHA-1 | `70cd4e8b7fbb3abe5433e4e3d8e4b149c2d39e86` |
| SHA-256 | `e9fbaa34520af7844724e9ca388d406ecb3e5ac56ec1e96bd18e4afff90dd3ed` |
| SHA3-384 | `fe7eb1a95d73ac5c1688b1ab071412e43d4b029ffb2b7e3028af0f99e106053da0988b44b875a473df3455508c6b34bb` |
| IMPHASH | `83b414e0a76c2d723a5b56f53aba7643` |
| TLSH | `T12E1512C2B5C50FF9C266C8FC8553A941A5367C5947218AFF1299933A3E37AC2CE39B10` |
| SSDEEP | `24576:o2/IaEl+hT6xXRhgeRZm+wEWwFMCF/QAhATcu3laQbfaA9:f/IPAWZHF7ax9smB` |
| ICON-DHASH | `0872703962713004` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_e9fbaa34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9fbaa34520af7844724e9ca388d406ecb3e5ac56ec1e96bd18e4afff90dd3ed"
    family = "unknown"
    file_name = "p?t=758eb9f417aadd4c848b67851acc5b5c_36e765784e9119642ad1fe0b31c31f129b868f7d"
    file_type = "exe"
    first_seen = "2026-12-29 06:12:42"
  condition:
    hash.sha256(0, filesize) == "e9fbaa34520af7844724e9ca388d406ecb3e5ac56ec1e96bd18e4afff90dd3ed"
}
```

### Sample 14: `666f531f645c9dd5`

| Field | Value |
|---|---|
| SHA-256 | `666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8` |
| Family label | `unknown` |
| File name | `666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8` |
| File type | `sh` |
| First seen | `2026-12-29 06:08:56` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18942312873273cd3d02d17307a2685f` |
| SHA-1 | `7f2915bbdee13500ea35fb8664e7e0022fae8465` |
| SHA-256 | `666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8` |
| SHA3-384 | `bd1ebd2bd7c71ec29d2885ac9602f5bcecc9fb7a486a286a16fee0f7fafb9b14fc925998f963efe676174abdee6f8b92` |
| TLSH | `T1C431E0A5F5388B33B588043C5E9D17226A870A3B8531AC4254C3BC6C713E94BB166F2D` |
| SSDEEP | `24:4TZAp/ZEXnIePRiENT6vrOv8lxetxabzMFvMQJXgrd8mACZHc:Aa/W3IiEEqrOvQbcFlJXU8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_666f531f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8"
    family = "unknown"
    file_name = "666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8"
    file_type = "sh"
    first_seen = "2026-12-29 06:08:56"
  condition:
    hash.sha256(0, filesize) == "666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8"
}
```

### Sample 15: `1598dcff5b817891`

| Field | Value |
|---|---|
| SHA-256 | `1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622` |
| Family label | `unknown` |
| File name | `1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622` |
| File type | `elf` |
| First seen | `2026-12-29 06:08:52` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9606e3f1d9443c976f33d58a17288f31` |
| SHA-1 | `bcdbb865327b27973ad6217ed2609010f2176f73` |
| SHA-256 | `1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622` |
| SHA3-384 | `c5f7265f115035abfaaa83348905e167ef69dbb64e98d8f6d8c4d06ba517a3fa5be37ecf60e49fc2828f7a8c2f5782ee` |
| TLSH | `T1EEA39FC84C2DFC72D6C9F47D4E881EA0717B7CB06814D36A4D12139EC89A958ABD6F63` |
| SSDEEP | `3072:6ylrS5e/f3menkRSEmqiKX80/6OVUhGvx9W:6yh3/fWMkRSKiKX6OQGv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_1598dcff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622"
    family = "unknown"
    file_name = "1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622"
    file_type = "elf"
    first_seen = "2026-12-29 06:08:52"
  condition:
    hash.sha256(0, filesize) == "1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622"
}
```

### Sample 16: `c10fe42ae7a9d90e`

| Field | Value |
|---|---|
| SHA-256 | `c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304` |
| Family label | `unknown` |
| File name | `c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304` |
| File type | `elf` |
| First seen | `2026-12-29 06:08:48` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e66015d9be5ab2e9f5feb49ae970194f` |
| SHA-1 | `31112e4fc261f1bc20e8f461d32d10f3ed3bcab5` |
| SHA-256 | `c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304` |
| SHA3-384 | `a2cf1126b58c557ebe1bf5fce69cc45b7872c43fc16c3ac5c5a936f042628d603b55c8a18f4e4a4ba18f6062acede7d3` |
| TLSH | `T113A3D6AAFD429952C4D429BAF92F90C8334307B8D6EE3502DD15DB3171DF99A0F3A611` |
| SSDEEP | `3072:5z0zf1PbOxIJzkdlXjNc1r1haoWnEbS4Li7:5wz9PbKIJQlXjOrFi7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_016_c10fe42a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304"
    family = "unknown"
    file_name = "c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304"
    file_type = "elf"
    first_seen = "2026-12-29 06:08:48"
  condition:
    hash.sha256(0, filesize) == "c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304"
}
```

### Sample 17: `a3f0a181ad5d29ab`

| Field | Value |
|---|---|
| SHA-256 | `a3f0a181ad5d29abd94737728f08f3eab77b2a0bfc7d11388e74cf64e153a350` |
| Family label | `unknown` |
| File name | `DLSS5-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 06:07:07` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51ed26e9e801634722ea2d54f6b6ce6d` |
| SHA-1 | `6b7686e3b93bf80644d36290662db1b2da97aee4` |
| SHA-256 | `a3f0a181ad5d29abd94737728f08f3eab77b2a0bfc7d11388e74cf64e153a350` |
| SHA3-384 | `1ba153d1bbb6400714519562f41a2b4916c041e8b3fe74c386070e4b59a61adbb26d9d8a252cb578a0ed5b52baa90fc5` |
| TLSH | `T12F6423BF245BB0C9E7A349B6A1F1E1D428B581D147FBB1F26AC30B84346D2500789E6F` |
| SSDEEP | `6144:LTCXw9MTvbAFAqgmny13mAQqozZm2Co1MSbDRRa0876M8kMNG0kCZ:swMTjQFgPmA5umhoxnRRb8758QTa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_a3f0a181
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3f0a181ad5d29abd94737728f08f3eab77b2a0bfc7d11388e74cf64e153a350"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:07"
  condition:
    hash.sha256(0, filesize) == "a3f0a181ad5d29abd94737728f08f3eab77b2a0bfc7d11388e74cf64e153a350"
}
```

### Sample 18: `056794295fcc61b3`

| Field | Value |
|---|---|
| SHA-256 | `056794295fcc61b3853d40e82de6174d1529f5dbdd9edc37f39fe9ed1266bbe4` |
| Family label | `unknown` |
| File name | `MultiRoblox-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 06:07:05` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea276ff14da60c769def1a1f501ddd9b` |
| SHA-1 | `a5094aecb2af11982dad4a01bb8ec6b1d0d3ae87` |
| SHA-256 | `056794295fcc61b3853d40e82de6174d1529f5dbdd9edc37f39fe9ed1266bbe4` |
| SHA3-384 | `6f931bb5d42ab300b078f98e0105f23c4b8438577b5549889025cc254e0e165e4fd474d192db7842655ae98ee711e6f7` |
| TLSH | `T1EB1423EAEF4CA491D4FBF1375251FEA5E13E046C08835D3908E848B894891EC2797F8B` |
| SSDEEP | `3072:6p/KGDSjGdQZ0ZBvImS+yHSsBffJ5hrDx7BN4Z4hMN5k1FcW2+FcgpLhKmY8qSFI:dY4UQ6zvI88rhp7BN4j5k1GXqrLkX8zG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_05679429
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "056794295fcc61b3853d40e82de6174d1529f5dbdd9edc37f39fe9ed1266bbe4"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:05"
  condition:
    hash.sha256(0, filesize) == "056794295fcc61b3853d40e82de6174d1529f5dbdd9edc37f39fe9ed1266bbe4"
}
```

### Sample 19: `0f48bb6d379cc5ba`

| Field | Value |
|---|---|
| SHA-256 | `0f48bb6d379cc5bac964434b79724ce9273be99df33916c8d61412f96e020821` |
| Family label | `unknown` |
| File name | `DLSS5-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 06:07:03` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0499ab35ae867cff4eb0cefe4b033589` |
| SHA-1 | `82d090dd25f84a87209bb5f80a8f8d3fd2178f4c` |
| SHA-256 | `0f48bb6d379cc5bac964434b79724ce9273be99df33916c8d61412f96e020821` |
| SHA3-384 | `a61de5b0a4d1949be7d07e9aaddc318f60464886e9325b75bebed1d48b9680f1e44d828e047c6c6a822c5090534de3b1` |
| TLSH | `T1676423FB085AF0CDEB97CAF9A1B1EDD818F543D15B9A52E2DAC11A00242D7510384F9F` |
| SSDEEP | `6144:ncVgV/TaKqgmny13mAQqozZm2CjvyACIhbDRRa0876M8YMNG0kCs:nugVLOgPmA5umhjvybsnRRb87588T7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_0f48bb6d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f48bb6d379cc5bac964434b79724ce9273be99df33916c8d61412f96e020821"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:03"
  condition:
    hash.sha256(0, filesize) == "0f48bb6d379cc5bac964434b79724ce9273be99df33916c8d61412f96e020821"
}
```

### Sample 20: `0e1c91c8120ccd8f`

| Field | Value |
|---|---|
| SHA-256 | `0e1c91c8120ccd8f5bdafd8818fbacc84ea47c9e68318611d77065a2f331cec5` |
| Family label | `unknown` |
| File name | `MultiRoblox-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 06:07:01` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1c5d7c99973e2fa8f9f8394a2eeec7d` |
| SHA-1 | `7a3d66d54b0e34f55cb276a2ed042776e9d00c4d` |
| SHA-256 | `0e1c91c8120ccd8f5bdafd8818fbacc84ea47c9e68318611d77065a2f331cec5` |
| SHA3-384 | `889e4881103ef47db3248221bd1b9f29c63ba5c6e3fe701670d5e8397f6950d397e953c93492db90d24060cd25bb6d6a` |
| TLSH | `T1061423BEBD09A416C86D29358B817E4B620941DA1906EC323C780B3DEDD1CD8529EFCE` |
| SSDEEP | `3072:YpBT5kn4C41hhvucvM/KyY0eR5rMy31f8IOXYeW2+FcgpLhKmY8qSFvgkxJ:5n4CYhhGcemnR5YyOIOIeXqrLkX8jJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_0e1c91c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e1c91c8120ccd8f5bdafd8818fbacc84ea47c9e68318611d77065a2f331cec5"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:01"
  condition:
    hash.sha256(0, filesize) == "0e1c91c8120ccd8f5bdafd8818fbacc84ea47c9e68318611d77065a2f331cec5"
}
```

### Sample 21: `b3a35a19a21ea6a3`

| Field | Value |
|---|---|
| SHA-256 | `b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b` |
| Family label | `unknown` |
| File name | `b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b` |
| File type | `elf` |
| First seen | `2026-12-29 06:05:57` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `080347e0d8e5bf108a42fd7ac1eb8a29` |
| SHA-1 | `f3fd8587dd7692a46a009e570f27b9ab1423ba24` |
| SHA-256 | `b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b` |
| SHA3-384 | `592c6bfc196ca8b2e02bddc82013060cdb0ca8a54481a44faa16fd8129f0f14918fc4f4d6bfcf1be99e509f98f327cc7` |
| TLSH | `T1E0A3F7AAFD829812C4C439BAF96F91CC73530778D2EE31429E05DE3171DF9690E3A651` |
| SSDEEP | `3072:HD+NCyDsh8HA7DYreUKN6+x1/44Tirr5j7:HClDc8HAnYfKw+xIFj7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_b3a35a19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b"
    family = "unknown"
    file_name = "b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b"
    file_type = "elf"
    first_seen = "2026-12-29 06:05:57"
  condition:
    hash.sha256(0, filesize) == "b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b"
}
```

### Sample 22: `24dad8ab0a71dd6c`

| Field | Value |
|---|---|
| SHA-256 | `24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10` |
| Family label | `unknown` |
| File name | `24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10` |
| File type | `elf` |
| First seen | `2026-12-29 06:05:53` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e684dbbb892a9b152cc6cea184554d92` |
| SHA-1 | `62610ffb19b423e7599105cd1c8861c62331ad52` |
| SHA-256 | `24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10` |
| SHA3-384 | `2cfc8bb0bba98f1afe6496303dbb2bb773de7aabd6b1aa82e7d5df034108d6b085ec0da62c7283ff25d94a173b1fa745` |
| TLSH | `T16D933902F99214FDE95AD134835FA626EB70B84913253FDF63C4BA753E68B907E29310` |
| TELFHASH | `t12721a88db3c82a7897ee16223f447937006710f709992dc14b0d9f862c1ffd12b60831` |
| SSDEEP | `1536:HncrNwGc6CobcmvFDurPvunEvjz+oLQMt7IkHWtsXTSk/4+:Hn0Xc6B48D9Ev77P4sjSQ4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_24dad8ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10"
    family = "unknown"
    file_name = "24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10"
    file_type = "elf"
    first_seen = "2026-12-29 06:05:53"
  condition:
    hash.sha256(0, filesize) == "24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10"
}
```

### Sample 23: `10de0a3cf78969df`

| Field | Value |
|---|---|
| SHA-256 | `10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c` |
| Family label | `unknown` |
| File name | `10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c` |
| File type | `elf` |
| First seen | `2026-12-29 06:05:48` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3c3ae18529db91eb707c969a57227b2d` |
| SHA-1 | `1a510b6418a00052daaf56cf24cf73c48127c44a` |
| SHA-256 | `10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c` |
| SHA3-384 | `100af30fc27d4eb0805bc13694b0bae5321a01f63f285083769fb3eb85da5cc9509712604f44e1259ad6b2db5362bca0` |
| TLSH | `T10AA34A45F6A2D7F5FD4B14B1046A9324DB3588B813144EDFEF81AA305DE2690BAAF21C` |
| TELFHASH | `t19311fc964a66217ce68b8bc2cb32863dd1b12309f30518741598f87afe03f954616e17` |
| SSDEEP | `3072:yeLR+BE3LyqLwt3smmfezR8beynejy0DrvSzG24P1XuiptaCQ:ZL4y0nSz7435Q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_10de0a3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c"
    family = "unknown"
    file_name = "10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c"
    file_type = "elf"
    first_seen = "2026-12-29 06:05:48"
  condition:
    hash.sha256(0, filesize) == "10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c"
}
```

### Sample 24: `5cd1d515ff3a0fc3`

| Field | Value |
|---|---|
| SHA-256 | `5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293` |
| Family label | `unknown` |
| File name | `5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293` |
| File type | `elf` |
| First seen | `2026-12-29 06:01:49` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c9275690082e18ae83da52faf958d883` |
| SHA-1 | `3427158cfb31f7ce37512972927164402363d197` |
| SHA-256 | `5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293` |
| SHA3-384 | `8d10674e1fd24f7c682491b1a7165584183a3d43a93cedffae6476a7e76b185e91f70c0941126b6b69d9cd019e5f2bd8` |
| TLSH | `T188C6CF03EC9185E9C1E992318A728256BB71BC495B3027D32F90F77C2E76BD4AE79344` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `196608:5Bd2kunOxz99ngBZatPQasRPO/2IAG7wqj7reTaFbRP+QV4C:532DnOtgBZaN/jACOQbRPJ3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_5cd1d515
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293"
    family = "unknown"
    file_name = "5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293"
    file_type = "elf"
    first_seen = "2026-12-29 06:01:49"
  condition:
    hash.sha256(0, filesize) == "5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293"
}
```

### Sample 25: `ae2c6b4ac1888c76`

| Field | Value |
|---|---|
| SHA-256 | `ae2c6b4ac1888c76f6783ce220fab79a434b063685f5ef0c0f7b5609e23346f7` |
| Family label | `unknown` |
| File name | `smartd` |
| File type | `elf` |
| First seen | `2026-12-29 06:01:06` |
| Reporter | `anonymous` |
| Tags | `elf, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b883342be4afcdcbd04c0d72dedbcc7a` |
| SHA-1 | `650980292cc1e9f215650408d1e1bfa4cbe10e35` |
| SHA-256 | `ae2c6b4ac1888c76f6783ce220fab79a434b063685f5ef0c0f7b5609e23346f7` |
| SHA3-384 | `cb792e980681c78144fe676cd40f3d78b07a90ddd990b971deecba54a20da1a1cf14c239d82a041af2b2e62ea70c5ea3` |
| TLSH | `T18FA68C03EC6529E5C1ED923189B29252BB727C490B3163D32B50F6383FB7BD4AA79750` |
| TELFHASH | `t1d0347553cc72bb5b4fc403229cf9c5c89357e00608927ba96fb48376d4eb48da57936a` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:YmfWqbYIdM1fvUAjzLiEqVErC+R0PNNNIxhVl5uf4pgpc:Y1fvdzLvrgP3NWJUf4pgu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_ae2c6b4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae2c6b4ac1888c76f6783ce220fab79a434b063685f5ef0c0f7b5609e23346f7"
    family = "unknown"
    file_name = "smartd"
    file_type = "elf"
    first_seen = "2026-12-29 06:01:06"
  condition:
    hash.sha256(0, filesize) == "ae2c6b4ac1888c76f6783ce220fab79a434b063685f5ef0c0f7b5609e23346f7"
}
```

### Sample 26: `e7b72f6bad483d3c`

| Field | Value |
|---|---|
| SHA-256 | `e7b72f6bad483d3c950886062b0acde2ef406fe7cad9cda35a26d78a8f58d733` |
| Family label | `unknown` |
| File name | `systemd-timesyncd` |
| File type | `elf` |
| First seen | `2026-12-29 06:00:58` |
| Reporter | `anonymous` |
| Tags | `elf, x86-64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `268d4e9e69b35cfcbbee2022e5b4166e` |
| SHA-1 | `e88d60a5e1f6455ea5289c0f031de788b7c10e21` |
| SHA-256 | `e7b72f6bad483d3c950886062b0acde2ef406fe7cad9cda35a26d78a8f58d733` |
| SHA3-384 | `86661f81f2a08829401d6bbb77b0205aa15581959d8e98eefcfd40b76b4235485338be220b68dcf02274d7e31be9250f` |
| TLSH | `T1F0F58D57BCA11CA6C0AA923289B655927B71FC490F3163D72F50BA7C2FB6BC49C79304` |
| TELFHASH | `t1a57375019cf31e5b6ac60767acf409c5132ad00f0666bae96e64d77839db08d543f72e` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `49152:/nz0U2n3PVDoYywt5irzfgc3MZMbpnNtI/vGcFpYbmTxOOL:/n123K3MybpPI3GcTYbRC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_e7b72f6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7b72f6bad483d3c950886062b0acde2ef406fe7cad9cda35a26d78a8f58d733"
    family = "unknown"
    file_name = "systemd-timesyncd"
    file_type = "elf"
    first_seen = "2026-12-29 06:00:58"
  condition:
    hash.sha256(0, filesize) == "e7b72f6bad483d3c950886062b0acde2ef406fe7cad9cda35a26d78a8f58d733"
}
```

### Sample 27: `568e75490d213da4`

| Field | Value |
|---|---|
| SHA-256 | `568e75490d213da4c6ab4076c3c143620e60f72da53edcfe8f269f6c2f908163` |
| Family label | `unknown` |
| File name | `RuntimeBroker.exe` |
| File type | `exe` |
| First seen | `2026-12-29 05:49:51` |
| Reporter | `josie` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `588974188838cd4c89d34f0011d3fb09` |
| SHA-1 | `4492a7e12e1669c957a6a7f24dc9bde2d059be88` |
| SHA-256 | `568e75490d213da4c6ab4076c3c143620e60f72da53edcfe8f269f6c2f908163` |
| SHA3-384 | `dcee39e0506bdaaa763a09a687db0c76c25393532520d549dacc6290bf09cb68652fe56fe8808cd9afcd42223db62ef5` |
| TLSH | `T153B33A06EEAAD061F253807885396703CE347918172976FB53FC47A0331BEA466BE35B` |
| SSDEEP | `3072:KF1JrfjZ+9yU2gDsf3bL218SuxORb/5I:KF1FjQ9yUFwHUC` |
| ICON-DHASH | `59b271e8d4f13234` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_568e7549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "568e75490d213da4c6ab4076c3c143620e60f72da53edcfe8f269f6c2f908163"
    family = "unknown"
    file_name = "RuntimeBroker.exe"
    file_type = "exe"
    first_seen = "2026-12-29 05:49:51"
  condition:
    hash.sha256(0, filesize) == "568e75490d213da4c6ab4076c3c143620e60f72da53edcfe8f269f6c2f908163"
}
```

### Sample 28: `8e91027f2b1d3a3f`

| Field | Value |
|---|---|
| SHA-256 | `8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543` |
| Family label | `Mirai` |
| File name | `8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543` |
| File type | `elf` |
| First seen | `2026-12-29 05:41:28` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df0ab234ff324632b5b0aea195c479ee` |
| SHA-1 | `6b73ff6b37c229d90a0e4af602c5f959e98bc4c2` |
| SHA-256 | `8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543` |
| SHA3-384 | `bc8c8b63b7bbd029c2526e5fd6f86207a237f5347b1a26ca659ea7119eb12ae5cf2417c11bab59eac6aa700134fa824f` |
| TLSH | `T1C0041A8AFD81AF1585D527BBFE2E418A331317B8D2EE71129D141F2877CA94F0E3A542` |
| SSDEEP | `3072:T2s/ITo7WCkybotgsJ913DhrbW4UYSx7QpUiB5IQggEuaJhnR1rmaabEtnwKSDPr:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRI` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_8e91027f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543"
    family = "Mirai"
    file_name = "8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543"
    file_type = "elf"
    first_seen = "2026-12-29 05:41:28"
  condition:
    hash.sha256(0, filesize) == "8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543"
}
```

### Sample 29: `09133c8ce98dec58`

| Field | Value |
|---|---|
| SHA-256 | `09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23` |
| Family label | `Mirai` |
| File name | `09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23` |
| File type | `elf` |
| First seen | `2026-12-29 05:40:30` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f7d1ed8653406d26a36dd8ce1cac16ea` |
| SHA-1 | `39336251e707e14522533aa2a44349fe6b0ef39c` |
| SHA-256 | `09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23` |
| SHA3-384 | `fa147d5c90bb36ab62564c56689fac926cd592e5d5f23e002862ae2df61cde1adb3619717c61f6471d9cfd79cb7c93a5` |
| TLSH | `T16E52F989FD92D191CDC9137ABD1D89CE3303B3B6D1DA3252DE494F18B2CA48E1E65583` |
| SSDEEP | `192:ClcTnOaDjV79bAT9SK0WIyDZA0LB9XYkTl89Vlscw8a+CT6uBOR0RItQW:CMnLhb4FlDZAsB2Jh+8avT6uB9RiQW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_09133c8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23"
    family = "Mirai"
    file_name = "09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23"
    file_type = "elf"
    first_seen = "2026-12-29 05:40:30"
  condition:
    hash.sha256(0, filesize) == "09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23"
}
```

### Sample 30: `35c3afd02db530f4`

| Field | Value |
|---|---|
| SHA-256 | `35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a` |
| Family label | `Hajime` |
| File name | `35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a` |
| File type | `elf` |
| First seen | `2026-12-29 05:35:48` |
| Reporter | `chka` |
| Tags | `arm, elf, Hajime, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e5ccab3ba1558fe53ca93820139af6d` |
| SHA-1 | `ac3b896450298aee898016000e35bceeb4e8ccd3` |
| SHA-256 | `35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a` |
| SHA3-384 | `b3e9352748b03b1842f838da804e6996233e3a34aac269aa816f19047dc9229f99c362be2977b38cf7b0019ab01c9cc8` |
| TLSH | `T148F068F80BD45E53D9B420BD846903A02702C700941AF763900440180C03068AF6E680` |
| SSDEEP | `6:Btk/t+l7RY4R1+st8zlxQPibhYmhVH8f/I9glqeZqDQKIqGgZsIvhP:BLey5AxQPiemc/TqesQKIq57vZ` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_030_35c3afd0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a"
    family = "Hajime"
    file_name = "35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a"
    file_type = "elf"
    first_seen = "2026-12-29 05:35:48"
  condition:
    hash.sha256(0, filesize) == "35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a"
}
```

### Sample 31: `4bf8cb770f4db58a`

| Field | Value |
|---|---|
| SHA-256 | `4bf8cb770f4db58ab8a75d5498d7969469fd8fc402f90ca5569e9abe9d93171f` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-29 05:28:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4aa9e1c65218c245ea99d6a82a4143cd` |
| SHA-1 | `dfdcc85e2b551687723aa4be77ecccf2d25338e7` |
| SHA-256 | `4bf8cb770f4db58ab8a75d5498d7969469fd8fc402f90ca5569e9abe9d93171f` |
| SHA3-384 | `41a06da9fd9b54da1067d85bcaa78238fce5f77d9bacfc961250223788efc3e7f79fc200359fc8a979eb89b7a23a4585` |
| TLSH | `T1BA936D01BB0D0D87E1675DF03A3F37D1E3ED969021F4A685255EEA8993B1E320686ECD` |
| SSDEEP | `1536:KBWAYAQHAaQN88SzNZMJONK/3zBxXVU33jQzMPYYRjqbxonHxkj7K5Z:KBnQHPA1SzNZ7K/La3rX3nWjAZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_4bf8cb77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4bf8cb770f4db58ab8a75d5498d7969469fd8fc402f90ca5569e9abe9d93171f"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-29 05:28:04"
  condition:
    hash.sha256(0, filesize) == "4bf8cb770f4db58ab8a75d5498d7969469fd8fc402f90ca5569e9abe9d93171f"
}
```

### Sample 32: `afbcf80a05312fec`

| Field | Value |
|---|---|
| SHA-256 | `afbcf80a05312fecfbd001f16488eb28c273dfd3a56c1dbd5ebf3e6b7a8ed98c` |
| Family label | `unknown` |
| File name | `macho_afbcf80a0531.bin` |
| File type | `macho` |
| First seen | `2026-12-29 05:27:20` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ccdd1ccabbf0c43752c69217a95c2d73` |
| SHA-1 | `45869e15eccfc6ea3619738ae5b4c5a8eb4e0b0d` |
| SHA-256 | `afbcf80a05312fecfbd001f16488eb28c273dfd3a56c1dbd5ebf3e6b7a8ed98c` |
| SHA3-384 | `2df1c7af4412b12c0fa24f7e4ba4ad66dc8ba1a3a1724d2cfc0bef6281378b865e9af13de27349b3442cf325a5057d98` |
| TLSH | `T1AD1612D0967D2E62D0CC20724C164F4B176062E6DA08F1E53775E62A7E3BAD3E6A3353` |
| SSDEEP | `49152:e6qI8LtkXpDfGFItYBtCiPWRArVkr9Jc9UXdKfZlHKZYdcBnQa:YZme9U3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_032_afbcf80a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afbcf80a05312fecfbd001f16488eb28c273dfd3a56c1dbd5ebf3e6b7a8ed98c"
    family = "unknown"
    file_name = "macho_afbcf80a0531.bin"
    file_type = "macho"
    first_seen = "2026-12-29 05:27:20"
  condition:
    hash.sha256(0, filesize) == "afbcf80a05312fecfbd001f16488eb28c273dfd3a56c1dbd5ebf3e6b7a8ed98c"
}
```

### Sample 33: `48b44c861c9c96e0`

| Field | Value |
|---|---|
| SHA-256 | `48b44c861c9c96e003a064bb648b54be4f40dfbbbef7695dea332a02cf96e640` |
| Family label | `SNOWLIGHT` |
| File name | `48b44c861c9c96e0.bin` |
| File type | `macho` |
| First seen | `2026-12-29 05:24:09` |
| Reporter | `Tuxxin` |
| Tags | `macho, snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `614652116d40c4c9337fd49b51da1496` |
| SHA-1 | `b045b1f35ae289e4cc32ecbedfc9ea1743e8ebd7` |
| SHA-256 | `48b44c861c9c96e003a064bb648b54be4f40dfbbbef7695dea332a02cf96e640` |
| SHA3-384 | `b9d542f842c83b34e7d50c450608316c44fa087305a907442e66b626a55a792849adb89188fd1f67766a711750894f35` |
| TLSH | `T149E22D43AF4C8965C26D42301AF71BC6A616F5B09EE16B875750C7217EE17883C72E8F` |
| SSDEEP | `96:x94ZZh5vvURVZqDDt0TOTLZ0BbFw2DHKk6XrMclSibFqAMcl:z4ZZXvv4VZMt0TO2bVL/6bMclRbJMcl` |

#### Technical Assessment

- The sample is tracked as `SNOWLIGHT` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SNOWLIGHT_033_48b44c86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48b44c861c9c96e003a064bb648b54be4f40dfbbbef7695dea332a02cf96e640"
    family = "SNOWLIGHT"
    file_name = "48b44c861c9c96e0.bin"
    file_type = "macho"
    first_seen = "2026-12-29 05:24:09"
  condition:
    hash.sha256(0, filesize) == "48b44c861c9c96e003a064bb648b54be4f40dfbbbef7695dea332a02cf96e640"
}
```

### Sample 34: `0d8b45bed92467b3`

| Field | Value |
|---|---|
| SHA-256 | `0d8b45bed92467b380118d769e7efaf878cbe95b578ad8435f2c489fc522407d` |
| Family label | `unknown` |
| File name | `RobloxMulti.zip` |
| File type | `zip` |
| First seen | `2026-12-29 05:15:41` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5d26a5cafe69e9a5153192a1b29951cd` |
| SHA-1 | `ea0168d0a141f2167ad1b3f46b0026d7ecabbf00` |
| SHA-256 | `0d8b45bed92467b380118d769e7efaf878cbe95b578ad8435f2c489fc522407d` |
| SHA3-384 | `c783ca7d47939ccfc2ac6ad2646ee3ae777ffc71876cb089f03d756da8d43d344c7463d2498a643033e5a2efbb967f56` |
| TLSH | `T19A82B0524796C158CF1EA3F95ADD6BA14B9578B88878F6E8451014802FFA3EE13C3A58` |
| SSDEEP | `384:VudrpR2G5z+YAGiZJHN+p8Porv23Oorv23Borv23DYAs52VIXEX7b2:Vu/R2OzIZJHMWAq3bq36q3o52ewC` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_034_0d8b45be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d8b45bed92467b380118d769e7efaf878cbe95b578ad8435f2c489fc522407d"
    family = "unknown"
    file_name = "RobloxMulti.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:41"
  condition:
    hash.sha256(0, filesize) == "0d8b45bed92467b380118d769e7efaf878cbe95b578ad8435f2c489fc522407d"
}
```

### Sample 35: `a1504192aadd1e47`

| Field | Value |
|---|---|
| SHA-256 | `a1504192aadd1e47f0e0333c91bc3140e6f5a3030ff20ff3a5b37058a71477a7` |
| Family label | `unknown` |
| File name | `RBXCrosshair-Extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 05:15:38` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b479cd906af5a469c3e9d2613919845d` |
| SHA-1 | `278bdc1e387b11fd72cdd2017c8fec51f17f0ffb` |
| SHA-256 | `a1504192aadd1e47f0e0333c91bc3140e6f5a3030ff20ff3a5b37058a71477a7` |
| SHA3-384 | `c87697a4745ee97b52e5d172fa2ddb23d6f473d444262581c89856f5247c5b0ee8e58814c4ef814f0dc95004141a716d` |
| TLSH | `T1B065331E0EDB5167D2043978256582FBB67BCBA04ED241D7927338FC9E4D3E068B225E` |
| SSDEEP | `24576:p4DQCpF80DqInHuoZASOFheF1i+Kt51wnW3X4EC0s/DUQp3zb9AQ9DnqZz:inF809oSCETQ51/L6/DJjbqQ9e1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_a1504192
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1504192aadd1e47f0e0333c91bc3140e6f5a3030ff20ff3a5b37058a71477a7"
    family = "unknown"
    file_name = "RBXCrosshair-Extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:38"
  condition:
    hash.sha256(0, filesize) == "a1504192aadd1e47f0e0333c91bc3140e6f5a3030ff20ff3a5b37058a71477a7"
}
```

### Sample 36: `448a7ae4dd10fe7c`

| Field | Value |
|---|---|
| SHA-256 | `448a7ae4dd10fe7c1eba94e2fbea98b8e7f701b895db48a2289df4abe07c2031` |
| Family label | `unknown` |
| File name | `Bloxstrap.zip` |
| File type | `zip` |
| First seen | `2026-12-29 05:15:35` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `464f9a3411d8ba31f918431053e78c24` |
| SHA-1 | `ba67ad44b3606736dabb7acb44e06e838a89a4e1` |
| SHA-256 | `448a7ae4dd10fe7c1eba94e2fbea98b8e7f701b895db48a2289df4abe07c2031` |
| SHA3-384 | `ff7c8b6546698de90d0129ee11262482317efae13aca669abf84a9b98ff3ef1c4613a4af4bdff1e7bb6cdb9c502ac560` |
| TLSH | `T1359412D7B444AF91F3EE90B965FB4B349C8F0C23479F2DAAA22605844E17FE94D97204` |
| SSDEEP | `6144:CUYBSZ0iFRo0WeGiAYBSZ0iFRo0WeGiZYBSZ0iFRo0WeGiVYBSZ0iFRo0WeGiXUK:CteGAeGneGneGFK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_448a7ae4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "448a7ae4dd10fe7c1eba94e2fbea98b8e7f701b895db48a2289df4abe07c2031"
    family = "unknown"
    file_name = "Bloxstrap.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:35"
  condition:
    hash.sha256(0, filesize) == "448a7ae4dd10fe7c1eba94e2fbea98b8e7f701b895db48a2289df4abe07c2031"
}
```

### Sample 37: `a3c336f6c77dc277`

| Field | Value |
|---|---|
| SHA-256 | `a3c336f6c77dc27723d3c1c6c46a9d77028b499ba53aee504b5198630bd5979f` |
| Family label | `unknown` |
| File name | `BloxShade-Extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 05:15:32` |
| Reporter | `lukasch` |
| Tags | `none` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `80b05f66ea820640bd4902ffaf7230f1` |
| SHA-1 | `e2483f5e5eea9fa7e60cee32bf64d8f9c6581203` |
| SHA-256 | `a3c336f6c77dc27723d3c1c6c46a9d77028b499ba53aee504b5198630bd5979f` |
| SHA3-384 | `79db32e7f766e6e986242b6df956812e484ce0f4b53d14a07e6781c403e058a6cc35a7eca8606e0f101ba565105041ab` |
| TLSH | `T1469423A6F3DC5213F01A95BA7B093CBFE862C5F5A51B4589070BF6B8C4919EB3708349` |
| SSDEEP | `12288:lOi23XgiT7sehAE8u5c1tV9jorFv/vXRlrD0Xr:l43vT73hAENW/9iF3p5D2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_a3c336f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3c336f6c77dc27723d3c1c6c46a9d77028b499ba53aee504b5198630bd5979f"
    family = "unknown"
    file_name = "BloxShade-Extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:32"
  condition:
    hash.sha256(0, filesize) == "a3c336f6c77dc27723d3c1c6c46a9d77028b499ba53aee504b5198630bd5979f"
}
```

### Sample 38: `652df61891fac5eb`

| Field | Value |
|---|---|
| SHA-256 | `652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4` |
| Family label | `unknown` |
| File name | `652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4` |
| File type | `elf` |
| First seen | `2026-12-29 05:00:09` |
| Reporter | `EnthecSolutions` |
| Tags | `arm, elf, enthec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e072d7fb488500964479f6cc8930ad12` |
| SHA-1 | `2971c0ed720ae9ba8deb943bbbd605919061229d` |
| SHA-256 | `652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4` |
| SHA3-384 | `70d06318abf7dfc4705cf7bc34b94224cc59674a2f5e7110cfc7a68abf58dd2f19417b84a9e08bb78095bf207a16c699` |
| TLSH | `T119B21A92FA849C51C5C629BEE91F42DD33034F98D3DE3606DE01FE2478BEA494A39E51` |
| TELFHASH | `t1f2017bf7ce640aec17f5834942c7345c4ef932ba0348a5974e1d770e8083895b758d22` |
| SSDEEP | `384:OMpErNnXC+1+Iw+VYKHtcz7kIYsSwWJ4EsmK0KqU5pHNay8wx+5AFlLDLJZ7E:O2ErNnXC+1BtkYoRPpHNal5ATr7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_652df618
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4"
    family = "unknown"
    file_name = "652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4"
    file_type = "elf"
    first_seen = "2026-12-29 05:00:09"
  condition:
    hash.sha256(0, filesize) == "652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4"
}
```

### Sample 39: `43826c699e8ee609`

| Field | Value |
|---|---|
| SHA-256 | `43826c699e8ee6090ca39520adc4f3006b67018f39c321b0bd8b0469cbe799fb` |
| Family label | `unknown` |
| File name | `DLSS5-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 04:54:10` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, discord, infostealer, loprb, polymorphic, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a5d136b898d506700373195096e44e2` |
| SHA-1 | `7f87dd9789d8c7cfb9d57ed9c16f87f8ddf87339` |
| SHA-256 | `43826c699e8ee6090ca39520adc4f3006b67018f39c321b0bd8b0469cbe799fb` |
| SHA3-384 | `f2ecec2a6807727578bfc4e53addc4769ed80c8a4e582c5349772d6cd149f34b7db8d7ed2a5ee22157657034c7245d16` |
| TLSH | `T14164233B985BF199FA93DEF9A172C6C429B943E01BCE62B6D9810905342C3501BC5EDB` |
| SSDEEP | `6144:4PlZgk8Vyqgmny13mAQqozZm2Cxm7SbbDRRa0876M8wMNG0kCk:4PlqtPgPmA5umh0ubnRRb8758kTj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_43826c69
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43826c699e8ee6090ca39520adc4f3006b67018f39c321b0bd8b0469cbe799fb"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:54:10"
  condition:
    hash.sha256(0, filesize) == "43826c699e8ee6090ca39520adc4f3006b67018f39c321b0bd8b0469cbe799fb"
}
```

### Sample 40: `6c7d56b42fc2b9f0`

| Field | Value |
|---|---|
| SHA-256 | `6c7d56b42fc2b9f0f7b416bd3c596418f99217fe301beb441f5251c41edbcf09` |
| Family label | `unknown` |
| File name | `MultiRoblox-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 04:54:03` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, discord, infostealer, loprb, polymorphic, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a530c9539c80a3d38a03183533a83798` |
| SHA-1 | `be44cca4d1e026e7e253807989bf37896435cca8` |
| SHA-256 | `6c7d56b42fc2b9f0f7b416bd3c596418f99217fe301beb441f5251c41edbcf09` |
| SHA3-384 | `d6b2a866160a88fe9355beea0467854527d8365123e169907674deb584e089cb6dc788877575f6f180c0e0ea01f22c73` |
| TLSH | `T1B31412E82E4B7C60D5BEF435AF52EF4A91A1846D2B10FC121C691799C4DF49C036BECA` |
| SSDEEP | `6144:BDWRnm+gMUeCC2xOZVfHLz+Ln7LQWXqrLkX82y6:Km+RUeCXOZAL7fXAH96` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_6c7d56b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c7d56b42fc2b9f0f7b416bd3c596418f99217fe301beb441f5251c41edbcf09"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:54:03"
  condition:
    hash.sha256(0, filesize) == "6c7d56b42fc2b9f0f7b416bd3c596418f99217fe301beb441f5251c41edbcf09"
}
```

### Sample 41: `713bc90fc5080b16`

| Field | Value |
|---|---|
| SHA-256 | `713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1` |
| Family label | `unknown` |
| File name | `713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1` |
| File type | `gz` |
| First seen | `2026-12-29 04:51:48` |
| Reporter | `chka` |
| Tags | `archive, gz, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f8727da76aff44c193232a5519196a04` |
| SHA-1 | `9a831dfe47bda15c1a8e73150dc1d3555807d7fb` |
| SHA-256 | `713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1` |
| SHA3-384 | `0d92e25f018ea07942a8fd924b338baee7980159d7708eccd5caaa82c77a0041c9df5b99b933c0cff4d41297e5f31e8e` |
| TLSH | `T1761423ED63969D6F284039E053BA3C3C2F6F51C91310B1AEDEB525038E57914A1B7E36` |
| SSDEEP | `6144:Sk9wcj4sAUd8gusT9xr0kWsdpXoS2V3X0:Sk9wcj4sBdvxwk1pYS2R0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_041_713bc90f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1"
    family = "unknown"
    file_name = "713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1"
    file_type = "gz"
    first_seen = "2026-12-29 04:51:48"
  condition:
    hash.sha256(0, filesize) == "713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1"
}
```

### Sample 42: `96f5ec8defca3dfb`

| Field | Value |
|---|---|
| SHA-256 | `96f5ec8defca3dfb947cc001632dd31fa0c5e36f0b5616335207a7d002f15807` |
| Family label | `unknown` |
| File name | `url_96f5ec8defca3dfb.bin` |
| File type | `sh` |
| First seen | `2026-12-29 04:42:15` |
| Reporter | `malwareontap` |
| Tags | `dropper, honeypot, redispot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `93a38ba86b85c1cb389184f2e82e4b0a` |
| SHA-1 | `3675a8293ebbc82e3e9fa9815870543f2afd2408` |
| SHA-256 | `96f5ec8defca3dfb947cc001632dd31fa0c5e36f0b5616335207a7d002f15807` |
| SHA3-384 | `dfe3b75902d4847e0e20fde0836e8ba111e99c98fdfe3a7110882fb2b6f5d00234aea0ab345e0055e33fe57f9b27919e` |
| TLSH | `T13C3111F2E4384B3639944438ED9B519819832B3F457A38EBB001F97871BDD9AA074735` |
| SSDEEP | `24:cz/sjtGyNn4HKElxsxvG86vHBr+ULUhzBbSR64IPZAKx:+szNn4qdx4vZubSRyp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_96f5ec8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96f5ec8defca3dfb947cc001632dd31fa0c5e36f0b5616335207a7d002f15807"
    family = "unknown"
    file_name = "url_96f5ec8defca3dfb.bin"
    file_type = "sh"
    first_seen = "2026-12-29 04:42:15"
  condition:
    hash.sha256(0, filesize) == "96f5ec8defca3dfb947cc001632dd31fa0c5e36f0b5616335207a7d002f15807"
}
```

### Sample 43: `43e7b145e4586c42`

| Field | Value |
|---|---|
| SHA-256 | `43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14` |
| Family label | `unknown` |
| File name | `43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14.exe` |
| File type | `exe` |
| First seen | `2026-12-29 04:42:05` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `525626533804aa52a2d0b9f61afe074e` |
| SHA-1 | `45749190ce5d31956781e685d3ecdea02bda8c82` |
| SHA-256 | `43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14` |
| SHA3-384 | `961b5dc3099ae455b1e280ea52e1e91288fd09dd3ab7beec115d483da38397e0bcd00a5638bb8c82c0be764e14bdc53e` |
| IMPHASH | `88016fcdef7f227c62171d0afad9aae4` |
| TLSH | `T15AB5E03FB28B653EE06E5A3679B2E210583B6A61A5134C16D7F4C88CCF254711E3E787` |
| SSDEEP | `49152:JuI2hPiAn9ookAlkNcTQzCD207sBHvJmOs9O:J5OqAn9MckzCD202yO` |
| ICON-DHASH | `d649696969591bcc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_043_43e7b145
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14"
    family = "unknown"
    file_name = "43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14.exe"
    file_type = "exe"
    first_seen = "2026-12-29 04:42:05"
  condition:
    hash.sha256(0, filesize) == "43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14"
}
```

### Sample 44: `f8f81120ab75a812`

| Field | Value |
|---|---|
| SHA-256 | `f8f81120ab75a812af36482d47cf1cb4d33735c74c84181db19fee3b3b031567` |
| Family label | `unknown` |
| File name | `cTJ.exe` |
| File type | `exe` |
| First seen | `2026-12-29 04:42:01` |
| Reporter | `anonymous` |
| Tags | `ClickFix, exe, Go, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `37a21fc5a58ee169432702b8e6b3265d` |
| SHA-1 | `1c9e5187d67e0d9d2b8773f81936e07b4089d2fd` |
| SHA-256 | `f8f81120ab75a812af36482d47cf1cb4d33735c74c84181db19fee3b3b031567` |
| SHA3-384 | `e8a86d082fe17f46d6bfc83c46e2eeec6036151ab0a267075e5e9cc45d157738e33a1c0f47bfdd4511226d9a14d4a7bd` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1B4068C077CD089E5D0AA933A84B692527A71BC089F3137D36F3066782F367C4AE7A754` |
| SSDEEP | `49152:ZXKsTYjiPqgJieQa/nnQPuY57p05MBX63VyfhOMXzbda2cg+fKUJ:Z8xeQK7O63VBQcHF` |
| ICON-DHASH | `cc96f0e8e8f0b24d` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_f8f81120
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8f81120ab75a812af36482d47cf1cb4d33735c74c84181db19fee3b3b031567"
    family = "unknown"
    file_name = "cTJ.exe"
    file_type = "exe"
    first_seen = "2026-12-29 04:42:01"
  condition:
    hash.sha256(0, filesize) == "f8f81120ab75a812af36482d47cf1cb4d33735c74c84181db19fee3b3b031567"
}
```

### Sample 45: `ff559b6e2aa1e973`

| Field | Value |
|---|---|
| SHA-256 | `ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb` |
| Family label | `Mirai` |
| File name | `ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb` |
| File type | `elf` |
| First seen | `2026-12-29 04:40:44` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c5451eefbdaa4811114017bc614c7f31` |
| SHA-1 | `f3c288a4c35c34fea58f63447117c33340eabe30` |
| SHA-256 | `ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb` |
| SHA3-384 | `f29953405a3b865d8ca0c43d245135e8cc2d4120c8af4363f16051296c1f985f856bb404cb015de8633e289f84e3c899` |
| TLSH | `T1B973088ABC919A5655D423BBBE6E85CE330323B8D2DF7103DD055F18B6CA84F0E7A542` |
| SSDEEP | `1536:CMn12A//SrRftY97WARbIcbboW+zLsYtJ913DhrPDysX+4if3LEVwjUtJ:T2s/ITo7WCkybotgsJ913DhrbW4UYS6` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_ff559b6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb"
    family = "Mirai"
    file_name = "ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb"
    file_type = "elf"
    first_seen = "2026-12-29 04:40:44"
  condition:
    hash.sha256(0, filesize) == "ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb"
}
```

### Sample 46: `9f03d5dd7ad8611b`

| Field | Value |
|---|---|
| SHA-256 | `9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826` |
| Family label | `unknown` |
| File name | `9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826` |
| File type | `elf` |
| First seen | `2026-12-29 04:40:06` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e3f914d3c60608b572ef94abd7c6fabb` |
| SHA-1 | `83662c591cd0b43ca6a92832110a012047fceeb2` |
| SHA-256 | `9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826` |
| SHA3-384 | `c29998c2dcc7b173ada52ad8262040e376feb35dedc9fd359dd6a7cb60d4f02f2e01a1b9cdbe1e4ed31fd80085386008` |
| TLSH | `T189430205AF24EE56DF000C73298D9BAC9D7ABB4A47ABB17168A1E84FD7E11D65C4F300` |
| SSDEEP | `1536:pxpJNlEYvXndUt/afLuZmVelu9eoCtcCCzNZ:phNlHuBafLeBtfCzX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_046_9f03d5dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826"
    family = "unknown"
    file_name = "9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826"
    file_type = "elf"
    first_seen = "2026-12-29 04:40:06"
  condition:
    hash.sha256(0, filesize) == "9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826"
}
```

### Sample 47: `a07049075cc81f7e`

| Field | Value |
|---|---|
| SHA-256 | `a07049075cc81f7ed4fd9a72b2b3a4a8a7eb099255a4d2f930097afad554df6e` |
| Family label | `unknown` |
| File name | `runixfa-luka` |
| File type | `macho` |
| First seen | `2026-12-29 04:39:21` |
| Reporter | `anonymous` |
| Tags | `ClickFix, Go, Mach-O, macho, macOS, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3b7e209876a21f790ebd1487d16e43fa` |
| SHA-1 | `6ce826f7b2a63164b0828c8eb8721c1a67790633` |
| SHA-256 | `a07049075cc81f7ed4fd9a72b2b3a4a8a7eb099255a4d2f930097afad554df6e` |
| SHA3-384 | `7298bf5e9dc1f11179be8062a876f5f3e505da86377ee37334ef151f9fe48af617b1430ed709297f51936b8481060fb8` |
| TLSH | `T1A5676966F899B895C5EEC5349E32437ABB303C490BA493D70650B7286F727E0CB72791` |
| SSDEEP | `196608:2qZrZhAph96ed8dWXKNNvGZg68cVtSOt8SGDMFNMTH0pSxVvBdRoMz:2bd8dvvOZdbtSO/FNMr0pSxdrRoQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_a0704907
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a07049075cc81f7ed4fd9a72b2b3a4a8a7eb099255a4d2f930097afad554df6e"
    family = "unknown"
    file_name = "runixfa-luka"
    file_type = "macho"
    first_seen = "2026-12-29 04:39:21"
  condition:
    hash.sha256(0, filesize) == "a07049075cc81f7ed4fd9a72b2b3a4a8a7eb099255a4d2f930097afad554df6e"
}
```

### Sample 48: `a020974d83c1e27a`

| Field | Value |
|---|---|
| SHA-256 | `a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7` |
| Family label | `Dakkatoni` |
| File name | `a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7` |
| File type | `elf` |
| First seen | `2026-12-29 04:09:10` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, Dakkatoni, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f55e9d68a8056dfce7280f85fc0f5263` |
| SHA-1 | `f158a9ea2d903c54a044c299b1b3bbfc3ae3acbf` |
| SHA-256 | `a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7` |
| SHA3-384 | `c06f7fd6dd4ba784cb0230e2311401b4cb257c0f050d8f05ad8fe6d6958b22feddc335a1378370f141bafcb997cfd509` |
| TLSH | `T13FA3124AFF359D0ADB0009B717DA9E8EDC6D7B6A42CBB8B469C2948F53910CD7853208` |
| SSDEEP | `1536:pxpJNlEYvXndUt/afLuZmVelu9eoCtcCCzNbC4RWC0CQFW3RLlNCzgb0OmfPn+W:phNlHuBafLeBtfCzpta8xlBIOdW` |

#### Technical Assessment

- The sample is tracked as `Dakkatoni` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Dakkatoni_048_a020974d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7"
    family = "Dakkatoni"
    file_name = "a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7"
    file_type = "elf"
    first_seen = "2026-12-29 04:09:10"
  condition:
    hash.sha256(0, filesize) == "a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7"
}
```

### Sample 49: `450534d2e127a934`

| Field | Value |
|---|---|
| SHA-256 | `450534d2e127a93457a1589b546e90392f290f53454d84afb93194347b8792eb` |
| Family label | `unknown` |
| File name | `DLSS5-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 04:05:28` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, discord, infostealer, polymorphic, rbxlop, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `44b9c473df60c0f03b6bbf8f7f08b4a8` |
| SHA-1 | `fa8c7c0066a1c8f6a99ebb8fa7443d7a4831be2e` |
| SHA-256 | `450534d2e127a93457a1589b546e90392f290f53454d84afb93194347b8792eb` |
| SHA3-384 | `c230a3217e2cbdbb4028292552ba092a5d544dc5f3eaf5880defb5c6c045dc3a7448fe797b50e37a520439acba2c4b39` |
| TLSH | `T1C664233B9917B29AF773DBFE70F2A8C81CF153D08ACEA16385830649643D6944E85E47` |
| SSDEEP | `6144:LuuZkIziqgmny13mAQqozZm2CoLjsnbDRRa0876M8EMNG0kC3:Lb/gPmA5umhoLQnnRRb8758wTs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_450534d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "450534d2e127a93457a1589b546e90392f290f53454d84afb93194347b8792eb"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:05:28"
  condition:
    hash.sha256(0, filesize) == "450534d2e127a93457a1589b546e90392f290f53454d84afb93194347b8792eb"
}
```

### Sample 50: `bcf23c9756853121`

| Field | Value |
|---|---|
| SHA-256 | `bcf23c975685312115f016febde6dca08c7b7f0f7b832d0d9e924db998224c14` |
| Family label | `unknown` |
| File name | `MultiRoblox-extension.zip` |
| File type | `zip` |
| First seen | `2026-12-29 04:05:20` |
| Reporter | `lukasch` |
| Tags | `chrome-extension, discord, infostealer, polymorphic, rbxlop, roblox, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2407df2ecc669f0db3733d35dc2d266b` |
| SHA-1 | `4186235aae9cd50cbdd01aef00197558d9beb753` |
| SHA-256 | `bcf23c975685312115f016febde6dca08c7b7f0f7b832d0d9e924db998224c14` |
| SHA3-384 | `db170fdb101d4ec4eae5f1e98344c9592501ae88b0d1b1c6803bcca201a3e76f1b4e25efc8f7830b9b24d5fce26aa353` |
| TLSH | `T11B1413EFAD4CB454DD7D34351743BFE7D025186D2C83A84BAF6208A4E85309C656FACA` |
| SSDEEP | `6144:23DDG5szAeMLDJSIrZEu2qMXqrLkX8r8h5:ggSAeMLdSINaXAHq5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_bcf23c97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcf23c975685312115f016febde6dca08c7b7f0f7b832d0d9e924db998224c14"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:05:20"
  condition:
    hash.sha256(0, filesize) == "bcf23c975685312115f016febde6dca08c7b7f0f7b832d0d9e924db998224c14"
}
```

### Sample 51: `f273ba45524bfa49`

| Field | Value |
|---|---|
| SHA-256 | `f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6` |
| Family label | `unknown` |
| File name | `f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6.exe` |
| File type | `exe` |
| First seen | `2026-12-29 03:52:15` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `41c84957850c53bc07631950cacdc367` |
| SHA-1 | `87a0cbbdfc4ac53e8a9d48f7f4ac41cb9c26c1a8` |
| SHA-256 | `f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6` |
| SHA3-384 | `4177274382f4440b82a3e1b2860698addcf44cc98e52a6ad86d3bda39a78761002bda6bd8b9f1c84fab162fc9fb9ac2f` |
| IMPHASH | `39002970b915f97581e57bbd28e1c67a` |
| TLSH | `T193030A82FBD66DADDD21D7369DE79335727CF88125229F5B5324CA322E136C02F29608` |
| SSDEEP | `768:6r8DxSw/vdRkx1BO9drbPPaWPFzlZ1fU51iaFRRH2LfHqZRm:6YSw/HiMdrzaUFdU54aE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_f273ba45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6"
    family = "unknown"
    file_name = "f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:52:15"
  condition:
    hash.sha256(0, filesize) == "f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6"
}
```

### Sample 52: `4b71eee9d28351b3`

| Field | Value |
|---|---|
| SHA-256 | `4b71eee9d28351b32fc7478bba83f998ab8cd4ef8a8156d82b44b1ce24b4f677` |
| Family label | `unknown` |
| File name | `url_4b71eee9d28351b3.bin` |
| File type | `sh` |
| First seen | `2026-12-29 03:42:22` |
| Reporter | `malwareontap` |
| Tags | `dropper, honeypot, redispot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b4db40357a45b9fe949a9595e91a196` |
| SHA-1 | `5a633aa4271a2444be06b579771ec1cf7400b2e2` |
| SHA-256 | `4b71eee9d28351b32fc7478bba83f998ab8cd4ef8a8156d82b44b1ce24b4f677` |
| SHA3-384 | `5cf95e5266d5eed3b0c0fc86ba55afd08310b86c1ba21f273866f3a763e2e60e1461f00a9fa41260c6417ffabc55315f` |
| TLSH | `T1B0311FF2E4384B363994443CED9B41981A832B3B45BA38EBB001F87871BDD9AA074731` |
| SSDEEP | `24:MfO/sjtGyNn4HKElxsxvG86vHBr+ULUhzBbSR64IPZAKx:sYszNn4qdx4vZubSRyp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_4b71eee9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b71eee9d28351b32fc7478bba83f998ab8cd4ef8a8156d82b44b1ce24b4f677"
    family = "unknown"
    file_name = "url_4b71eee9d28351b3.bin"
    file_type = "sh"
    first_seen = "2026-12-29 03:42:22"
  condition:
    hash.sha256(0, filesize) == "4b71eee9d28351b32fc7478bba83f998ab8cd4ef8a8156d82b44b1ce24b4f677"
}
```

### Sample 53: `a707b3a3f4802117`

| Field | Value |
|---|---|
| SHA-256 | `a707b3a3f4802117f71fa275aa461137ec860dc4120c5af9b44861908c6b3a40` |
| Family label | `unknown` |
| File name | `url_a707b3a3f4802117.bin` |
| File type | `sh` |
| First seen | `2026-12-29 03:42:16` |
| Reporter | `malwareontap` |
| Tags | `dropper, honeypot, redispot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c0ed604c3465fc73287d406ee50c6732` |
| SHA-1 | `e04e9bad35337e15c31b13bf3e394e1c7d125e67` |
| SHA-256 | `a707b3a3f4802117f71fa275aa461137ec860dc4120c5af9b44861908c6b3a40` |
| SHA3-384 | `524a3b5e361bec803f51f9f8483b6073ec20a4828b74b4940845c17a7e36cbfb74cb3f6bba56d4e20e90c4916bc56a9a` |
| TLSH | `T1133100F2E4284B3639944438AD9B415819832B3B45BA38EBA001F87871BD9DAA074731` |
| SSDEEP | `24:75/sjtGyNn4HKElxsxvG86vHBr+ULUhzBbSR64IPZAKx:7ZszNn4qdx4vZubSRyp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_a707b3a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a707b3a3f4802117f71fa275aa461137ec860dc4120c5af9b44861908c6b3a40"
    family = "unknown"
    file_name = "url_a707b3a3f4802117.bin"
    file_type = "sh"
    first_seen = "2026-12-29 03:42:16"
  condition:
    hash.sha256(0, filesize) == "a707b3a3f4802117f71fa275aa461137ec860dc4120c5af9b44861908c6b3a40"
}
```

### Sample 54: `98502234bd859c86`

| Field | Value |
|---|---|
| SHA-256 | `98502234bd859c862ff03561a120d8b7af4c44604be3646e33fa404fb9aaab7b` |
| Family label | `unknown` |
| File name | `macho_98502234bd85.bin` |
| File type | `macho` |
| First seen | `2026-12-29 03:37:44` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `88a0e30a9d2a6fd7205d580c398609a9` |
| SHA-1 | `50cb6298dafe5fdeb87cc534fb7481d9c058952b` |
| SHA-256 | `98502234bd859c862ff03561a120d8b7af4c44604be3646e33fa404fb9aaab7b` |
| SHA3-384 | `393e376c5b7a9b6c81ad94ae0ef4e1cb3b1d0c9f1e738d5821139f89d8662c204aff1cd7ea66385e88a6bae24c49e260` |
| TLSH | `T1C21612304A6F60A3D8450033ADDA4F59067026B0CD4EECEA4355A2B59F377D3B3A65BB` |
| SSDEEP | `49152:h0OJ6TyXp/qZUSNuB0X5EAE++/fU/AUU8FXiEOdCpNbB/C9aSfuXwPHEoWqc/:hXFVwNd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_054_98502234
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98502234bd859c862ff03561a120d8b7af4c44604be3646e33fa404fb9aaab7b"
    family = "unknown"
    file_name = "macho_98502234bd85.bin"
    file_type = "macho"
    first_seen = "2026-12-29 03:37:44"
  condition:
    hash.sha256(0, filesize) == "98502234bd859c862ff03561a120d8b7af4c44604be3646e33fa404fb9aaab7b"
}
```

### Sample 55: `208e34a7de7481fc`

| Field | Value |
|---|---|
| SHA-256 | `208e34a7de7481fc6f9183b14391650994ad0ac5ace980612e5e7df990ca151c` |
| Family label | `njrat` |
| File name | `0935e6874a831c964e1645bce423b253.exe` |
| File type | `exe` |
| First seen | `2026-12-29 03:35:17` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0935e6874a831c964e1645bce423b253` |
| SHA-1 | `2a036b5fdcea80c4edc11b1ded68762f77c52628` |
| SHA-256 | `208e34a7de7481fc6f9183b14391650994ad0ac5ace980612e5e7df990ca151c` |
| SHA3-384 | `ad9097484bdecd972270391152573043ce8a91919042132ffd3a541f4162d2fda9702c75f70bd66a6f72d50ec617186a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1BDE2164EB7688229C29D19780DB2532087F1F28BC951DF4B1CDA50CE6F63AD46642BFD` |
| SSDEEP | `384:kHW6bUSl2XMR4SbqBYAfZhsBmHaPXaOWQ+dcs//34LAZSTzMrjaOWw+dcs//34Lj:k26bUq2XbAqHBOs6bWQuHqSrXWwuHqj` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_055_208e34a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "208e34a7de7481fc6f9183b14391650994ad0ac5ace980612e5e7df990ca151c"
    family = "njrat"
    file_name = "0935e6874a831c964e1645bce423b253.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:35:17"
  condition:
    hash.sha256(0, filesize) == "208e34a7de7481fc6f9183b14391650994ad0ac5ace980612e5e7df990ca151c"
}
```

### Sample 56: `1e74b25fc9ab2712`

| Field | Value |
|---|---|
| SHA-256 | `1e74b25fc9ab271267a86b1a6384ca02f54e3dd38cf89f992fdc4a822d3a5340` |
| Family label | `njrat` |
| File name | `045c25f9e7c85cd5e8fc6b24a772730e.exe` |
| File type | `exe` |
| First seen | `2026-12-29 03:35:12` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `045c25f9e7c85cd5e8fc6b24a772730e` |
| SHA-1 | `1d4778f04c8dfd35631fe2cc120e194155b6d8b3` |
| SHA-256 | `1e74b25fc9ab271267a86b1a6384ca02f54e3dd38cf89f992fdc4a822d3a5340` |
| SHA3-384 | `a5bc447a896c1f2ba4df53372deb54eb7c1fea737eb5dbbe7ef39f285974e03568c021a7672df9ce6e7320087d8d49f1` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T158B2068A7BF64630C6BD1AB489F3232542B9E7878422C75F4CCD50CF6AA77C45640EE9` |
| SSDEEP | `384:BiURxJTt/6ECAaWhy/DHNCZElrP10LZWtqO7ctJNl/R3G0CTC2PaEkUPeZmp:Bx5tCqxybsU71WWtqO7OZBEVSVUPeZo` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_056_1e74b25f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e74b25fc9ab271267a86b1a6384ca02f54e3dd38cf89f992fdc4a822d3a5340"
    family = "njrat"
    file_name = "045c25f9e7c85cd5e8fc6b24a772730e.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:35:12"
  condition:
    hash.sha256(0, filesize) == "1e74b25fc9ab271267a86b1a6384ca02f54e3dd38cf89f992fdc4a822d3a5340"
}
```

### Sample 57: `96fd7280ac00c5ba`

| Field | Value |
|---|---|
| SHA-256 | `96fd7280ac00c5bab0126459b36458803a1481748d1bf30d6a33835e612e2c3b` |
| Family label | `njrat` |
| File name | `E790318A4DBF3AE766FFE806C357C028.exe` |
| File type | `exe` |
| First seen | `2026-12-29 03:35:07` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e790318a4dbf3ae766ffe806c357c028` |
| SHA-1 | `d16ac16bda892ab2431a220a79a8a7fb3494f654` |
| SHA-256 | `96fd7280ac00c5bab0126459b36458803a1481748d1bf30d6a33835e612e2c3b` |
| SHA3-384 | `b104a6bd695d6568c171e62063f57a509c9d10283b08dfd2cef58b70514517e9fcd2fa74eec6daa0d4663922bd856abb` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1D6A2094E77688219D3EE1A7809B3232447F1F68B8941DF4B1CDA10DE6F236D06646AFD` |
| SSDEEP | `384:BW6pUSl8WEXMpW8gjm6BIXfJhcBdrmHMaOWQ+dcs//34LAZSTXiO:Q6pUq8WEXoW8gjm6gxiBdCMWQuHqUO` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_057_96fd7280
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96fd7280ac00c5bab0126459b36458803a1481748d1bf30d6a33835e612e2c3b"
    family = "njrat"
    file_name = "E790318A4DBF3AE766FFE806C357C028.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:35:07"
  condition:
    hash.sha256(0, filesize) == "96fd7280ac00c5bab0126459b36458803a1481748d1bf30d6a33835e612e2c3b"
}
```

### Sample 58: `5505e3ac30f18dc2`

| Field | Value |
|---|---|
| SHA-256 | `5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9` |
| Family label | `unknown` |
| File name | `5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9` |
| File type | `sh` |
| First seen | `2026-12-29 03:31:51` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3eda7d9f052304f583a6e77addb2c7e9` |
| SHA-1 | `e6849e92859b7e611b2f2c7be836bd91b7821385` |
| SHA-256 | `5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9` |
| SHA3-384 | `be1c0d26711be5584fb845e0d9d73d500e1051f8b3d18acf7a4fb3d4800fde4ae3a23f7e826076540973aaaa1b101a08` |
| TLSH | `T156311FF2E4384B3679944438ED9B05981983273B45BA38EBB001F97871BDDDAA0B4736` |
| SSDEEP | `24:kgH/sjtGyNn4HKElxsxvG86vHBr+ULUhzBbSR64IPZAKx:5szNn4qdx4vZubSRyp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_5505e3ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9"
    family = "unknown"
    file_name = "5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9"
    file_type = "sh"
    first_seen = "2026-12-29 03:31:51"
  condition:
    hash.sha256(0, filesize) == "5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9"
}
```

### Sample 59: `8996a8342cf2e466`

| Field | Value |
|---|---|
| SHA-256 | `8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1` |
| Family label | `unknown` |
| File name | `8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1` |
| File type | `macho` |
| First seen | `2026-12-29 03:31:48` |
| Reporter | `chka` |
| Tags | `honeypot, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a239536dbcd4656f91705aa67daab1e` |
| SHA-1 | `52db06ec145a54cd8b74c79488b1bcffda724871` |
| SHA-256 | `8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1` |
| SHA3-384 | `e3e1fa81dc4f22d05a049700a210b7419a9da6b7211aa215760d37f4aceabf64ebf94d2b306234e11cbef2049100e6ee` |
| TLSH | `T152B6CF57EC9445A4C4EED23489729263BB71BC481B2127D73B60F7382FB6BD06AB9740` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `98304:ruKO0oIkioP/aHeE0HwmlehOgVAzXvLDBSIQx7iAH+JdF/O3aVsSDpmh9+tzmE/p:rMBioPw0HI3VODBSIgwwaawN4KQPtfMP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_059_8996a834
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1"
    family = "unknown"
    file_name = "8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1"
    file_type = "macho"
    first_seen = "2026-12-29 03:31:48"
  condition:
    hash.sha256(0, filesize) == "8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1"
}
```

### Sample 60: `05ebef12531ebfb0`

| Field | Value |
|---|---|
| SHA-256 | `05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295` |
| Family label | `unknown` |
| File name | `05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295` |
| File type | `elf` |
| First seen | `2026-12-29 03:30:48` |
| Reporter | `chka` |
| Tags | `elf, honeypot, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `78ff7679c3f8285719f39601579c1c47` |
| SHA-1 | `f8d5c28281d8ffa3861e4f85c12457453f49e493` |
| SHA-256 | `05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295` |
| SHA3-384 | `d7bfb4d4230d5c5627d32464318b0158ad715af50af589bb5369bc24a2f03ca7235a0425e1ff82a869f77c19277d39ca` |
| TLSH | `T12FC6CF03EC9585E9C1EA92318A629252BB71BC495B3027D32F90F73C2F76BD46E79344` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `196608:EBr22DnOxz99ngBZatPQasRPO/2FbnuWVbSx+2V4R:E52snOtgBZaN/ObuWVbSxVk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_060_05ebef12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295"
    family = "unknown"
    file_name = "05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295"
    file_type = "elf"
    first_seen = "2026-12-29 03:30:48"
  condition:
    hash.sha256(0, filesize) == "05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295"
}
```

### Sample 61: `7712a1ecc380ad3f`

| Field | Value |
|---|---|
| SHA-256 | `7712a1ecc380ad3f5e0803430a61e32f52b58d2f76badc2f86e5dd03f409c81e` |
| Family label | `Snowlight` |
| File name | `7712a1ecc380ad3f.bin` |
| File type | `elf` |
| First seen | `2026-12-29 03:24:02` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight, vshell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48a4ee3cf88bc7b4948ea2111690e6bf` |
| SHA-1 | `278e4301e67270bdfc13fa76185501a0f190fa21` |
| SHA-256 | `7712a1ecc380ad3f5e0803430a61e32f52b58d2f76badc2f86e5dd03f409c81e` |
| SHA3-384 | `6bdc93b0321b85f24ac7b4960f401e0b81e2956eaf4f6796f30e8fe88c69811b61a2b3006483f59167b24abbf95c3f0a` |
| TLSH | `T146123047A2D0CE3FC8D953384467122472B794BEDF629713064925B53F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6JH5ML09V1J9G8Ym8+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHeZMWT1YmdhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_061_7712a1ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7712a1ecc380ad3f5e0803430a61e32f52b58d2f76badc2f86e5dd03f409c81e"
    family = "Snowlight"
    file_name = "7712a1ecc380ad3f.bin"
    file_type = "elf"
    first_seen = "2026-12-29 03:24:02"
  condition:
    hash.sha256(0, filesize) == "7712a1ecc380ad3f5e0803430a61e32f52b58d2f76badc2f86e5dd03f409c81e"
}
```

### Sample 62: `cc36bab3b2ead4e7`

| Field | Value |
|---|---|
| SHA-256 | `cc36bab3b2ead4e7b47f75ab7d0d160930bafa061fb265629894c626c6f0fe67` |
| Family label | `Mirai` |
| File name | `nklarm5` |
| File type | `elf` |
| First seen | `2026-12-29 03:21:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `699a822150185d269938fd04cedd6510` |
| SHA-1 | `a331db74b10d3cd2844d23d975ce71dba73d2fc4` |
| SHA-256 | `cc36bab3b2ead4e7b47f75ab7d0d160930bafa061fb265629894c626c6f0fe67` |
| SHA3-384 | `d3845f320b5e12d97b1345a160fd97f8322dfc6ec5d6d98862dda5ae5991b418b28595aaa760b6477ae8a9feb00c4aa2` |
| TLSH | `T18C934C95FC519A13CAD526B7FB5E428D372707B8D2EA32039D296F21338786B0E3B541` |
| TELFHASH | `t1d93112688f501e9e37d5c045c1ce641b1b6eb1ee1b172815e17c6d5f41d3ac1b42d82f` |
| SSDEEP | `1536:9CuhEeNAjMG4ncHQ0DJPhAukQRJpXx+zEYfIr+1Wm2q/8l4SL97ywRV:9CuEgqNFRDgEsIqYK8lPp7yA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_cc36bab3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc36bab3b2ead4e7b47f75ab7d0d160930bafa061fb265629894c626c6f0fe67"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-29 03:21:05"
  condition:
    hash.sha256(0, filesize) == "cc36bab3b2ead4e7b47f75ab7d0d160930bafa061fb265629894c626c6f0fe67"
}
```

### Sample 63: `ead29a4100dbc5dd`

| Field | Value |
|---|---|
| SHA-256 | `ead29a4100dbc5dd8942516ec4be815a8e6c01b71ac86200132b916a26a86ab6` |
| Family label | `unknown` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-29 03:20:07` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cae8abba04c85220c1277fe3580e7cdb` |
| SHA-1 | `1606945cbd89b81c5e46091ab9b751c80012583c` |
| SHA-256 | `ead29a4100dbc5dd8942516ec4be815a8e6c01b71ac86200132b916a26a86ab6` |
| SHA3-384 | `c1d53279c35657ebc0ec80e016622fbb26079c63855ed59eb9f527e5f35764458045bae8fb0c9f7013001676a325f47f` |
| TLSH | `T19FF3BFC3A1197F3FF981693FC41189129F25DBA8A4830F1DE16DFA613B361506F9AE42` |
| SSDEEP | `3072:GptVglFA1AgLGhaZ2ZhfI4WTiDI/9S6p3m8wU1BHlYLwgkZ16ve1QO:m8DC8awZhfUx7W8wqBHlgwYva` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_ead29a41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ead29a4100dbc5dd8942516ec4be815a8e6c01b71ac86200132b916a26a86ab6"
    family = "unknown"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-29 03:20:07"
  condition:
    hash.sha256(0, filesize) == "ead29a4100dbc5dd8942516ec4be815a8e6c01b71ac86200132b916a26a86ab6"
}
```

### Sample 64: `692dc8208ed19100`

| Field | Value |
|---|---|
| SHA-256 | `692dc8208ed191004877fb617a01d500e319835c0c8dde0a15c1959ab0628348` |
| Family label | `unknown` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-29 03:20:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5bfc29da5d7e4dbf69320da68998fc54` |
| SHA-1 | `0a6705446e0a01fdd74fcb1232946f00928475c3` |
| SHA-256 | `692dc8208ed191004877fb617a01d500e319835c0c8dde0a15c1959ab0628348` |
| SHA3-384 | `da9d0bd4c97d0ec69346cd057bb1b7bed90271d4b2e63a29d8cb8f7739442e1484ae1ffd67036e9faacc4a25b66ef8b9` |
| TLSH | `T1CFE39E94F950CE32C6D0257AFA6D428C33131F68D6DD3102ED14AF21B7FB96A4F2AA45` |
| SSDEEP | `3072:zxl27Sb/5MGVZc4H1tF/f3bZ37pIFibev7Gh+LrGVwssjyjZnki:zxcGb1VZc4H1tF/f3bZ39HcGh+LrGVwk` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_692dc820
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "692dc8208ed191004877fb617a01d500e319835c0c8dde0a15c1959ab0628348"
    family = "unknown"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-29 03:20:04"
  condition:
    hash.sha256(0, filesize) == "692dc8208ed191004877fb617a01d500e319835c0c8dde0a15c1959ab0628348"
}
```

### Sample 65: `fa2c5e3def5ade8a`

| Field | Value |
|---|---|
| SHA-256 | `fa2c5e3def5ade8a125cc668ab24f4d0efb75dc2c8c5a537c7578b5b695facf5` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-29 03:16:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eaf90f7b8a34b7550b5b2af4d67e12b7` |
| SHA-1 | `a285d7c70d416bfbae7e077451e0482824744f53` |
| SHA-256 | `fa2c5e3def5ade8a125cc668ab24f4d0efb75dc2c8c5a537c7578b5b695facf5` |
| SHA3-384 | `52627e475b931ff83eb88fd3778673e8c53937105c967cff404e0abcec065415ea635c6984bbeab8c1720364f3b5f4f6` |
| TLSH | `T16FA33B55FC91DA12CAD126B7FB1E428D372717B8D2EA32039D296F21238B85B0F7B541` |
| SSDEEP | `1536:SlgFPv+n+TxsPrSTYU96X8zgDjbCx20jvhd+Tl/n+YtWhw2b1Wm2HEldHwdeLhDD:SlGleWtMDix20jv+TpRt8wWYkldNlDD` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_fa2c5e3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa2c5e3def5ade8a125cc668ab24f4d0efb75dc2c8c5a537c7578b5b695facf5"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-29 03:16:07"
  condition:
    hash.sha256(0, filesize) == "fa2c5e3def5ade8a125cc668ab24f4d0efb75dc2c8c5a537c7578b5b695facf5"
}
```

### Sample 66: `98a2f2e5a03bf34e`

| Field | Value |
|---|---|
| SHA-256 | `98a2f2e5a03bf34e718f8345cdd2eb601231302712fa11b72f556542cfc02702` |
| Family label | `unknown` |
| File name | `riscv64` |
| File type | `elf` |
| First seen | `2026-12-29 03:15:11` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6e8b7d599162ebd25b73a3936a668b71` |
| SHA-1 | `183184db45d50e9fc48943c742d1be74684a3205` |
| SHA-256 | `98a2f2e5a03bf34e718f8345cdd2eb601231302712fa11b72f556542cfc02702` |
| SHA3-384 | `dec85ce68fffabcce2b217b2ba24706564a5b512830bdb66c85de5b0f04517625983e439a8d1bcb59550f708c2baf47b` |
| TLSH | `T114E3E1B8E111BE2EC95D31BD615C889C92506C525719C10F42D0B53EBCBE9E8BF1CEEA` |
| SSDEEP | `3072:kU9XmGhQIWLeJbVrhNoEaQYDs6AfYKcmh:ddmGhKLUBnEjD9gimh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_98a2f2e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98a2f2e5a03bf34e718f8345cdd2eb601231302712fa11b72f556542cfc02702"
    family = "unknown"
    file_name = "riscv64"
    file_type = "elf"
    first_seen = "2026-12-29 03:15:11"
  condition:
    hash.sha256(0, filesize) == "98a2f2e5a03bf34e718f8345cdd2eb601231302712fa11b72f556542cfc02702"
}
```

### Sample 67: `30ac7b2d852f3451`

| Field | Value |
|---|---|
| SHA-256 | `30ac7b2d852f345160c64d518cc8e1873fd1e79fdac16a41eb571d36f570c009` |
| Family label | `unknown` |
| File name | `ppc64` |
| File type | `elf` |
| First seen | `2026-12-29 03:15:08` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `538fec99e599c4206872c587dca7223a` |
| SHA-1 | `be6b9d5266b0bd091452f22924e0c391a9ff2ea0` |
| SHA-256 | `30ac7b2d852f345160c64d518cc8e1873fd1e79fdac16a41eb571d36f570c009` |
| SHA3-384 | `8bb1c853f77e8f99eea6f02720a19c6cecfc822c1ec0c6b95937d29e8421b702524b3f2d40ba138b51945da538df6281` |
| TLSH | `T187245D30BB64E872CA610BF7C97717A0E76125D045B8D6513B043B662EB3A7F28C7B94` |
| SSDEEP | `6144:Xh39LO0omCkw7kRKbOnT9msXitQpSTIr2Avc:ROmMkMbOqor` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_30ac7b2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30ac7b2d852f345160c64d518cc8e1873fd1e79fdac16a41eb571d36f570c009"
    family = "unknown"
    file_name = "ppc64"
    file_type = "elf"
    first_seen = "2026-12-29 03:15:08"
  condition:
    hash.sha256(0, filesize) == "30ac7b2d852f345160c64d518cc8e1873fd1e79fdac16a41eb571d36f570c009"
}
```

### Sample 68: `9240c8e0f4e3d66a`

| Field | Value |
|---|---|
| SHA-256 | `9240c8e0f4e3d66a3aa8bab85111be0570af1909dea2e1ebc38922cd9f918b0d` |
| Family label | `unknown` |
| File name | `x86_64` |
| File type | `elf` |
| First seen | `2026-12-29 03:15:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f876c51dfa439ffa969d96b61150863` |
| SHA-1 | `1ba16d6dac8d25baf976d6c86abc22c0cf196674` |
| SHA-256 | `9240c8e0f4e3d66a3aa8bab85111be0570af1909dea2e1ebc38922cd9f918b0d` |
| SHA3-384 | `53c5f4cc542cadd3b5fe815133c0ac2b1f0878046b660d7cb2048530e7e86e27d3d1b080868236250900a38ce84e8514` |
| TLSH | `T13B046C03AAC2A4FDD1CBC074CB9FD527EA3178941134792F6B98AE362D75F61622D381` |
| TELFHASH | `t1fe718a701dd67594728bd6057316e7bedd79081104ec72f9aa23ace0ed99fc40c62c36` |
| SSDEEP | `3072:cTwqE2TJOU5uYk62+ixePbtP4ZzeGZngXI6h6JU/x/G78u9909:fqE29OY3ssx6zvlv6sK/x/Wz9909` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_9240c8e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9240c8e0f4e3d66a3aa8bab85111be0570af1909dea2e1ebc38922cd9f918b0d"
    family = "unknown"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-29 03:15:05"
  condition:
    hash.sha256(0, filesize) == "9240c8e0f4e3d66a3aa8bab85111be0570af1909dea2e1ebc38922cd9f918b0d"
}
```

### Sample 69: `68ae3906116b3b21`

| Field | Value |
|---|---|
| SHA-256 | `68ae3906116b3b21b9cb11f82cec6e79359e16cab2e2d30956121542e804b3de` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-29 03:12:07` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `221a897837f0129262b756713bddaee9` |
| SHA-1 | `b6315a24dd72dd9dee166b2ce0b590a06ca7467d` |
| SHA-256 | `68ae3906116b3b21b9cb11f82cec6e79359e16cab2e2d30956121542e804b3de` |
| SHA3-384 | `6220c58ab9a55f1cc7b69917a88ea40912cf985ad947488a65534d4d8d155e022ce4f49119aff656ce919909d4b5b797` |
| TLSH | `T185556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSR:SDjxB4m5n8XlaPWi+d+a4TjxQP4j` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_069_68ae3906
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68ae3906116b3b21b9cb11f82cec6e79359e16cab2e2d30956121542e804b3de"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-29 03:12:07"
  condition:
    hash.sha256(0, filesize) == "68ae3906116b3b21b9cb11f82cec6e79359e16cab2e2d30956121542e804b3de"
}
```

### Sample 70: `b60e1e94ff49a04b`

| Field | Value |
|---|---|
| SHA-256 | `b60e1e94ff49a04b0ddbb8c9a0b0fdc972fdde9fc5dc0478dd00195c2b245600` |
| Family label | `unknown` |
| File name | `arm` |
| File type | `elf` |
| First seen | `2026-12-29 03:12:04` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83d9b7cd606f9a0cddb62e7628e9e603` |
| SHA-1 | `2af6094df6cd5239cb711d27aa82a4c2dc2a0bc7` |
| SHA-256 | `b60e1e94ff49a04b0ddbb8c9a0b0fdc972fdde9fc5dc0478dd00195c2b245600` |
| SHA3-384 | `aefd4e19ebd137ea7b917cb2ee8f78d346b9ab7d217558618a431d7a19ac6a880c0fa6288cb6a2123e1f743951fd1108` |
| TLSH | `T1B1E39E94B950CF22CAD0257ABB5D428C33221F6CD6D93102AD24AF3573FF9564F3AA46` |
| SSDEEP | `3072:3kzPj/6RfXXWOS0eujt8hbsI7OOER0zUIH5HDipW/4LGRwRFj9PZrQui:3kzGRfWObjt4sI7OOERjI9ipW/+GRwR4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_b60e1e94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b60e1e94ff49a04b0ddbb8c9a0b0fdc972fdde9fc5dc0478dd00195c2b245600"
    family = "unknown"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-29 03:12:04"
  condition:
    hash.sha256(0, filesize) == "b60e1e94ff49a04b0ddbb8c9a0b0fdc972fdde9fc5dc0478dd00195c2b245600"
}
```

### Sample 71: `3ec358d423e8f9ac`

| Field | Value |
|---|---|
| SHA-256 | `3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e` |
| Family label | `unknown` |
| File name | `3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e` |
| File type | `sh` |
| First seen | `2026-12-29 03:11:22` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f69a088c550aaeefd5495f598d81235f` |
| SHA-1 | `7936d0ff4ed355cb348aa19ae95d2326465d50c8` |
| SHA-256 | `3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e` |
| SHA3-384 | `f396a6ebd7a32ec84c0015ac7c7df8ac944b239d9c1e21d9965aa01e5ceb70f0e5027d74b111801145ab62ada557166c` |
| TLSH | `T1756135F67A31DC3478BDA1BCE49E59D9A9871D2D05F83984209F9884834D2DE6318F3A` |
| SSDEEP | `48:cpGn7GntGntIy+1/1W1OZmDBLmDBQXRl4iRl4PIRl4TgIE74S52DtP:c8WwiMRqiRqPIRqTs3aP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_071_3ec358d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e"
    family = "unknown"
    file_name = "3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e"
    file_type = "sh"
    first_seen = "2026-12-29 03:11:22"
  condition:
    hash.sha256(0, filesize) == "3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e"
}
```

### Sample 72: `f8e5188a0db94514`

| Field | Value |
|---|---|
| SHA-256 | `f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d` |
| Family label | `Mirai` |
| File name | `f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d` |
| File type | `elf` |
| First seen | `2026-12-29 03:08:20` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b77148b8045346aff082ecc19a79a6d5` |
| SHA-1 | `ef65b6827fdf516c96e80215c009d654a3b63db6` |
| SHA-256 | `f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d` |
| SHA3-384 | `53091dc156a7991be86202df60c0aba8b628fb781f7aba76f7a8ffa2c639e36f6751b528bb1e02e60926c0a4c5cb41dd` |
| TLSH | `T17B342A8AFD81AF65D5C4227BFE2F428A33131BB8D2EA71129D145F2476CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqOI:T2s/bW+UmJqBxAuaPRhVabEDSDP99zB+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_072_f8e5188a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d"
    family = "Mirai"
    file_name = "f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d"
    file_type = "elf"
    first_seen = "2026-12-29 03:08:20"
  condition:
    hash.sha256(0, filesize) == "f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d"
}
```

### Sample 73: `551c389586cc9f26`

| Field | Value |
|---|---|
| SHA-256 | `551c389586cc9f26e4156b41538d4cca7f3b922ea9c29309bcd82ad3960f8519` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-29 03:06:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `26f65f3fce84c6b1bdc7f7b5aa7af00d` |
| SHA-1 | `2d9ab2f3f7d152ea929363b485cfdcc661132b95` |
| SHA-256 | `551c389586cc9f26e4156b41538d4cca7f3b922ea9c29309bcd82ad3960f8519` |
| SHA3-384 | `cb26ce3f7e110acaa50d63b4a9e68aff77202282458e4e2090c280266e91096daccf31051f5b76b5c7ec4cd6ac7f98ac` |
| TLSH | `T1D6937CCAEB87D0F5E81204B0257BF7338A31E67A2115DD87D754ED36EC22601AA1BB5C` |
| TELFHASH | `t1894159f51e3918e4f7c06803e24d2731be2da6bb25606aa316f3293131e6552117ad3d` |
| SSDEEP | `1536:lZl4r3wEbgwCP5GH7ylfXR9NiGKQaGRtR6zpm0KmjZYSdBgx:lAbgf52CfXRjiAaGRSzsnC1O` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_551c3895
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551c389586cc9f26e4156b41538d4cca7f3b922ea9c29309bcd82ad3960f8519"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-29 03:06:04"
  condition:
    hash.sha256(0, filesize) == "551c389586cc9f26e4156b41538d4cca7f3b922ea9c29309bcd82ad3960f8519"
}
```

### Sample 74: `1b7fe57df977d6aa`

| Field | Value |
|---|---|
| SHA-256 | `1b7fe57df977d6aa87e91b44515c8df6b2e3b44f08a3a0a02d87c31ca5c0eedc` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-29 03:05:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `172f4d62d195be57c6b8b9088b0de3dd` |
| SHA-1 | `df0afd43ca35ce621096422ad324437a5ee1f07a` |
| SHA-256 | `1b7fe57df977d6aa87e91b44515c8df6b2e3b44f08a3a0a02d87c31ca5c0eedc` |
| SHA3-384 | `d6810d95dcfacedc1668c1aec977994a62db6500866225f51ce24454ca421c3fcda2992966ca1b992d24d86cf9936f10` |
| TLSH | `T1C6155B653700EF5EF39DE27108F287E046D125F31AD24296A278C71C6EE161D28AFDE9` |
| TELFHASH | `t126f09018093456e197116ec8673dff7ad56220ef6a055e378f00fda79b699426e10c0c` |
| SSDEEP | `12288:qb143S0q+8eXS1/f2Wc3slC3yjTjMv+9XSJhBXEsV3b9gh4J8zMSv7MzOup8Mplg:qmShf4OTjMgXSJhBXEsVrmz9MOup1Kh7` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_074_1b7fe57d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b7fe57df977d6aa87e91b44515c8df6b2e3b44f08a3a0a02d87c31ca5c0eedc"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-29 03:05:04"
  condition:
    hash.sha256(0, filesize) == "1b7fe57df977d6aa87e91b44515c8df6b2e3b44f08a3a0a02d87c31ca5c0eedc"
}
```

### Sample 75: `d8e568bbfa098445`

| Field | Value |
|---|---|
| SHA-256 | `d8e568bbfa098445091685e5c32fd34672d331c685d4b9df07456980003ca4a7` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-29 03:00:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aea6ee702ed76120d3c4ea7d26bc3d42` |
| SHA-1 | `2f43000958a06cbdb219908977d8de16acf6787c` |
| SHA-256 | `d8e568bbfa098445091685e5c32fd34672d331c685d4b9df07456980003ca4a7` |
| SHA3-384 | `786902faf8cf9b300a9a74bfa75a44bff6f477133ca774d5711375d51c0bb1033295a6e3c4e865ee6b5bb0a696de9946` |
| TLSH | `T1F6C3295ABD819B11D9D536BAFE0E118D33231BBCE3EA31029E246B2563CB91B0F77541` |
| TELFHASH | `t16931244a9adc0b9cb7e8d208d1cd112b59ed31ea3f263052af6d8f0bd4d20d0b53d52a` |
| SSDEEP | `3072:l/7ztADp91myPT/UmRFNEyU13LDEayo5HZGFdNj338ahI:l/7+1dPT/XR4yQ7DEayo5HZGLNb1I` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_d8e568bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8e568bbfa098445091685e5c32fd34672d331c685d4b9df07456980003ca4a7"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-29 03:00:12"
  condition:
    hash.sha256(0, filesize) == "d8e568bbfa098445091685e5c32fd34672d331c685d4b9df07456980003ca4a7"
}
```

### Sample 76: `2679c1875a31bf85`

| Field | Value |
|---|---|
| SHA-256 | `2679c1875a31bf859d9ab982fbecd791daae6f63e6c19284b6e391ebe8522edd` |
| Family label | `Mirai` |
| File name | `nabarm6` |
| File type | `elf` |
| First seen | `2026-12-29 03:00:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b13a31726db18a4bfc3aca13be4ee14` |
| SHA-1 | `e6b883c34a59e4cc3cf2c831c8b21d2b2c9c44ba` |
| SHA-256 | `2679c1875a31bf859d9ab982fbecd791daae6f63e6c19284b6e391ebe8522edd` |
| SHA3-384 | `21a20bfcf2a1f7550b3012e71a29cf2df47a3ae4a69fdcf46dffdbf2662764c9e5f1a383fce344185d6ca511e9e5b75c` |
| TLSH | `T156B34C5ABD819B11D9C122BAFE1E518E332317BCE3EE72128D146F21638746B0F7B545` |
| TELFHASH | `t17931300cdfa807dca3e0910a52ddb62b5bb9319e370034526e9d478fca835d2b535026` |
| SSDEEP | `1536:ranuSY1QtCj3IlzMEys6pFM8xMHc+JsllMC28k7rCtDaqHzWU6AMOiGoKmr56YE6:5SOQm3LuuFliHcMPC+CtDaq5oKmrU36` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_2679c187
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2679c1875a31bf859d9ab982fbecd791daae6f63e6c19284b6e391ebe8522edd"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-29 03:00:09"
  condition:
    hash.sha256(0, filesize) == "2679c1875a31bf859d9ab982fbecd791daae6f63e6c19284b6e391ebe8522edd"
}
```

### Sample 77: `d568b5b816b4a45b`

| Field | Value |
|---|---|
| SHA-256 | `d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2` |
| Family label | `unknown` |
| File name | `d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:59:18` |
| Reporter | `amirulcyber` |
| Tags | `elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72170dc35622c06bbc8d6b6d366dc15e` |
| SHA-1 | `93a29a618929c76dd59f73c8dd3b630a1cefb830` |
| SHA-256 | `d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2` |
| SHA3-384 | `dfba153801a0c4d127a514a795db8e6a36580529332d585c6433dbc35a9b125cbb00df7203ebeaf485366b6cfc7b5af9` |
| TLSH | `T1B393F917BA828D79D0C4D5308BDFC41396307495A637632F3B188F193D6AB646F3EA62` |
| TELFHASH | `t172f0c6c49555df1361c161348cf113e7428240ad7521ebeddfe5c4d5185405d975ed4c` |
| SSDEEP | `1536:Gnd0MEG6uoZktDOP/g6e2uUXYy4vVlHSiSUSljz23dIkVB:Gnd0MKxXhYy4vVlyiIu6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_d568b5b8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2"
    family = "unknown"
    file_name = "d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:59:18"
  condition:
    hash.sha256(0, filesize) == "d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2"
}
```

### Sample 78: `b230b7449b842b1f`

| Field | Value |
|---|---|
| SHA-256 | `b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d` |
| Family label | `Mirai` |
| File name | `b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:59:05` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `97052f368a89e12ab708ec440f5daf17` |
| SHA-1 | `a67e74546f7951c8503b5593616ef7275551e061` |
| SHA-256 | `b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d` |
| SHA3-384 | `db3c776b82ba9c30a9fb6a747d54cd2221f6eff009939d9c5d7585a02acc35437ea409e3ff671223451082cd79795e0e` |
| TLSH | `T15A155C89E7C2D4F1F65300F10A8FDBE6196452165013FAF2EB8C2A977472B622E17379` |
| TELFHASH | `t1f1e117b329b599ecb3f0580183677120de25e03729e0397219f354d1abb2e439b76d79` |
| SSDEEP | `24576:7cnbhr0hghuslQZJzuJTLbnF+ymwDEYm/lllbKG:qbhr0hghuB1MznF+ZwqsG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_b230b744
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d"
    family = "Mirai"
    file_name = "b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:59:05"
  condition:
    hash.sha256(0, filesize) == "b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d"
}
```

### Sample 79: `67be68d139dd16b8`

| Field | Value |
|---|---|
| SHA-256 | `67be68d139dd16b8316bc2e59c515ff30ad58638364516c26182b62a4579611a` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-29 02:59:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff3a76a9b2d392fdfa333c6bb63cb99e` |
| SHA-1 | `da2f07afce63be8f177da0e8da4caef3b5c260b1` |
| SHA-256 | `67be68d139dd16b8316bc2e59c515ff30ad58638364516c26182b62a4579611a` |
| SHA3-384 | `09932ae512630c7b0e1892b1b2acabcee2d87cee7a243520bfe276d82c9b808ac5ab1381b8d2d9f73f25393a92301f6a` |
| TLSH | `T187935B55FC519A03CAD526B7FB5E428C372707B8E2EA72039D296F21334786B0E7B641` |
| TELFHASH | `t15cc0121159a005ef77440911c3ce227152ecd23e5f516444a8e48c0754c3aa1b02ec07` |
| SSDEEP | `1536:FFumvhuKVrCnYoAwHPjiszS/CNmay0wxlUasu7++6T1Wm2p0ljnEg3t2gpSU4vE:FFYKUpF9NzyDGaB7mTYKlTE8rpIE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_67be68d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67be68d139dd16b8316bc2e59c515ff30ad58638364516c26182b62a4579611a"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-29 02:59:04"
  condition:
    hash.sha256(0, filesize) == "67be68d139dd16b8316bc2e59c515ff30ad58638364516c26182b62a4579611a"
}
```

### Sample 80: `60a87d6c86a0e2d8`

| Field | Value |
|---|---|
| SHA-256 | `60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a` |
| Family label | `Mirai` |
| File name | `60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:58:50` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ffb7b4acadde9ecb47afb096bb9202e6` |
| SHA-1 | `17efc3ef812f1d6f329ed12e3b2ff68d7a3dec8a` |
| SHA-256 | `60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a` |
| SHA3-384 | `7ce71dafd7694f929f90a4cd28e95eeb0b17c1ed865cd86c4a473db962f6ac4ae30b365f550356ff510cfd660fb7c3db` |
| TLSH | `T140056B06EF801FEBE4AFCD30492E834B15ED999706C1AB3569FC895CB68D25A4BD344C` |
| SSDEEP | `12288:juycgS+qv/fRVLCTSWWaCgU3vuPWY8yfUxIi/JTJdAuk9O8sqyPXIHkLwr9qaB06:Qb+URVLC+W+eX5pfhaMlCoKCV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_080_60a87d6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a"
    family = "Mirai"
    file_name = "60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:50"
  condition:
    hash.sha256(0, filesize) == "60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a"
}
```

### Sample 81: `67bf9efabc865ce2`

| Field | Value |
|---|---|
| SHA-256 | `67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e` |
| Family label | `Mirai` |
| File name | `67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:58:35` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7a3a33e4dd435b618837027de9323980` |
| SHA-1 | `c11e137f5c7595ed2d7f103a02f02febcc6a0600` |
| SHA-256 | `67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e` |
| SHA3-384 | `bcac37cb960ee24815cf94414415e6423f9a30d3ac710221daa3901a55b1de10b71784edf543497e01d2060e433d004e` |
| TLSH | `T14A056D1377218F68F355D5B009F38B65AAA521A30BF254C1A3BCC2207A5076D6D6FFE8` |
| TELFHASH | `t15d4192180a7817f0a7695c9d19edff36d6a321db3e166c378f10e86aa769b834d10c1c` |
| SSDEEP | `12288:Esdef44jT4T0ykBGpW8WCIF6TI0em4nLngMNJ5NVugp1Zyym+eN6X:7d54jMmGlfIFpm4nLgMNJ5Teym+b` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_67bf9efa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e"
    family = "Mirai"
    file_name = "67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:35"
  condition:
    hash.sha256(0, filesize) == "67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e"
}
```

### Sample 82: `b1bcb37adead551e`

| Field | Value |
|---|---|
| SHA-256 | `b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353` |
| Family label | `Mirai` |
| File name | `b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:58:20` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `21c2248a68fc43e8e5c7389c77094aeb` |
| SHA-1 | `b63b5b6eecac9ef9b42f883f94df83a18e15c3f2` |
| SHA-256 | `b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353` |
| SHA3-384 | `f032a72110db4233441a42f67cf5bace77a88511e1c69d3be07857dd2c8ca808cc9a3865d5c61c5858dba0d2c5067e73` |
| TLSH | `T1ABF45C5DFD4E3C42E3DBF3789B4E83E1A21BB1D0D32391B23982134D94869E9CAB1565` |
| SSDEEP | `12288:s9Pw5jpP8NXQXEcOfxGCdIQG7CfHIp+edtSEw5bfZJ5:K0pPKXQ4xpdR6+qSzJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_b1bcb37a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353"
    family = "Mirai"
    file_name = "b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:20"
  condition:
    hash.sha256(0, filesize) == "b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353"
}
```

### Sample 83: `bcea8f597170975a`

| Field | Value |
|---|---|
| SHA-256 | `bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5` |
| Family label | `Mirai` |
| File name | `bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:58:05` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3487bce2e0f84ead8c8704ee6f6c1bc6` |
| SHA-1 | `db18e02e0d6b0a06293f5f7f285484d1b87e9738` |
| SHA-256 | `bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5` |
| SHA3-384 | `7479772eaaf7b62c8a79a73a3c197005efd608fc105ee5f133c28f79812630578dd528e100ddfa8417c2768ce8a4bf20` |
| TLSH | `T1E2E4CF2DB8447B43C45B92B4849EE418737AB305131236583C02A7BE7D8767ABF2E7E5` |
| SSDEEP | `12288:7CKRMQLqVZlCeEiZ+a/ecrKAShb8hhVMsVR7Q3M1800w5vXN97s8m:zMUev+avOAShghhVMsVRc3k80B` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_bcea8f59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5"
    family = "Mirai"
    file_name = "bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:05"
  condition:
    hash.sha256(0, filesize) == "bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5"
}
```

### Sample 84: `e6796beb30910c2e`

| Field | Value |
|---|---|
| SHA-256 | `e6796beb30910c2e086f0dbb5aaee15cec10dcb4022c7528ce7517662e0c3406` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-29 02:58:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f95d0ef44c59d4be3b249ccbeee61c0` |
| SHA-1 | `e1d5823c3794efcc96cf337d7f97166940e5f084` |
| SHA-256 | `e6796beb30910c2e086f0dbb5aaee15cec10dcb4022c7528ce7517662e0c3406` |
| SHA3-384 | `cd64c2e4d82b19d3d189a50d5472ff8d6ceaf634f06f2fde7dd2d482463a00f28d66a87488b4534bf1f6624e4f09c9df` |
| TLSH | `T1EFA36D05BB0D0D83E1675DF03E3F27E2D3ED969021F0A688251EEA899271E335586EDD` |
| SSDEEP | `1536:IrHeyDHqCcmU8pWctX0YTigQM4JVRQvOBty1ghzG+e/RwqpUzfFmNveJBKrgj:IrHLHZztpWIHTmT9Pyn3RkFmNqBpj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_e6796beb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6796beb30910c2e086f0dbb5aaee15cec10dcb4022c7528ce7517662e0c3406"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:04"
  condition:
    hash.sha256(0, filesize) == "e6796beb30910c2e086f0dbb5aaee15cec10dcb4022c7528ce7517662e0c3406"
}
```

### Sample 85: `0c015fa662d34515`

| Field | Value |
|---|---|
| SHA-256 | `0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee` |
| Family label | `Mirai` |
| File name | `0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:57:50` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c26dc9f9d56daaaf89098fb7b5578507` |
| SHA-1 | `933107693b0a086adf486ba2bb0718b4eaaffc4a` |
| SHA-256 | `0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee` |
| SHA3-384 | `478f8aa23ef90a84e984a0fd13c5a39e726769469ad123bd7c64b67ecb92b0ef4754082eab8a41c51f321028b6eef8d1` |
| TLSH | `T1C9A4E189F30B3D42C8D7D5395949C5418B19E6A733F383096F47A9FA382D6B24F2874A` |
| SSDEEP | `12288:TbPDlqjgyGqZhC/920+dYB2DNGbgp1Wmb:TTDlqcV0CFBBt2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_085_0c015fa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee"
    family = "Mirai"
    file_name = "0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:50"
  condition:
    hash.sha256(0, filesize) == "0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee"
}
```

### Sample 86: `27d5f0e241954f7b`

| Field | Value |
|---|---|
| SHA-256 | `27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71` |
| Family label | `Mirai` |
| File name | `27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:57:36` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `59178bcf2fee59c6143d1c0d8528e1ab` |
| SHA-1 | `0879aa95fb228dc853cb002bd299c612f754cd57` |
| SHA-256 | `27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71` |
| SHA3-384 | `00ab92a5e061f1b79c04875df8c74a7540271198708489c232a14fe7b6b7417afd04d16685a68fbfbcc33fcfc604490b` |
| TLSH | `T11FA4E189F30B3D42C8D7D5395949C5418B19E6A733F383096F47A9FA382D6B24F2874A` |
| SSDEEP | `12288:TbPDlqjgyGqZhC/920+dYB2DNGcgp1Wmb:TTDlqcV0CFBBtR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_27d5f0e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71"
    family = "Mirai"
    file_name = "27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:36"
  condition:
    hash.sha256(0, filesize) == "27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71"
}
```

### Sample 87: `7f1fb70ac454f481`

| Field | Value |
|---|---|
| SHA-256 | `7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924` |
| Family label | `Mirai` |
| File name | `7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:57:21` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `594dc71feb9b0e4e0399025baa6b0290` |
| SHA-1 | `42ad1e88a468aa0b2de8db63152a151391731178` |
| SHA-256 | `7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924` |
| SHA3-384 | `5b2b2572298b1116014c7c04ed6464d8b26d811982f44df6ba3112b397cc23743c5f1f00673d2a77eaff77a972a39588` |
| TLSH | `T124A4E189F30B3D42C8D7D5395949C5418B19E6A733F383096F47A9FA382D6B24F2874A` |
| SSDEEP | `12288:TbPDlqjgyGqZhC/920+dYB2DNGpgp1Wmb:TTDlqcV0CFBBtg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_7f1fb70a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924"
    family = "Mirai"
    file_name = "7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:21"
  condition:
    hash.sha256(0, filesize) == "7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924"
}
```

### Sample 88: `37f68c370c40749e`

| Field | Value |
|---|---|
| SHA-256 | `37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874` |
| Family label | `unknown` |
| File name | `37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874.bin` |
| File type | `elf` |
| First seen | `2026-12-29 02:57:07` |
| Reporter | `amirulcyber` |
| Tags | `DDoS, elf, Mirai, Sora` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10bb781f62c6ee577929700b64182932` |
| SHA-1 | `95e114b3d0ce4dcd76f7dbaa40fb584b8d86337d` |
| SHA-256 | `37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874` |
| SHA3-384 | `560e9ce5a7a46e442d3dc56c7425e3164fb31fac63a38b83a368ca37e8e02e2b34a5319b420f87da8396dda2ccad5f7b` |
| TLSH | `T145832A07E5E360FCC18BC0744BAAD562AD327CA112253E7F2B88EE352D75E91366D721` |
| TELFHASH | `t16e21b672099924e06087e335735ae1b58e361d6131e03af1a77b7cf6de50f841ca2832` |
| SSDEEP | `1536:OUIWZUXMZZSAVGWfjZE14wurp32CxdzzJKVAV3GkF4E4k73A+UUr:qWZ5ZAAVGMW14LrxdzFKeVL73Ai` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_37f68c37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874"
    family = "unknown"
    file_name = "37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:07"
  condition:
    hash.sha256(0, filesize) == "37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874"
}
```

### Sample 89: `9f761e38dd071e57`

| Field | Value |
|---|---|
| SHA-256 | `9f761e38dd071e572c4b16f0a01b834bc309c55646ce2a2d85f8d6aac3595ba9` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-29 02:55:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `85fd526ea64853aafa01ee51f119b4fa` |
| SHA-1 | `cb8ba1f5d06f20bb49ddca041f00f96897fec307` |
| SHA-256 | `9f761e38dd071e572c4b16f0a01b834bc309c55646ce2a2d85f8d6aac3595ba9` |
| SHA3-384 | `9a9c0a9a5a887ca6e6dab44e18175e75235b49548113562b39d7f06cc3f8113e05f83be8f8b238257be8e073d94bd2c6` |
| TLSH | `T1B7A35BE6F404DC7DF80AE73B85A34509B271E3A00AC31F3662677967ED761E40972E86` |
| SSDEEP | `1536:ZVzq8yKTRGvkyFGo/PnuZgvNgaERSMdy/D8/CN3bPD51LoNHTWqUaosHQ6S:Z08ynPnuZLNSMdy/bNLDPLoJWgS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_9f761e38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f761e38dd071e572c4b16f0a01b834bc309c55646ce2a2d85f8d6aac3595ba9"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-29 02:55:04"
  condition:
    hash.sha256(0, filesize) == "9f761e38dd071e572c4b16f0a01b834bc309c55646ce2a2d85f8d6aac3595ba9"
}
```

### Sample 90: `f508e6d2bb539d30`

| Field | Value |
|---|---|
| SHA-256 | `f508e6d2bb539d3058c6904089f04af280616e833f667e875553a766eb668d7a` |
| Family label | `unknown` |
| File name | `mips64el` |
| File type | `elf` |
| First seen | `2026-12-29 02:52:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8154f0f19c8cec8d8dff1794f3c5585` |
| SHA-1 | `5bbab510236f38c59e01577e7273717db63a5a71` |
| SHA-256 | `f508e6d2bb539d3058c6904089f04af280616e833f667e875553a766eb668d7a` |
| SHA3-384 | `30571a20d792ccb883f404020704f03b7e0fc3e37a7d83504258cdc4ccd8164c60088d2b837c182d0817934164293bfa` |
| TLSH | `T1B2344AD6DF4E0E9AE0EFCF34C12E928B49281DA652A1C47AE3FC7D553D1F2890792449` |
| SSDEEP | `6144:qAcq9IlxTl0BJZQMN6bYvcIw2tThInJc:t94x5s4MZw2tThInJ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_090_f508e6d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f508e6d2bb539d3058c6904089f04af280616e833f667e875553a766eb668d7a"
    family = "unknown"
    file_name = "mips64el"
    file_type = "elf"
    first_seen = "2026-12-29 02:52:05"
  condition:
    hash.sha256(0, filesize) == "f508e6d2bb539d3058c6904089f04af280616e833f667e875553a766eb668d7a"
}
```

### Sample 91: `083ca7da44557cb1`

| Field | Value |
|---|---|
| SHA-256 | `083ca7da44557cb16e26c0a42cc100640995e14d08d5c4bda02647f42dddfe36` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-29 02:51:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `442c2210ed31a2d0e90dbf4ee8d0bfaf` |
| SHA-1 | `c282afe622849fb2fd43cd2b0bd74a5187d25ba5` |
| SHA-256 | `083ca7da44557cb16e26c0a42cc100640995e14d08d5c4bda02647f42dddfe36` |
| SHA3-384 | `708744f1aee0904e08bde38f075eba1834cdd708c4533a18171711cb313c18e96799864e379304d615e3257eee20a1db` |
| TLSH | `T10D836BC5E683E4F5EC1206B0243BF7334A31E63D1154D997D368EE36ED22612AA1B79C` |
| TELFHASH | `t1964126fe1d6e04e877c06906a34a6f307d2d6a7710603aa205f3663425efc51527bc3c` |
| SSDEEP | `1536:+fJXOVnAmPXnPw0Kg4LFEoUhiRjaJB16QByKMLJeoWPSw:uuXnI0VYFEouiRgB5BJMtNM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_083ca7da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "083ca7da44557cb16e26c0a42cc100640995e14d08d5c4bda02647f42dddfe36"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-29 02:51:04"
  condition:
    hash.sha256(0, filesize) == "083ca7da44557cb16e26c0a42cc100640995e14d08d5c4bda02647f42dddfe36"
}
```

### Sample 92: `62c2dffeaf5d0bde`

| Field | Value |
|---|---|
| SHA-256 | `62c2dffeaf5d0bde6c08efdc010682d6f86460075df2ac34479c43679a3807d7` |
| Family label | `Mirai` |
| File name | `nklarm7` |
| File type | `elf` |
| First seen | `2026-12-29 02:49:05` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `40e65b0e0e7827b2cdb99c2620e2f6a6` |
| SHA-1 | `8e30759afdf7f28abf73cb9f8457e41d7a751d85` |
| SHA-256 | `62c2dffeaf5d0bde6c08efdc010682d6f86460075df2ac34479c43679a3807d7` |
| SHA3-384 | `0946071032393654e2eb827a630cb393cba05d80c2ce326d4cd24c54db026c228a48f7d06c36d5cae183b579c340b019` |
| TLSH | `T12AB33B4AFD81AB11E9D532BAFE1E118D33231BBCE3EA71029D245B25238B95B0F77541` |
| TELFHASH | `t17dc01237cf9445f053a4d085d19e768477943052064014835ed81dae8da2c64e156350` |
| SSDEEP | `1536:Stn/VaLvyOsQ8RoAZA+y5FnzjRQIpIwMvaPrgTVoouRNlWqiLbcLHBYp:K0LhsQP3+s1pIwMvaPrgTVoe/bcLHBq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_62c2dffe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62c2dffeaf5d0bde6c08efdc010682d6f86460075df2ac34479c43679a3807d7"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-29 02:49:05"
  condition:
    hash.sha256(0, filesize) == "62c2dffeaf5d0bde6c08efdc010682d6f86460075df2ac34479c43679a3807d7"
}
```

### Sample 93: `e8dd91a933636d4a`

| Field | Value |
|---|---|
| SHA-256 | `e8dd91a933636d4ad96ba6f75075e2a1fd4ea46a3a2fb95d518aa11599ed4792` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-29 02:48:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `62e4ca785b3ecd39b2c9516f2ce25bf3` |
| SHA-1 | `57fd6801a549b2b8141c2b83eeffcfb3af015740` |
| SHA-256 | `e8dd91a933636d4ad96ba6f75075e2a1fd4ea46a3a2fb95d518aa11599ed4792` |
| SHA3-384 | `6205b36d6abcbda3229e4f4ceb2b30bc4ccb61a104546eb7486d94798677a8de796acfdfa86e052e8734d58cd68db135` |
| TLSH | `T1AB93BF72DD662E98D04461B4F0B19F7C5723A9A081571EFA68E6C27C8083EDCF54A7F8` |
| SSDEEP | `1536:sVFS/Q/8+957vC3XBVIVvUdul+KZaUc7qVQAC9Zy5A:sVFH5iXBVIVvUYlxZw+QAT5A` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_e8dd91a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8dd91a933636d4ad96ba6f75075e2a1fd4ea46a3a2fb95d518aa11599ed4792"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-29 02:48:03"
  condition:
    hash.sha256(0, filesize) == "e8dd91a933636d4ad96ba6f75075e2a1fd4ea46a3a2fb95d518aa11599ed4792"
}
```

### Sample 94: `2fed53d88444007f`

| Field | Value |
|---|---|
| SHA-256 | `2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5` |
| Family label | `unknown` |
| File name | `2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5.exe` |
| File type | `exe` |
| First seen | `2026-12-29 02:47:16` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b3e4fb54c3b97d27f2cf77462536a36d` |
| SHA-1 | `0ab829612904b8fe0648921f88118b22e545dd8e` |
| SHA-256 | `2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5` |
| SHA3-384 | `d4c38dcb77fc89f087b0cf83327f7d3c9bf8a3884673715a0f3ef3e1a81b79fd87657c92a464cf4beac4583ef4a94194` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1A2056C0433F80B55F6BF6F7CA8B515904B76BD13AB7AD38C898164CE09B1B80C951B6B` |
| SSDEEP | `12288:QMcrnrGRLu/9GP4kKJkjpYQFTvEkOw45DZnL7Ev:krnr2u/9GP4kKqjpnEkOwiL7u` |
| ICON-DHASH | `3eaeefa7ace82882` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_094_2fed53d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5"
    family = "unknown"
    file_name = "2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5.exe"
    file_type = "exe"
    first_seen = "2026-12-29 02:47:16"
  condition:
    hash.sha256(0, filesize) == "2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5"
}
```

### Sample 95: `59c7bb55947b086e`

| Field | Value |
|---|---|
| SHA-256 | `59c7bb55947b086ec0cdcc7b20d740b12d9eb084d2d89d16e40b1271a3b70c61` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-29 02:46:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `858464e0e758be0f00026ebbfe1ccb94` |
| SHA-1 | `b50475b2897c54b9f8572bd1921b3a132eacc7ec` |
| SHA-256 | `59c7bb55947b086ec0cdcc7b20d740b12d9eb084d2d89d16e40b1271a3b70c61` |
| SHA3-384 | `7f847603349b4f5a975df8be069dde8a3e1f6e4918841f45aa059e24afafc5539483a0d9fc3dbf70e7c2ea6a845f61b5` |
| TLSH | `T14DA36D05BB0D0D83E1A75DF03E3F27E2D3ED959021F0A688251EEA899271E335586EDD` |
| SSDEEP | `1536:IrHeyDHqccmU8pWctX0YTigQM4JVRQvOBty1ghzG+e/RwqpUzfFmNveJBKrgj:IrHLH7ztpWIHTmT9Pyn3RkFmNqBpj` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_59c7bb55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59c7bb55947b086ec0cdcc7b20d740b12d9eb084d2d89d16e40b1271a3b70c61"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-29 02:46:09"
  condition:
    hash.sha256(0, filesize) == "59c7bb55947b086ec0cdcc7b20d740b12d9eb084d2d89d16e40b1271a3b70c61"
}
```

### Sample 96: `bb8ad7f9d5f35891`

| Field | Value |
|---|---|
| SHA-256 | `bb8ad7f9d5f358914e433498735feff83ebc6543b2fddfb5d64e3a5fc07bb9bd` |
| Family label | `unknown` |
| File name | `s390x` |
| File type | `elf` |
| First seen | `2026-12-29 02:46:06` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `60bba593394bebd63572a70606147893` |
| SHA-1 | `546edbf6d93545c1f7c941a065638fb22ca9d620` |
| SHA-256 | `bb8ad7f9d5f358914e433498735feff83ebc6543b2fddfb5d64e3a5fc07bb9bd` |
| SHA3-384 | `07d80f306c8144be1bd9fe631cf5ccf0b7cafb0105ed562e4bd05839c5ba457ef7fb96f22435731db5630a67731d4e75` |
| TLSH | `T16F140ACEB938D2DAC8601D33C529B3F6439B323646855E1C5AEDDB2E58F76070B15E22` |
| SSDEEP | `6144:hlMpCAX+JfowUpfIV6Ca0iBdtTeSgCZ+Q65F5ac2:8pCa+xhZXiBddeS/65ec` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_bb8ad7f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb8ad7f9d5f358914e433498735feff83ebc6543b2fddfb5d64e3a5fc07bb9bd"
    family = "unknown"
    file_name = "s390x"
    file_type = "elf"
    first_seen = "2026-12-29 02:46:06"
  condition:
    hash.sha256(0, filesize) == "bb8ad7f9d5f358914e433498735feff83ebc6543b2fddfb5d64e3a5fc07bb9bd"
}
```

### Sample 97: `da0c12ab721299df`

| Field | Value |
|---|---|
| SHA-256 | `da0c12ab721299dfa95b4c474627980ea9e1561104b62f31153c92112f00c4dc` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-29 02:46:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bbd49fee46825fcab0e2b2740ed6b86b` |
| SHA-1 | `c7df6d45062db7abf0f32ff65a98fea01248df6d` |
| SHA-256 | `da0c12ab721299dfa95b4c474627980ea9e1561104b62f31153c92112f00c4dc` |
| SHA3-384 | `187d075f3475742f918f397b1593a2f5c99e56631961c6f72bb6592eee2afa5a3547c8922f49f0fe8c94244d3be2078c` |
| TLSH | `T1C9A33A55FC519A13CAD126B7FA1E428C372717F8E2EA72039D296F61334B86B0E3B541` |
| TELFHASH | `t172c0121dcfb0069457c86646c0cfb651034d80692a411822b1e40d8dca93151f55344d` |
| SSDEEP | `1536:+A2+XxgvdHbB/YSaxHWY4TgxgLi778XLGbyerBBc7sG3Z1Wm28381tE8eLaeyqu6:+AL6tWrrgLaWLGbyQBAswYk81KmeMy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_da0c12ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da0c12ab721299dfa95b4c474627980ea9e1561104b62f31153c92112f00c4dc"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-29 02:46:04"
  condition:
    hash.sha256(0, filesize) == "da0c12ab721299dfa95b4c474627980ea9e1561104b62f31153c92112f00c4dc"
}
```

### Sample 98: `b60d48a11772e6eb`

| Field | Value |
|---|---|
| SHA-256 | `b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d` |
| Family label | `unknown` |
| File name | `b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d` |
| File type | `sh` |
| First seen | `2026-12-29 02:42:04` |
| Reporter | `jstrosch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `68bd611592187dddf07def9adf40838d` |
| SHA-1 | `26c74a0df431f6f472d0b042dff7ed652ab5ccd2` |
| SHA-256 | `b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d` |
| SHA3-384 | `b0cc2ec96cf7f82985add1adf3cd6f98ad966d6ec7b099505c71613eb6c11724a13597a9ccd79f5478b22cc5fbf20865` |
| TLSH | `T18A4153A7F0605E98B80C19B0B4CC60C0F4B71BAB567977D5D1FA36D0AA7EA944388371` |
| SSDEEP | `48:flFPi2cyzUg+GKKegH+YQkYI+e/Ll0kYTumK/9kqyGkovls2kk:flkhKUgLw45PYI+eDYTuNVkqyGkods2f` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_b60d48a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d"
    family = "unknown"
    file_name = "b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d"
    file_type = "sh"
    first_seen = "2026-12-29 02:42:04"
  condition:
    hash.sha256(0, filesize) == "b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d"
}
```

### Sample 99: `58975f7def8c320d`

| Field | Value |
|---|---|
| SHA-256 | `58975f7def8c320dee3347bf9a65f5c3aba4c73c852f4b800d69c6044d8a3d15` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-29 02:42:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f6b03a1e032d90bc11ac5113febffd2e` |
| SHA-1 | `057191bb2253755669f5e7623bdd9b71003a6ff0` |
| SHA-256 | `58975f7def8c320dee3347bf9a65f5c3aba4c73c852f4b800d69c6044d8a3d15` |
| SHA3-384 | `e9bc6f441a82860724939aba75b29a9444ff01305fc1adee11cb2cb738bcfa33c219a0255188a722dc48cb565dad1290` |
| TLSH | `T11C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSZ:SDjxB4m5n8XlaPWi+d+a4TjxQP4r` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_099_58975f7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58975f7def8c320dee3347bf9a65f5c3aba4c73c852f4b800d69c6044d8a3d15"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-29 02:42:03"
  condition:
    hash.sha256(0, filesize) == "58975f7def8c320dee3347bf9a65f5c3aba4c73c852f4b800d69c6044d8a3d15"
}
```

### Sample 100: `1677683c2d22ae4d`

| Field | Value |
|---|---|
| SHA-256 | `1677683c2d22ae4d23833454711fb11d432f19a8a233f2db51a947bb1dd911b4` |
| Family label | `unknown` |
| File name | `url_1677683c2d22ae4d.bin` |
| File type | `sh` |
| First seen | `2026-12-29 02:42:02` |
| Reporter | `malwareontap` |
| Tags | `dropper, honeypot, redispot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a072b14d3ed7da458b2de22997a5216e` |
| SHA-1 | `e27e8d777852440005132bc01b3e867e971c4d24` |
| SHA-256 | `1677683c2d22ae4d23833454711fb11d432f19a8a233f2db51a947bb1dd911b4` |
| SHA3-384 | `7a7e7f80cac0dc0670035a90e4f1997d2fb80b3fc9036a3f5d224e63b82d4ea3aba9a57850da68d59f0d1fd04446b235` |
| TLSH | `T112311FF2E4384B3639944438ED9B45981983273F45BA38EBB001F87871BDD9AA074735` |
| SSDEEP | `24:MG/sjtGyNn4HKElxsxvG86vHBr+ULUhzBbSR64IPZAKx:XszNn4qdx4vZubSRyp` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_1677683c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1677683c2d22ae4d23833454711fb11d432f19a8a233f2db51a947bb1dd911b4"
    family = "unknown"
    file_name = "url_1677683c2d22ae4d.bin"
    file_type = "sh"
    first_seen = "2026-12-29 02:42:02"
  condition:
    hash.sha256(0, filesize) == "1677683c2d22ae4d23833454711fb11d432f19a8a233f2db51a947bb1dd911b4"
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
 * Generated: 2026-12-29T07:23:04.270712+00:00
 */

rule MalwareBazaar_unknown_001_1a5223d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3"
    family = "unknown"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-29 07:16:05"
  condition:
    hash.sha256(0, filesize) == "1a5223d2cf2cf76679fb6fe08c974e945feefefb5d63a4b2be5a68b1507452a3"
}

rule MalwareBazaar_unknown_002_6a87a23d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a87a23df572420304ee76eedef2f1307e2fb47bab207be8937ecf383b3e3035"
    family = "unknown"
    file_name = "年賀状_2027.exe"
    file_type = "exe"
    first_seen = "2026-12-29 07:01:43"
  condition:
    hash.sha256(0, filesize) == "6a87a23df572420304ee76eedef2f1307e2fb47bab207be8937ecf383b3e3035"
}

rule MalwareBazaar_unknown_003_0333c900
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0"
    family = "unknown"
    file_name = "0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0"
    file_type = "sh"
    first_seen = "2026-12-29 06:51:48"
  condition:
    hash.sha256(0, filesize) == "0333c900388fa27f7977e39e08b25f8d0ed515b88c7f93298cf555fae95f69e0"
}

rule MalwareBazaar_unknown_004_71fb97db
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71fb97db4de6dccea5726c11876570070843943bf4c627fb60dddf59ed27a13a"
    family = "unknown"
    file_name = "riscv32"
    file_type = "elf"
    first_seen = "2026-12-29 06:46:04"
  condition:
    hash.sha256(0, filesize) == "71fb97db4de6dccea5726c11876570070843943bf4c627fb60dddf59ed27a13a"
}

rule MalwareBazaar_unknown_005_3d6177c6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078"
    family = "unknown"
    file_name = "3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078"
    file_type = "elf"
    first_seen = "2026-12-29 06:43:48"
  condition:
    hash.sha256(0, filesize) == "3d6177c61ea6c1b9d6b1ca36ce8d03bae3816b6307d2bd285380c2aefef61078"
}

rule MalwareBazaar_Dakkatoni_006_ed949079
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372"
    family = "Dakkatoni"
    file_name = "ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372"
    file_type = "elf"
    first_seen = "2026-12-29 06:42:26"
  condition:
    hash.sha256(0, filesize) == "ed949079a993f19d3483f0300c5950365a82d9196492d88c2957570f076b3372"
}

rule MalwareBazaar_RevStealer_007_90b17aa4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2"
    family = "RevStealer"
    file_name = "90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2.exe"
    file_type = "exe"
    first_seen = "2026-12-29 06:32:25"
  condition:
    hash.sha256(0, filesize) == "90b17aa4e3a4db6aace9489da03b644e15dc1be515ea288448ca8ad4b3cfe3c2"
}

rule MalwareBazaar_CoinMiner_008_08c5cbe3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6"
    family = "CoinMiner"
    file_name = "08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6.exe"
    file_type = "exe"
    first_seen = "2026-12-29 06:32:18"
  condition:
    hash.sha256(0, filesize) == "08c5cbe3050f0a5df2b698e05e28c6ed256807096a92d2b07578aa5e59a563d6"
}

rule MalwareBazaar_SNOWLIGHT_009_ba4bb77f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba4bb77f040adf24c15b17b98751f9a8ef01c9847c2f8e404219c4762fafa6ee"
    family = "SNOWLIGHT"
    file_name = "ba4bb77f040adf24.bin"
    file_type = "macho"
    first_seen = "2026-12-29 06:24:39"
  condition:
    hash.sha256(0, filesize) == "ba4bb77f040adf24c15b17b98751f9a8ef01c9847c2f8e404219c4762fafa6ee"
}

rule MalwareBazaar_unknown_010_edb42e9d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "edb42e9de74b5219bbcc48bbe03fccefb8a94802aba4d6774efb01f0f5739e0a"
    family = "unknown"
    file_name = "boot.js"
    file_type = "js"
    first_seen = "2026-12-29 06:22:07"
  condition:
    hash.sha256(0, filesize) == "edb42e9de74b5219bbcc48bbe03fccefb8a94802aba4d6774efb01f0f5739e0a"
}

rule MalwareBazaar_unknown_011_0d67c512
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d67c512dbd66dabed45623acdbe03a0710f1e706bcab0509d1f12e7ca5fae6d"
    family = "unknown"
    file_name = "xtz.js"
    file_type = "js"
    first_seen = "2026-12-29 06:22:02"
  condition:
    hash.sha256(0, filesize) == "0d67c512dbd66dabed45623acdbe03a0710f1e706bcab0509d1f12e7ca5fae6d"
}

rule MalwareBazaar_AdaptixC2_012_6a087c83
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6a087c8393577f187b576a510876b6a2c6f38918f19740e6f84daeb879990d7b"
    family = "AdaptixC2"
    file_name = "agent.x64.exe"
    file_type = "exe"
    first_seen = "2026-12-29 06:21:56"
  condition:
    hash.sha256(0, filesize) == "6a087c8393577f187b576a510876b6a2c6f38918f19740e6f84daeb879990d7b"
}

rule MalwareBazaar_unknown_013_e9fbaa34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9fbaa34520af7844724e9ca388d406ecb3e5ac56ec1e96bd18e4afff90dd3ed"
    family = "unknown"
    file_name = "p?t=758eb9f417aadd4c848b67851acc5b5c_36e765784e9119642ad1fe0b31c31f129b868f7d"
    file_type = "exe"
    first_seen = "2026-12-29 06:12:42"
  condition:
    hash.sha256(0, filesize) == "e9fbaa34520af7844724e9ca388d406ecb3e5ac56ec1e96bd18e4afff90dd3ed"
}

rule MalwareBazaar_unknown_014_666f531f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8"
    family = "unknown"
    file_name = "666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8"
    file_type = "sh"
    first_seen = "2026-12-29 06:08:56"
  condition:
    hash.sha256(0, filesize) == "666f531f645c9dd5e2afc23d3a188b17b00fbdae66cda054e52337ea553322a8"
}

rule MalwareBazaar_unknown_015_1598dcff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622"
    family = "unknown"
    file_name = "1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622"
    file_type = "elf"
    first_seen = "2026-12-29 06:08:52"
  condition:
    hash.sha256(0, filesize) == "1598dcff5b817891383c1e0959d4c8a26cbfc223a1788965753d6419cc47f622"
}

rule MalwareBazaar_unknown_016_c10fe42a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304"
    family = "unknown"
    file_name = "c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304"
    file_type = "elf"
    first_seen = "2026-12-29 06:08:48"
  condition:
    hash.sha256(0, filesize) == "c10fe42ae7a9d90e67d0116f54c6b84cc676222ded500c452e328d025ef58304"
}

rule MalwareBazaar_unknown_017_a3f0a181
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3f0a181ad5d29abd94737728f08f3eab77b2a0bfc7d11388e74cf64e153a350"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:07"
  condition:
    hash.sha256(0, filesize) == "a3f0a181ad5d29abd94737728f08f3eab77b2a0bfc7d11388e74cf64e153a350"
}

rule MalwareBazaar_unknown_018_05679429
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "056794295fcc61b3853d40e82de6174d1529f5dbdd9edc37f39fe9ed1266bbe4"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:05"
  condition:
    hash.sha256(0, filesize) == "056794295fcc61b3853d40e82de6174d1529f5dbdd9edc37f39fe9ed1266bbe4"
}

rule MalwareBazaar_unknown_019_0f48bb6d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0f48bb6d379cc5bac964434b79724ce9273be99df33916c8d61412f96e020821"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:03"
  condition:
    hash.sha256(0, filesize) == "0f48bb6d379cc5bac964434b79724ce9273be99df33916c8d61412f96e020821"
}

rule MalwareBazaar_unknown_020_0e1c91c8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0e1c91c8120ccd8f5bdafd8818fbacc84ea47c9e68318611d77065a2f331cec5"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 06:07:01"
  condition:
    hash.sha256(0, filesize) == "0e1c91c8120ccd8f5bdafd8818fbacc84ea47c9e68318611d77065a2f331cec5"
}

rule MalwareBazaar_unknown_021_b3a35a19
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b"
    family = "unknown"
    file_name = "b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b"
    file_type = "elf"
    first_seen = "2026-12-29 06:05:57"
  condition:
    hash.sha256(0, filesize) == "b3a35a19a21ea6a3871f75bcb9e4b3cc19311a3749618170fe045189f1ecf14b"
}

rule MalwareBazaar_unknown_022_24dad8ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10"
    family = "unknown"
    file_name = "24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10"
    file_type = "elf"
    first_seen = "2026-12-29 06:05:53"
  condition:
    hash.sha256(0, filesize) == "24dad8ab0a71dd6cf15bce892c8867a99a1e2edabd7871e37918f0c846e58f10"
}

rule MalwareBazaar_unknown_023_10de0a3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c"
    family = "unknown"
    file_name = "10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c"
    file_type = "elf"
    first_seen = "2026-12-29 06:05:48"
  condition:
    hash.sha256(0, filesize) == "10de0a3cf78969df691c96ca4c6e9e15e37b3d773dbd0a8f2be0bbd5f388c82c"
}

rule MalwareBazaar_unknown_024_5cd1d515
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293"
    family = "unknown"
    file_name = "5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293"
    file_type = "elf"
    first_seen = "2026-12-29 06:01:49"
  condition:
    hash.sha256(0, filesize) == "5cd1d515ff3a0fc332da2d9eef03efe07ad22c8e03eca356a5c27547b86ec293"
}

rule MalwareBazaar_unknown_025_ae2c6b4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ae2c6b4ac1888c76f6783ce220fab79a434b063685f5ef0c0f7b5609e23346f7"
    family = "unknown"
    file_name = "smartd"
    file_type = "elf"
    first_seen = "2026-12-29 06:01:06"
  condition:
    hash.sha256(0, filesize) == "ae2c6b4ac1888c76f6783ce220fab79a434b063685f5ef0c0f7b5609e23346f7"
}

rule MalwareBazaar_unknown_026_e7b72f6b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e7b72f6bad483d3c950886062b0acde2ef406fe7cad9cda35a26d78a8f58d733"
    family = "unknown"
    file_name = "systemd-timesyncd"
    file_type = "elf"
    first_seen = "2026-12-29 06:00:58"
  condition:
    hash.sha256(0, filesize) == "e7b72f6bad483d3c950886062b0acde2ef406fe7cad9cda35a26d78a8f58d733"
}

rule MalwareBazaar_unknown_027_568e7549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "568e75490d213da4c6ab4076c3c143620e60f72da53edcfe8f269f6c2f908163"
    family = "unknown"
    file_name = "RuntimeBroker.exe"
    file_type = "exe"
    first_seen = "2026-12-29 05:49:51"
  condition:
    hash.sha256(0, filesize) == "568e75490d213da4c6ab4076c3c143620e60f72da53edcfe8f269f6c2f908163"
}

rule MalwareBazaar_Mirai_028_8e91027f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543"
    family = "Mirai"
    file_name = "8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543"
    file_type = "elf"
    first_seen = "2026-12-29 05:41:28"
  condition:
    hash.sha256(0, filesize) == "8e91027f2b1d3a3f8da066df944655db5c9cb7a1dab470c18edda14bed767543"
}

rule MalwareBazaar_Mirai_029_09133c8c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23"
    family = "Mirai"
    file_name = "09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23"
    file_type = "elf"
    first_seen = "2026-12-29 05:40:30"
  condition:
    hash.sha256(0, filesize) == "09133c8ce98dec581b0a72c5b1cf14f20a5df1a77eda0eb724dfd8584d94fb23"
}

rule MalwareBazaar_Hajime_030_35c3afd0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a"
    family = "Hajime"
    file_name = "35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a"
    file_type = "elf"
    first_seen = "2026-12-29 05:35:48"
  condition:
    hash.sha256(0, filesize) == "35c3afd02db530f4acb5cd987b7661d2acf2e2a53f29a374c94ead1259607e3a"
}

rule MalwareBazaar_Mirai_031_4bf8cb77
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4bf8cb770f4db58ab8a75d5498d7969469fd8fc402f90ca5569e9abe9d93171f"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-29 05:28:04"
  condition:
    hash.sha256(0, filesize) == "4bf8cb770f4db58ab8a75d5498d7969469fd8fc402f90ca5569e9abe9d93171f"
}

rule MalwareBazaar_unknown_032_afbcf80a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afbcf80a05312fecfbd001f16488eb28c273dfd3a56c1dbd5ebf3e6b7a8ed98c"
    family = "unknown"
    file_name = "macho_afbcf80a0531.bin"
    file_type = "macho"
    first_seen = "2026-12-29 05:27:20"
  condition:
    hash.sha256(0, filesize) == "afbcf80a05312fecfbd001f16488eb28c273dfd3a56c1dbd5ebf3e6b7a8ed98c"
}

rule MalwareBazaar_SNOWLIGHT_033_48b44c86
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "48b44c861c9c96e003a064bb648b54be4f40dfbbbef7695dea332a02cf96e640"
    family = "SNOWLIGHT"
    file_name = "48b44c861c9c96e0.bin"
    file_type = "macho"
    first_seen = "2026-12-29 05:24:09"
  condition:
    hash.sha256(0, filesize) == "48b44c861c9c96e003a064bb648b54be4f40dfbbbef7695dea332a02cf96e640"
}

rule MalwareBazaar_unknown_034_0d8b45be
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0d8b45bed92467b380118d769e7efaf878cbe95b578ad8435f2c489fc522407d"
    family = "unknown"
    file_name = "RobloxMulti.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:41"
  condition:
    hash.sha256(0, filesize) == "0d8b45bed92467b380118d769e7efaf878cbe95b578ad8435f2c489fc522407d"
}

rule MalwareBazaar_unknown_035_a1504192
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a1504192aadd1e47f0e0333c91bc3140e6f5a3030ff20ff3a5b37058a71477a7"
    family = "unknown"
    file_name = "RBXCrosshair-Extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:38"
  condition:
    hash.sha256(0, filesize) == "a1504192aadd1e47f0e0333c91bc3140e6f5a3030ff20ff3a5b37058a71477a7"
}

rule MalwareBazaar_unknown_036_448a7ae4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "448a7ae4dd10fe7c1eba94e2fbea98b8e7f701b895db48a2289df4abe07c2031"
    family = "unknown"
    file_name = "Bloxstrap.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:35"
  condition:
    hash.sha256(0, filesize) == "448a7ae4dd10fe7c1eba94e2fbea98b8e7f701b895db48a2289df4abe07c2031"
}

rule MalwareBazaar_unknown_037_a3c336f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a3c336f6c77dc27723d3c1c6c46a9d77028b499ba53aee504b5198630bd5979f"
    family = "unknown"
    file_name = "BloxShade-Extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 05:15:32"
  condition:
    hash.sha256(0, filesize) == "a3c336f6c77dc27723d3c1c6c46a9d77028b499ba53aee504b5198630bd5979f"
}

rule MalwareBazaar_unknown_038_652df618
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4"
    family = "unknown"
    file_name = "652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4"
    file_type = "elf"
    first_seen = "2026-12-29 05:00:09"
  condition:
    hash.sha256(0, filesize) == "652df61891fac5ebed1913cf4cd0eba966557719ee4241122b3396c2e7cebfd4"
}

rule MalwareBazaar_unknown_039_43826c69
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43826c699e8ee6090ca39520adc4f3006b67018f39c321b0bd8b0469cbe799fb"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:54:10"
  condition:
    hash.sha256(0, filesize) == "43826c699e8ee6090ca39520adc4f3006b67018f39c321b0bd8b0469cbe799fb"
}

rule MalwareBazaar_unknown_040_6c7d56b4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c7d56b42fc2b9f0f7b416bd3c596418f99217fe301beb441f5251c41edbcf09"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:54:03"
  condition:
    hash.sha256(0, filesize) == "6c7d56b42fc2b9f0f7b416bd3c596418f99217fe301beb441f5251c41edbcf09"
}

rule MalwareBazaar_unknown_041_713bc90f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1"
    family = "unknown"
    file_name = "713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1"
    file_type = "gz"
    first_seen = "2026-12-29 04:51:48"
  condition:
    hash.sha256(0, filesize) == "713bc90fc5080b16c914d2ba12323723b7cebadd25eed5e2cf65ed602c677df1"
}

rule MalwareBazaar_unknown_042_96f5ec8d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96f5ec8defca3dfb947cc001632dd31fa0c5e36f0b5616335207a7d002f15807"
    family = "unknown"
    file_name = "url_96f5ec8defca3dfb.bin"
    file_type = "sh"
    first_seen = "2026-12-29 04:42:15"
  condition:
    hash.sha256(0, filesize) == "96f5ec8defca3dfb947cc001632dd31fa0c5e36f0b5616335207a7d002f15807"
}

rule MalwareBazaar_unknown_043_43e7b145
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14"
    family = "unknown"
    file_name = "43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14.exe"
    file_type = "exe"
    first_seen = "2026-12-29 04:42:05"
  condition:
    hash.sha256(0, filesize) == "43e7b145e4586c421b4eb531f93d2f6ba2b62b1c52ef171785850a794d80bd14"
}

rule MalwareBazaar_unknown_044_f8f81120
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8f81120ab75a812af36482d47cf1cb4d33735c74c84181db19fee3b3b031567"
    family = "unknown"
    file_name = "cTJ.exe"
    file_type = "exe"
    first_seen = "2026-12-29 04:42:01"
  condition:
    hash.sha256(0, filesize) == "f8f81120ab75a812af36482d47cf1cb4d33735c74c84181db19fee3b3b031567"
}

rule MalwareBazaar_Mirai_045_ff559b6e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb"
    family = "Mirai"
    file_name = "ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb"
    file_type = "elf"
    first_seen = "2026-12-29 04:40:44"
  condition:
    hash.sha256(0, filesize) == "ff559b6e2aa1e973c5f8f2b58504212331c4b23358708f2441e3d6320bbf3beb"
}

rule MalwareBazaar_unknown_046_9f03d5dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826"
    family = "unknown"
    file_name = "9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826"
    file_type = "elf"
    first_seen = "2026-12-29 04:40:06"
  condition:
    hash.sha256(0, filesize) == "9f03d5dd7ad8611b39d5775c1b9b66d06ffeff8dc686c5e095ddd0dccedd4826"
}

rule MalwareBazaar_unknown_047_a0704907
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a07049075cc81f7ed4fd9a72b2b3a4a8a7eb099255a4d2f930097afad554df6e"
    family = "unknown"
    file_name = "runixfa-luka"
    file_type = "macho"
    first_seen = "2026-12-29 04:39:21"
  condition:
    hash.sha256(0, filesize) == "a07049075cc81f7ed4fd9a72b2b3a4a8a7eb099255a4d2f930097afad554df6e"
}

rule MalwareBazaar_Dakkatoni_048_a020974d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7"
    family = "Dakkatoni"
    file_name = "a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7"
    file_type = "elf"
    first_seen = "2026-12-29 04:09:10"
  condition:
    hash.sha256(0, filesize) == "a020974d83c1e27ac200d4d6c4cb2a677301ac389b4022adaac0c744fae209d7"
}

rule MalwareBazaar_unknown_049_450534d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "450534d2e127a93457a1589b546e90392f290f53454d84afb93194347b8792eb"
    family = "unknown"
    file_name = "DLSS5-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:05:28"
  condition:
    hash.sha256(0, filesize) == "450534d2e127a93457a1589b546e90392f290f53454d84afb93194347b8792eb"
}

rule MalwareBazaar_unknown_050_bcf23c97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcf23c975685312115f016febde6dca08c7b7f0f7b832d0d9e924db998224c14"
    family = "unknown"
    file_name = "MultiRoblox-extension.zip"
    file_type = "zip"
    first_seen = "2026-12-29 04:05:20"
  condition:
    hash.sha256(0, filesize) == "bcf23c975685312115f016febde6dca08c7b7f0f7b832d0d9e924db998224c14"
}

rule MalwareBazaar_unknown_051_f273ba45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6"
    family = "unknown"
    file_name = "f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:52:15"
  condition:
    hash.sha256(0, filesize) == "f273ba45524bfa49d5609b682edf0f8a9fb3e5c775e8749bef2d7080bcfb0ae6"
}

rule MalwareBazaar_unknown_052_4b71eee9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b71eee9d28351b32fc7478bba83f998ab8cd4ef8a8156d82b44b1ce24b4f677"
    family = "unknown"
    file_name = "url_4b71eee9d28351b3.bin"
    file_type = "sh"
    first_seen = "2026-12-29 03:42:22"
  condition:
    hash.sha256(0, filesize) == "4b71eee9d28351b32fc7478bba83f998ab8cd4ef8a8156d82b44b1ce24b4f677"
}

rule MalwareBazaar_unknown_053_a707b3a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a707b3a3f4802117f71fa275aa461137ec860dc4120c5af9b44861908c6b3a40"
    family = "unknown"
    file_name = "url_a707b3a3f4802117.bin"
    file_type = "sh"
    first_seen = "2026-12-29 03:42:16"
  condition:
    hash.sha256(0, filesize) == "a707b3a3f4802117f71fa275aa461137ec860dc4120c5af9b44861908c6b3a40"
}

rule MalwareBazaar_unknown_054_98502234
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98502234bd859c862ff03561a120d8b7af4c44604be3646e33fa404fb9aaab7b"
    family = "unknown"
    file_name = "macho_98502234bd85.bin"
    file_type = "macho"
    first_seen = "2026-12-29 03:37:44"
  condition:
    hash.sha256(0, filesize) == "98502234bd859c862ff03561a120d8b7af4c44604be3646e33fa404fb9aaab7b"
}

rule MalwareBazaar_njrat_055_208e34a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "208e34a7de7481fc6f9183b14391650994ad0ac5ace980612e5e7df990ca151c"
    family = "njrat"
    file_name = "0935e6874a831c964e1645bce423b253.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:35:17"
  condition:
    hash.sha256(0, filesize) == "208e34a7de7481fc6f9183b14391650994ad0ac5ace980612e5e7df990ca151c"
}

rule MalwareBazaar_njrat_056_1e74b25f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e74b25fc9ab271267a86b1a6384ca02f54e3dd38cf89f992fdc4a822d3a5340"
    family = "njrat"
    file_name = "045c25f9e7c85cd5e8fc6b24a772730e.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:35:12"
  condition:
    hash.sha256(0, filesize) == "1e74b25fc9ab271267a86b1a6384ca02f54e3dd38cf89f992fdc4a822d3a5340"
}

rule MalwareBazaar_njrat_057_96fd7280
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96fd7280ac00c5bab0126459b36458803a1481748d1bf30d6a33835e612e2c3b"
    family = "njrat"
    file_name = "E790318A4DBF3AE766FFE806C357C028.exe"
    file_type = "exe"
    first_seen = "2026-12-29 03:35:07"
  condition:
    hash.sha256(0, filesize) == "96fd7280ac00c5bab0126459b36458803a1481748d1bf30d6a33835e612e2c3b"
}

rule MalwareBazaar_unknown_058_5505e3ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9"
    family = "unknown"
    file_name = "5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9"
    file_type = "sh"
    first_seen = "2026-12-29 03:31:51"
  condition:
    hash.sha256(0, filesize) == "5505e3ac30f18dc26c470c56452593150a0e0744145b897b6723f261338387b9"
}

rule MalwareBazaar_unknown_059_8996a834
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1"
    family = "unknown"
    file_name = "8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1"
    file_type = "macho"
    first_seen = "2026-12-29 03:31:48"
  condition:
    hash.sha256(0, filesize) == "8996a8342cf2e466111e4e828b6292903cfc85057972e75c8d17b5f769238cd1"
}

rule MalwareBazaar_unknown_060_05ebef12
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295"
    family = "unknown"
    file_name = "05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295"
    file_type = "elf"
    first_seen = "2026-12-29 03:30:48"
  condition:
    hash.sha256(0, filesize) == "05ebef12531ebfb067b5d6f188b8cfbd186cbbba99e96c3cc318e273920c0295"
}

rule MalwareBazaar_Snowlight_061_7712a1ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7712a1ecc380ad3f5e0803430a61e32f52b58d2f76badc2f86e5dd03f409c81e"
    family = "Snowlight"
    file_name = "7712a1ecc380ad3f.bin"
    file_type = "elf"
    first_seen = "2026-12-29 03:24:02"
  condition:
    hash.sha256(0, filesize) == "7712a1ecc380ad3f5e0803430a61e32f52b58d2f76badc2f86e5dd03f409c81e"
}

rule MalwareBazaar_Mirai_062_cc36bab3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cc36bab3b2ead4e7b47f75ab7d0d160930bafa061fb265629894c626c6f0fe67"
    family = "Mirai"
    file_name = "nklarm5"
    file_type = "elf"
    first_seen = "2026-12-29 03:21:05"
  condition:
    hash.sha256(0, filesize) == "cc36bab3b2ead4e7b47f75ab7d0d160930bafa061fb265629894c626c6f0fe67"
}

rule MalwareBazaar_unknown_063_ead29a41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ead29a4100dbc5dd8942516ec4be815a8e6c01b71ac86200132b916a26a86ab6"
    family = "unknown"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-29 03:20:07"
  condition:
    hash.sha256(0, filesize) == "ead29a4100dbc5dd8942516ec4be815a8e6c01b71ac86200132b916a26a86ab6"
}

rule MalwareBazaar_unknown_064_692dc820
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "692dc8208ed191004877fb617a01d500e319835c0c8dde0a15c1959ab0628348"
    family = "unknown"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-29 03:20:04"
  condition:
    hash.sha256(0, filesize) == "692dc8208ed191004877fb617a01d500e319835c0c8dde0a15c1959ab0628348"
}

rule MalwareBazaar_Mirai_065_fa2c5e3d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fa2c5e3def5ade8a125cc668ab24f4d0efb75dc2c8c5a537c7578b5b695facf5"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-29 03:16:07"
  condition:
    hash.sha256(0, filesize) == "fa2c5e3def5ade8a125cc668ab24f4d0efb75dc2c8c5a537c7578b5b695facf5"
}

rule MalwareBazaar_unknown_066_98a2f2e5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98a2f2e5a03bf34e718f8345cdd2eb601231302712fa11b72f556542cfc02702"
    family = "unknown"
    file_name = "riscv64"
    file_type = "elf"
    first_seen = "2026-12-29 03:15:11"
  condition:
    hash.sha256(0, filesize) == "98a2f2e5a03bf34e718f8345cdd2eb601231302712fa11b72f556542cfc02702"
}

rule MalwareBazaar_unknown_067_30ac7b2d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "30ac7b2d852f345160c64d518cc8e1873fd1e79fdac16a41eb571d36f570c009"
    family = "unknown"
    file_name = "ppc64"
    file_type = "elf"
    first_seen = "2026-12-29 03:15:08"
  condition:
    hash.sha256(0, filesize) == "30ac7b2d852f345160c64d518cc8e1873fd1e79fdac16a41eb571d36f570c009"
}

rule MalwareBazaar_unknown_068_9240c8e0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9240c8e0f4e3d66a3aa8bab85111be0570af1909dea2e1ebc38922cd9f918b0d"
    family = "unknown"
    file_name = "x86_64"
    file_type = "elf"
    first_seen = "2026-12-29 03:15:05"
  condition:
    hash.sha256(0, filesize) == "9240c8e0f4e3d66a3aa8bab85111be0570af1909dea2e1ebc38922cd9f918b0d"
}

rule MalwareBazaar_Prometei_069_68ae3906
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "68ae3906116b3b21b9cb11f82cec6e79359e16cab2e2d30956121542e804b3de"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-29 03:12:07"
  condition:
    hash.sha256(0, filesize) == "68ae3906116b3b21b9cb11f82cec6e79359e16cab2e2d30956121542e804b3de"
}

rule MalwareBazaar_unknown_070_b60e1e94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b60e1e94ff49a04b0ddbb8c9a0b0fdc972fdde9fc5dc0478dd00195c2b245600"
    family = "unknown"
    file_name = "arm"
    file_type = "elf"
    first_seen = "2026-12-29 03:12:04"
  condition:
    hash.sha256(0, filesize) == "b60e1e94ff49a04b0ddbb8c9a0b0fdc972fdde9fc5dc0478dd00195c2b245600"
}

rule MalwareBazaar_unknown_071_3ec358d4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e"
    family = "unknown"
    file_name = "3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e"
    file_type = "sh"
    first_seen = "2026-12-29 03:11:22"
  condition:
    hash.sha256(0, filesize) == "3ec358d423e8f9acabb31a93b744b7cdc43e5f6bc0f7cdc1b19af94bbac3018e"
}

rule MalwareBazaar_Mirai_072_f8e5188a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d"
    family = "Mirai"
    file_name = "f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d"
    file_type = "elf"
    first_seen = "2026-12-29 03:08:20"
  condition:
    hash.sha256(0, filesize) == "f8e5188a0db945148ba4fde5062117ca2f1c9212bee4ca459648a44dfd34254d"
}

rule MalwareBazaar_Mirai_073_551c3895
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "551c389586cc9f26e4156b41538d4cca7f3b922ea9c29309bcd82ad3960f8519"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-29 03:06:04"
  condition:
    hash.sha256(0, filesize) == "551c389586cc9f26e4156b41538d4cca7f3b922ea9c29309bcd82ad3960f8519"
}

rule MalwareBazaar_Prometei_074_1b7fe57d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b7fe57df977d6aa87e91b44515c8df6b2e3b44f08a3a0a02d87c31ca5c0eedc"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-29 03:05:04"
  condition:
    hash.sha256(0, filesize) == "1b7fe57df977d6aa87e91b44515c8df6b2e3b44f08a3a0a02d87c31ca5c0eedc"
}

rule MalwareBazaar_Mirai_075_d8e568bb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d8e568bbfa098445091685e5c32fd34672d331c685d4b9df07456980003ca4a7"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-29 03:00:12"
  condition:
    hash.sha256(0, filesize) == "d8e568bbfa098445091685e5c32fd34672d331c685d4b9df07456980003ca4a7"
}

rule MalwareBazaar_Mirai_076_2679c187
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2679c1875a31bf859d9ab982fbecd791daae6f63e6c19284b6e391ebe8522edd"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-29 03:00:09"
  condition:
    hash.sha256(0, filesize) == "2679c1875a31bf859d9ab982fbecd791daae6f63e6c19284b6e391ebe8522edd"
}

rule MalwareBazaar_unknown_077_d568b5b8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2"
    family = "unknown"
    file_name = "d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:59:18"
  condition:
    hash.sha256(0, filesize) == "d568b5b816b4a45bc4ebf9499dd081700ef6b8a97581e5fa4b67e4e2020c55a2"
}

rule MalwareBazaar_Mirai_078_b230b744
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d"
    family = "Mirai"
    file_name = "b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:59:05"
  condition:
    hash.sha256(0, filesize) == "b230b7449b842b1f26d34780479599f1f804f916192f3526f2c7df1ff8d9b48d"
}

rule MalwareBazaar_Mirai_079_67be68d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67be68d139dd16b8316bc2e59c515ff30ad58638364516c26182b62a4579611a"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-29 02:59:04"
  condition:
    hash.sha256(0, filesize) == "67be68d139dd16b8316bc2e59c515ff30ad58638364516c26182b62a4579611a"
}

rule MalwareBazaar_Mirai_080_60a87d6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a"
    family = "Mirai"
    file_name = "60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:50"
  condition:
    hash.sha256(0, filesize) == "60a87d6c86a0e2d821a3fa917ebc6d063f4c4c83f5f94d8cca41e4e00c89441a"
}

rule MalwareBazaar_Mirai_081_67bf9efa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e"
    family = "Mirai"
    file_name = "67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:35"
  condition:
    hash.sha256(0, filesize) == "67bf9efabc865ce20b1d9c8a7922f4bb0e8a44755c2b1bf4832627042411912e"
}

rule MalwareBazaar_Mirai_082_b1bcb37a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353"
    family = "Mirai"
    file_name = "b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:20"
  condition:
    hash.sha256(0, filesize) == "b1bcb37adead551ecd32bd12062a0ef04f8354fd38e2699a5964dc123df95353"
}

rule MalwareBazaar_Mirai_083_bcea8f59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5"
    family = "Mirai"
    file_name = "bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:05"
  condition:
    hash.sha256(0, filesize) == "bcea8f597170975a2b12a2d6b97c2417dd7250a650be6e8794de56e3fd4337e5"
}

rule MalwareBazaar_Mirai_084_e6796beb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e6796beb30910c2e086f0dbb5aaee15cec10dcb4022c7528ce7517662e0c3406"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-29 02:58:04"
  condition:
    hash.sha256(0, filesize) == "e6796beb30910c2e086f0dbb5aaee15cec10dcb4022c7528ce7517662e0c3406"
}

rule MalwareBazaar_Mirai_085_0c015fa6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee"
    family = "Mirai"
    file_name = "0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:50"
  condition:
    hash.sha256(0, filesize) == "0c015fa662d34515ef64fc51b60423f380b8850fe1fd1016e9d289e4ffc451ee"
}

rule MalwareBazaar_Mirai_086_27d5f0e2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71"
    family = "Mirai"
    file_name = "27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:36"
  condition:
    hash.sha256(0, filesize) == "27d5f0e241954f7bb96e18f9320f9179156c2be7c27149a6de8fed9e53bb5e71"
}

rule MalwareBazaar_Mirai_087_7f1fb70a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924"
    family = "Mirai"
    file_name = "7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:21"
  condition:
    hash.sha256(0, filesize) == "7f1fb70ac454f481b1bbe4ccf18ac7fef8ffa7912c84976de9fd8c43aefff924"
}

rule MalwareBazaar_unknown_088_37f68c37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874"
    family = "unknown"
    file_name = "37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874.bin"
    file_type = "elf"
    first_seen = "2026-12-29 02:57:07"
  condition:
    hash.sha256(0, filesize) == "37f68c370c40749e4638f297bf5799a1218dbce8f147540e6868690315d0c874"
}

rule MalwareBazaar_Mirai_089_9f761e38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9f761e38dd071e572c4b16f0a01b834bc309c55646ce2a2d85f8d6aac3595ba9"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-29 02:55:04"
  condition:
    hash.sha256(0, filesize) == "9f761e38dd071e572c4b16f0a01b834bc309c55646ce2a2d85f8d6aac3595ba9"
}

rule MalwareBazaar_unknown_090_f508e6d2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f508e6d2bb539d3058c6904089f04af280616e833f667e875553a766eb668d7a"
    family = "unknown"
    file_name = "mips64el"
    file_type = "elf"
    first_seen = "2026-12-29 02:52:05"
  condition:
    hash.sha256(0, filesize) == "f508e6d2bb539d3058c6904089f04af280616e833f667e875553a766eb668d7a"
}

rule MalwareBazaar_Mirai_091_083ca7da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "083ca7da44557cb16e26c0a42cc100640995e14d08d5c4bda02647f42dddfe36"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-29 02:51:04"
  condition:
    hash.sha256(0, filesize) == "083ca7da44557cb16e26c0a42cc100640995e14d08d5c4bda02647f42dddfe36"
}

rule MalwareBazaar_Mirai_092_62c2dffe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62c2dffeaf5d0bde6c08efdc010682d6f86460075df2ac34479c43679a3807d7"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-29 02:49:05"
  condition:
    hash.sha256(0, filesize) == "62c2dffeaf5d0bde6c08efdc010682d6f86460075df2ac34479c43679a3807d7"
}

rule MalwareBazaar_Mirai_093_e8dd91a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e8dd91a933636d4ad96ba6f75075e2a1fd4ea46a3a2fb95d518aa11599ed4792"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-29 02:48:03"
  condition:
    hash.sha256(0, filesize) == "e8dd91a933636d4ad96ba6f75075e2a1fd4ea46a3a2fb95d518aa11599ed4792"
}

rule MalwareBazaar_unknown_094_2fed53d8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5"
    family = "unknown"
    file_name = "2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5.exe"
    file_type = "exe"
    first_seen = "2026-12-29 02:47:16"
  condition:
    hash.sha256(0, filesize) == "2fed53d88444007f276418369d27f3d96521c46d32471e279c19e99c03617ff5"
}

rule MalwareBazaar_Mirai_095_59c7bb55
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "59c7bb55947b086ec0cdcc7b20d740b12d9eb084d2d89d16e40b1271a3b70c61"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-29 02:46:09"
  condition:
    hash.sha256(0, filesize) == "59c7bb55947b086ec0cdcc7b20d740b12d9eb084d2d89d16e40b1271a3b70c61"
}

rule MalwareBazaar_unknown_096_bb8ad7f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "bb8ad7f9d5f358914e433498735feff83ebc6543b2fddfb5d64e3a5fc07bb9bd"
    family = "unknown"
    file_name = "s390x"
    file_type = "elf"
    first_seen = "2026-12-29 02:46:06"
  condition:
    hash.sha256(0, filesize) == "bb8ad7f9d5f358914e433498735feff83ebc6543b2fddfb5d64e3a5fc07bb9bd"
}

rule MalwareBazaar_Mirai_097_da0c12ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da0c12ab721299dfa95b4c474627980ea9e1561104b62f31153c92112f00c4dc"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-29 02:46:04"
  condition:
    hash.sha256(0, filesize) == "da0c12ab721299dfa95b4c474627980ea9e1561104b62f31153c92112f00c4dc"
}

rule MalwareBazaar_unknown_098_b60d48a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d"
    family = "unknown"
    file_name = "b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d"
    file_type = "sh"
    first_seen = "2026-12-29 02:42:04"
  condition:
    hash.sha256(0, filesize) == "b60d48a11772e6eb799c5e466325279b0762cfc0fd099a1b1314fb2e0ffc0b3d"
}

rule MalwareBazaar_Prometei_099_58975f7d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58975f7def8c320dee3347bf9a65f5c3aba4c73c852f4b800d69c6044d8a3d15"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-29 02:42:03"
  condition:
    hash.sha256(0, filesize) == "58975f7def8c320dee3347bf9a65f5c3aba4c73c852f4b800d69c6044d8a3d15"
}

rule MalwareBazaar_unknown_100_1677683c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1677683c2d22ae4d23833454711fb11d432f19a8a233f2db51a947bb1dd911b4"
    family = "unknown"
    file_name = "url_1677683c2d22ae4d.bin"
    file_type = "sh"
    first_seen = "2026-12-29 02:42:02"
  condition:
    hash.sha256(0, filesize) == "1677683c2d22ae4d23833454711fb11d432f19a8a233f2db51a947bb1dd911b4"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
