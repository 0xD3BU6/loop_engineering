# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-23

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 669 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 669 |
| Unique family labels | 15 |
| Unique file types | 12 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| unknown | 55 |
| Mirai | 20 |
| Prometei | 5 |
| CoinMiner | 3 |
| QuasarRAT | 3 |
| Snowlight | 3 |
| ConnectWise | 3 |
| WARDENStealer | 1 |
| njrat | 1 |
| WannaCry | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 40 |
| exe | 33 |
| sh | 7 |
| macho | 6 |
| hta | 4 |
| msi | 3 |
| gz | 2 |
| zip | 1 |
| zsh | 1 |
| apk | 1 |

## Per-Sample Analysis

### Sample 1: `40a5ca8a8fd5319a`

| Field | Value |
|---|---|
| SHA-256 | `40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86` |
| Family label | `unknown` |
| File name | `40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86` |
| File type | `sh` |
| First seen | `2026-12-23 06:12:39` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1fadb3284e8218543a16d974484fb6bb` |
| SHA-1 | `99c97cda66d385a00ea756bf28eefcb2af451c3b` |
| SHA-256 | `40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86` |
| SHA3-384 | `4ebd3a1a6c599f5351f128566286245033a8c0eb733d2d6a502260167e16a915483a703a4d8aff2a465a74b6c78dc232` |
| TLSH | `T14551E0E2F8788431B48D19BCED8D61554BC7693F4479740120C7ACB4757E81EB0943B6` |
| SSDEEP | `48:5yJmsLwQRO/BlPvzrkubdTD92Y/4YheZgf/a/XeVNm6JXeeYjqfoeJTNSY6nP:5yYsLwv4UaY4af/q+ZDDf/4zP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_40a5ca8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86"
    family = "unknown"
    file_name = "40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86"
    file_type = "sh"
    first_seen = "2026-12-23 06:12:39"
  condition:
    hash.sha256(0, filesize) == "40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86"
}
```

### Sample 2: `a8551ee346c60ad3`

| Field | Value |
|---|---|
| SHA-256 | `a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb` |
| Family label | `unknown` |
| File name | `a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb` |
| File type | `sh` |
| First seen | `2026-12-23 06:11:39` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d8df3596f57600b8fcbe7c82664d3a6` |
| SHA-1 | `a7e4862452ea98f34640d44bdbd2884377c10e58` |
| SHA-256 | `a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb` |
| SHA3-384 | `e1bdbfb1a8bcd11c956fc69bcc8efa0655e89788237a9f159080c5726285068dd71435a3408558769f6f2eb3ea76d8ba` |
| TLSH | `T1CF5111F2F8788431B48D18BCA98D31654BC7693F4579781120CBA864327E82EF0A57B6` |
| SSDEEP | `48:5yJisLwQRO/BlPvzriubd1D92Y/yYheZlANf/a/XeVNm6JXeeYjqfoeJTNSY6nP:5yssLwvO4MY4ENf/q+ZDDf/4zP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_a8551ee3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb"
    family = "unknown"
    file_name = "a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb"
    file_type = "sh"
    first_seen = "2026-12-23 06:11:39"
  condition:
    hash.sha256(0, filesize) == "a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb"
}
```

### Sample 3: `e9db29d1ee8d6e8a`

| Field | Value |
|---|---|
| SHA-256 | `e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27` |
| Family label | `unknown` |
| File name | `e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27` |
| File type | `sh` |
| First seen | `2026-12-23 06:07:39` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e46cf3ae3ce7522691ecbeffb198d03e` |
| SHA-1 | `53d8a7a6f5f5898f8fe38b055ee45d57e97e7b3c` |
| SHA-256 | `e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27` |
| SHA3-384 | `ff3a1794f322382e45f64d70de472aaa5f902f214c8f81151eb8d8dba28a2ca078927e503b8bf8e1cf45c373c7344bdc` |
| TLSH | `T1969166A6FDB88CB674CC403C168F659675420D3B49187D69708FF4A47F7C5A8B828BB1` |
| SSDEEP | `96:ybXl7rgxeVTqliXAeWKLlGBZ8RnfNR75sy/WcifLOUZSM8:yJ7cxeVTqliXAeWK5+yW1LP8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_e9db29d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27"
    family = "unknown"
    file_name = "e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27"
    file_type = "sh"
    first_seen = "2026-12-23 06:07:39"
  condition:
    hash.sha256(0, filesize) == "e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27"
}
```

### Sample 4: `916b7ba1e0425bf4`

| Field | Value |
|---|---|
| SHA-256 | `916b7ba1e0425bf496ed5ea8a79e96dc18375cd7b806a306b8bfbc33b35f3954` |
| Family label | `unknown` |
| File name | `44682ba2a22b545642ac66421d7638f9496d9fc2e9215198d78f10b2f552cd27.zip` |
| File type | `zip` |
| First seen | `2026-12-23 06:04:25` |
| Reporter | `kistensteinabuse` |
| Tags | `elf, telnet, zip` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82381d432d11320f6d0060934d15d3c0` |
| SHA-1 | `012608b1350653338eb1a0f7c3f64277262c0897` |
| SHA-256 | `916b7ba1e0425bf496ed5ea8a79e96dc18375cd7b806a306b8bfbc33b35f3954` |
| SHA3-384 | `03c08935f9ecbc300c47a279dea64853795740fb0f005b9fe2462200673b4e162737fcebec62c866b8f65c3397e87cac` |
| TLSH | `T17F514B28017C5765D267AD3923041F50D16E64E225982C1E4DAD72D22ED4C8A8F766C6` |
| SSDEEP | `48:y73Z6mpkhcva8m73FKyND1n8PmiSq374+gPjpIuhSViVKPxyGxsfx6:M3Z6iursODuPmiSq05PnhLKJxl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zip`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_916b7ba1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "916b7ba1e0425bf496ed5ea8a79e96dc18375cd7b806a306b8bfbc33b35f3954"
    family = "unknown"
    file_name = "44682ba2a22b545642ac66421d7638f9496d9fc2e9215198d78f10b2f552cd27.zip"
    file_type = "zip"
    first_seen = "2026-12-23 06:04:25"
  condition:
    hash.sha256(0, filesize) == "916b7ba1e0425bf496ed5ea8a79e96dc18375cd7b806a306b8bfbc33b35f3954"
}
```

### Sample 5: `3b8bf2b0fa8f62f4`

| Field | Value |
|---|---|
| SHA-256 | `3b8bf2b0fa8f62f4918ced470a39ec981c728d57cab120f8959cd7584f1091a4` |
| Family label | `Mirai` |
| File name | `boatnet.ppc` |
| File type | `elf` |
| First seen | `2026-12-23 05:58:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7898e2a05097e6bb312e7f8557eb292e` |
| SHA-1 | `740bd2aed1f52ea1904f4fd34db21265813c088b` |
| SHA-256 | `3b8bf2b0fa8f62f4918ced470a39ec981c728d57cab120f8959cd7584f1091a4` |
| SHA3-384 | `8d2fecebb0aaf7d439074494eeee6cf277984fd34638b6d478bc4c31c2c622c5f7610ef9603d72f46fe9cf5b160dcdbc` |
| TLSH | `T11484771399154492E1255CF2227733C5A94BC7BB88E632D3ED5B49A1FF3182B41BEEC2` |
| SSDEEP | `1536:1eZGb864TUVxlH8y2LiK33RdK4NrzMX/nhvA/g1QaD9biozqyw0jDojHejTstmGw:EZkpxb2vDKgrz+u/SDO+joCfg4B9sAd` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_3b8bf2b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b8bf2b0fa8f62f4918ced470a39ec981c728d57cab120f8959cd7584f1091a4"
    family = "Mirai"
    file_name = "boatnet.ppc"
    file_type = "elf"
    first_seen = "2026-12-23 05:58:10"
  condition:
    hash.sha256(0, filesize) == "3b8bf2b0fa8f62f4918ced470a39ec981c728d57cab120f8959cd7584f1091a4"
}
```

### Sample 6: `9e74d3f91ff9317c`

| Field | Value |
|---|---|
| SHA-256 | `9e74d3f91ff9317c3c36de53ee735b43aa3a428d65a43c0bf53a89a447dd2f26` |
| Family label | `Mirai` |
| File name | `boatnet.mips` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:27` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b2565d1a6a2cd27013512b19d8af74a` |
| SHA-1 | `82e2dc1322a0abb13eec18885fce2e5118a7274a` |
| SHA-256 | `9e74d3f91ff9317c3c36de53ee735b43aa3a428d65a43c0bf53a89a447dd2f26` |
| SHA3-384 | `e041298a5cc81dd0ae519a74f6b222825b4854cc74467b3e653237b4756a9a753a42ef01c86be2bef4817fac3924e892` |
| TLSH | `T1D494A71799218AA8F1248CB213773241AD4783FB49E661D3EA6E8960BF3051F51BFFD1` |
| TELFHASH | `t1dc41b3180a7817a4a2796c4d08adff6696a334df7f161c238a51d49eeb2ef839c14c0d` |
| SSDEEP | `6144:D/odXarx8OXg3EaJK9yhHeaHtIiXSXxFjodXyQT:MPHeaNmFjUXy2` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_006_9e74d3f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e74d3f91ff9317c3c36de53ee735b43aa3a428d65a43c0bf53a89a447dd2f26"
    family = "Mirai"
    file_name = "boatnet.mips"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:27"
  condition:
    hash.sha256(0, filesize) == "9e74d3f91ff9317c3c36de53ee735b43aa3a428d65a43c0bf53a89a447dd2f26"
}
```

### Sample 7: `5bff4ccdf95c6e53`

| Field | Value |
|---|---|
| SHA-256 | `5bff4ccdf95c6e53ab23e6d81d236b05253e38c5bb352018356fd31a9039dea1` |
| Family label | `Mirai` |
| File name | `boatnet.arm7` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `679df05bad49752acf02ac1f15f46bef` |
| SHA-1 | `9b5c2d198aba5abfc627bed74b8718b992fd5da7` |
| SHA-256 | `5bff4ccdf95c6e53ab23e6d81d236b05253e38c5bb352018356fd31a9039dea1` |
| SHA3-384 | `d1c01e41a5227a34720c7ed13bf4b3d70005ff1753e93586f4d9a9b831346680983a20e53745507dd47524638b632d9c` |
| TLSH | `T19C94A813D9114991D0A44CF2227B3245B94797BB8AE732D3ED2A4EB0BF2151F46BBEC1` |
| TELFHASH | `t10821cd31577155192a61d964cceca7b2152d97072748ee33cf36c89c281a4aee93ac0f` |
| SSDEEP | `6144:EbXl0H9wUBoP0MZbPaiqS6TlNP+P44jo9Qt2w8M/9sAyS:EZ0HOVZbPaiqS6TnGtjmQnd/fL` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_007_5bff4ccd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bff4ccdf95c6e53ab23e6d81d236b05253e38c5bb352018356fd31a9039dea1"
    family = "Mirai"
    file_name = "boatnet.arm7"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:24"
  condition:
    hash.sha256(0, filesize) == "5bff4ccdf95c6e53ab23e6d81d236b05253e38c5bb352018356fd31a9039dea1"
}
```

### Sample 8: `c8153451588d38c0`

| Field | Value |
|---|---|
| SHA-256 | `c8153451588d38c0d3e40883de3db9664f03835f2934d9c5f0c0657ea42ad41c` |
| Family label | `Mirai` |
| File name | `boatnet.x86` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46ddc7a04388efc1a704e1bd6edae7aa` |
| SHA-1 | `e03919cd3abd707f81b9c8c40441f76c783f6df8` |
| SHA-256 | `c8153451588d38c0d3e40883de3db9664f03835f2934d9c5f0c0657ea42ad41c` |
| SHA3-384 | `7aa14f2567b289313d5f155d22d690a1782fc4041910620fb03e2e900d26e07acd71a8111ee1b4b2bb572af48771a501` |
| TLSH | `T1DC747557DA1684A0E424CCF2227733859C47837F88E766D3EE5A49A2FF2141B41BEEC1` |
| TELFHASH | `t1a351d6f5627a0ced5bd0a802d68f5b313d0d6bbb392036b505f35434322ee4264bac38` |
| SSDEEP | `3072:X8WWQJVl6MO1RYOtUljy7YAfjoybU8de:X8WWQJj6MO12Wk4jo0de` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_008_c8153451
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8153451588d38c0d3e40883de3db9664f03835f2934d9c5f0c0657ea42ad41c"
    family = "Mirai"
    file_name = "boatnet.x86"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:22"
  condition:
    hash.sha256(0, filesize) == "c8153451588d38c0d3e40883de3db9664f03835f2934d9c5f0c0657ea42ad41c"
}
```

### Sample 9: `44ca11f23d128fbb`

| Field | Value |
|---|---|
| SHA-256 | `44ca11f23d128fbb456b2747ada8acf6c3303ea36a087afbebbd67679eb6a1a2` |
| Family label | `Mirai` |
| File name | `boatnet.x86_64` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aa5f05772897f4a4b7e0c59dc372f909` |
| SHA-1 | `22513fafecba94ded72a5f1787bb25c0d587f23d` |
| SHA-256 | `44ca11f23d128fbb456b2747ada8acf6c3303ea36a087afbebbd67679eb6a1a2` |
| SHA3-384 | `d59ad0ba1768f12c5e29dc7a9de667d850fd375996bf74020b8ce6db03f556445495768eae23548a9a68561e84ee8109` |
| TLSH | `T1EB94A913EA1584A5D414CCF2137772559C47A37F88E632D3EE5A4AA2FF2091B42BEEC1` |
| TELFHASH | `t14651ba342e973a4821d7cb6bb30ffa6df8b101111dd2b5e29e1779d8dd42b880d9a091` |
| SSDEEP | `3072:a50pLQs3buTuqhnfLgtMdc+mk5WD1ZhuCRjU40jh78vPfD4BAzNN3:a5aLuTThf3j+pR4YD4Bav` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_009_44ca11f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44ca11f23d128fbb456b2747ada8acf6c3303ea36a087afbebbd67679eb6a1a2"
    family = "Mirai"
    file_name = "boatnet.x86_64"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:19"
  condition:
    hash.sha256(0, filesize) == "44ca11f23d128fbb456b2747ada8acf6c3303ea36a087afbebbd67679eb6a1a2"
}
```

### Sample 10: `5bb3bdb5a0e672b5`

| Field | Value |
|---|---|
| SHA-256 | `5bb3bdb5a0e672b58e5818bd49d49844acaab1e1dbe3312593dec5355b7ad1b3` |
| Family label | `Mirai` |
| File name | `boatnet.mpsl` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `474d83643de8765c69ee3dbb426d7c52` |
| SHA-1 | `a53b3a190fda636ec3d6437323cb981abfdade68` |
| SHA-256 | `5bb3bdb5a0e672b58e5818bd49d49844acaab1e1dbe3312593dec5355b7ad1b3` |
| SHA3-384 | `f9d2852fb3ed0fc1f718f883e57492583d7263f2c5aa5f9b268c65c7bf939c84bb636844eec88464139a38f56906b716` |
| TLSH | `T1FD9495139A254DA6E465CCB3127633416C8E82BB89E636E3E97A8D60FF2540F41F7DD0` |
| SSDEEP | `6144:a95niDnL6PdSyYZ8cZ8STmchtnBfIqujoS4M:o5niDnKSD8S6chRBfEj9` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_010_5bb3bdb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bb3bdb5a0e672b58e5818bd49d49844acaab1e1dbe3312593dec5355b7ad1b3"
    family = "Mirai"
    file_name = "boatnet.mpsl"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:17"
  condition:
    hash.sha256(0, filesize) == "5bb3bdb5a0e672b58e5818bd49d49844acaab1e1dbe3312593dec5355b7ad1b3"
}
```

### Sample 11: `07856d5f4e2fb78b`

| Field | Value |
|---|---|
| SHA-256 | `07856d5f4e2fb78b2ba07ae5d10b3bb07674acfb3c9577f938a4244b0d71d7ef` |
| Family label | `Mirai` |
| File name | `boatnet.arm` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b70cfec3145149df3102d0af62ea5ca2` |
| SHA-1 | `f1141f7f1066c57776241f9ad40074a6e4a01865` |
| SHA-256 | `07856d5f4e2fb78b2ba07ae5d10b3bb07674acfb3c9577f938a4244b0d71d7ef` |
| SHA3-384 | `312ef93041b6563b56f3fc8c2ff9a92cfa6c8be62400b34c6dab62f5cfe7fb690afe3014503c4b70443e205eb2ff6d32` |
| TLSH | `T1D3949513D9154991E5944CF3227B3286BD4B83BF85E732D3ED1A4AA1BF2141F42BAEC1` |
| TELFHASH | `t1a3f08b11d94d0ab8aae804bbc1f5a31f929835de371234a49afa2d8d68535d0b823c5a` |
| SSDEEP | `6144:NrY6IiTcLA6L2n2070za4VXUcINKQTjok:NrYkoy2Tza4l8pjP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_011_07856d5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07856d5f4e2fb78b2ba07ae5d10b3bb07674acfb3c9577f938a4244b0d71d7ef"
    family = "Mirai"
    file_name = "boatnet.arm"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:14"
  condition:
    hash.sha256(0, filesize) == "07856d5f4e2fb78b2ba07ae5d10b3bb07674acfb3c9577f938a4244b0d71d7ef"
}
```

### Sample 12: `71bbce08abbafdd0`

| Field | Value |
|---|---|
| SHA-256 | `71bbce08abbafdd03674a6b943ed59741c7b24d82ffe04d00de69a836425f2a8` |
| Family label | `Mirai` |
| File name | `boatnet.arm6` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d0f5f1c2c44e3ae88bc109ee95c6fd03` |
| SHA-1 | `c578ce47784b8882702a76b89289ba2f9820a59e` |
| SHA-256 | `71bbce08abbafdd03674a6b943ed59741c7b24d82ffe04d00de69a836425f2a8` |
| SHA3-384 | `41ecaddef21e4d0d6f36ba3c73fb703c55abed6cb3e63e5283a11461f81359b498b6a0de89981a9a78cd227b92e25fcb` |
| TLSH | `T161948613D9114991E0A44CF2362B3245B94797BFC4EB32D3ED264AA1FF2582F06BADC1` |
| TELFHASH | `t156f05c32eaa92d7873e08151eaf6a3127d74e4fa682334204df3ce6719479c13055917` |
| SSDEEP | `6144:GhjU0H9wUBoP0m0LX+6M4OabhEZua/2ojoXc:Gu0HyZqX+6ROa16uarjMc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_71bbce08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71bbce08abbafdd03674a6b943ed59741c7b24d82ffe04d00de69a836425f2a8"
    family = "Mirai"
    file_name = "boatnet.arm6"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:11"
  condition:
    hash.sha256(0, filesize) == "71bbce08abbafdd03674a6b943ed59741c7b24d82ffe04d00de69a836425f2a8"
}
```

### Sample 13: `c5156dfe72d5fe7e`

| Field | Value |
|---|---|
| SHA-256 | `c5156dfe72d5fe7e477c34d5bc405f18d1dd6619feb29a3e09b66221eeef7770` |
| Family label | `Mirai` |
| File name | `boatnet.sh4` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74670da3093aa3d6e4d6feb8bc305d9f` |
| SHA-1 | `791553ff33718ccde413ce613e6a550566b51fc7` |
| SHA-256 | `c5156dfe72d5fe7e477c34d5bc405f18d1dd6619feb29a3e09b66221eeef7770` |
| SHA3-384 | `a028c5743a709aca3eb34e9a0d270105f04fe59d947bafb3c681ac86f5b6ec15c1cb99dfda14586d87edd8300171a1aa` |
| TLSH | `T116746613C9254894E1148CF2226772655A47C3BB88E72AF3ED5649A1FF2381F61BEFC1` |
| SSDEEP | `3072:9pZDxddM1ZLMgiAZlRcpXN9cLhWuYNl8+joCdfmA:9ptdYOAZlRIqsuABjouf1` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_013_c5156dfe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5156dfe72d5fe7e477c34d5bc405f18d1dd6619feb29a3e09b66221eeef7770"
    family = "Mirai"
    file_name = "boatnet.sh4"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:09"
  condition:
    hash.sha256(0, filesize) == "c5156dfe72d5fe7e477c34d5bc405f18d1dd6619feb29a3e09b66221eeef7770"
}
```

### Sample 14: `315beb37cf11bbdf`

| Field | Value |
|---|---|
| SHA-256 | `315beb37cf11bbdf47fbe8984df813594b081cc2d5535ba7151f8a90806bd742` |
| Family label | `Mirai` |
| File name | `boatnet.m68k` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a6d7ce472d8a968cd9225d7a6efbe11` |
| SHA-1 | `9cf6b6482eccc7b758751b9a7d30e8d4a72bf034` |
| SHA-256 | `315beb37cf11bbdf47fbe8984df813594b081cc2d5535ba7151f8a90806bd742` |
| SHA3-384 | `5005ba843169b7877606c26cc37ad12f5df74329b4197b6327a37fded49eebad98d416cdb16b577d3331ddd232689fdb` |
| TLSH | `T17584A653D91188A5F4255CB312273242B846D7BB48E726E3EE6B1962FF3141F41BBEC2` |
| SSDEEP | `3072:6oPpTlafjsbjLFf8j9xN7ENH7YXc6b4kVKjbiyLj+wayfJIyf3D8Mzg4TWD:bPpMm0j9xNEeM6b4BLj4yfzf7Ls` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_014_315beb37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "315beb37cf11bbdf47fbe8984df813594b081cc2d5535ba7151f8a90806bd742"
    family = "Mirai"
    file_name = "boatnet.m68k"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:06"
  condition:
    hash.sha256(0, filesize) == "315beb37cf11bbdf47fbe8984df813594b081cc2d5535ba7151f8a90806bd742"
}
```

### Sample 15: `5e4d4b7c71fe0299`

| Field | Value |
|---|---|
| SHA-256 | `5e4d4b7c71fe02998303d48e7b4ec97d92213352e8c2878f88a06172a43de3af` |
| Family label | `Mirai` |
| File name | `boatnet.arm5` |
| File type | `elf` |
| First seen | `2026-12-23 05:57:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6b1d2bf30de23710c9ceaed02e3a5569` |
| SHA-1 | `ffc0ecfde9cd3ea91f9b1bc6be4f39291a6a970f` |
| SHA-256 | `5e4d4b7c71fe02998303d48e7b4ec97d92213352e8c2878f88a06172a43de3af` |
| SHA3-384 | `487091b6bd91fe110eb2346753b3780fc1cc933eb7e4de341a6a3dc8c77b261e624232e6be2af9533f0c319928c315a6` |
| TLSH | `T137646617D9154895E4A44CE322773246AC4B83BF89E732E3ED5A49A1FF2141F42BEEC1` |
| TELFHASH | `t124f0c084be374e1599e26574dcbd4760e802622291a25b20cf52cad0883e058d30cd1e` |
| SSDEEP | `1536:OcV0MMzs87mW9nbxo/zYzT2UCt9sqoRsQoQrOBEbjHejTstmGbLcZNHU:OcV0MOs87do/zY2t9LcsTQ6BEH+joC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_5e4d4b7c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e4d4b7c71fe02998303d48e7b4ec97d92213352e8c2878f88a06172a43de3af"
    family = "Mirai"
    file_name = "boatnet.arm5"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:04"
  condition:
    hash.sha256(0, filesize) == "5e4d4b7c71fe02998303d48e7b4ec97d92213352e8c2878f88a06172a43de3af"
}
```

### Sample 16: `a018b131145ea9be`

| Field | Value |
|---|---|
| SHA-256 | `a018b131145ea9bee9c3ed7055909c8fa7ea1f0691f4594cb46aa47aff5969cc` |
| Family label | `WARDENStealer` |
| File name | `MpClient.dll` |
| File type | `exe` |
| First seen | `2026-12-23 05:42:20` |
| Reporter | `ghozt` |
| Tags | `dll, exe, sideloading, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8e9523463f8ef2cdc4e34abb43ac1165` |
| SHA-1 | `2011567340908c4522009630614bd872863644ee` |
| SHA-256 | `a018b131145ea9bee9c3ed7055909c8fa7ea1f0691f4594cb46aa47aff5969cc` |
| SHA3-384 | `2811f7f507cebae64db9d522bcc24e4980d7ebda06e1ff2397133ab8450739c5ee97f9fbc34b6f98142b6b14c53f040f` |
| IMPHASH | `05aeb59f417c124a6a4ce34828d40d5a` |
| TLSH | `T1B5F4125BB6ED44A7C034863C84478A77E762BC158760EAFF13941BA90E73BD4863DB21` |
| SSDEEP | `12288:bhHl23HeuTNDrAEhOZ4u0QKLaQdTk0EQPWfCFLyBtolgBZ4kd5d0xs/5QXlEQY61:1GOAOulZdTLBPWfCTgAkJ/8VY1mKCj` |

#### Technical Assessment

- The sample is tracked as `WARDENStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WARDENStealer_016_a018b131
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a018b131145ea9bee9c3ed7055909c8fa7ea1f0691f4594cb46aa47aff5969cc"
    family = "WARDENStealer"
    file_name = "MpClient.dll"
    file_type = "exe"
    first_seen = "2026-12-23 05:42:20"
  condition:
    hash.sha256(0, filesize) == "a018b131145ea9bee9c3ed7055909c8fa7ea1f0691f4594cb46aa47aff5969cc"
}
```

### Sample 17: `2bf452e908e15937`

| Field | Value |
|---|---|
| SHA-256 | `2bf452e908e159375e86beac7217cc9f3c4ebe31b56ddef74c6f4ed3582255d0` |
| Family label | `unknown` |
| File name | `macho_2bf452e908e1.bin` |
| File type | `macho` |
| First seen | `2026-12-23 05:41:39` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48f1d34075893eff97043c204fa14bd7` |
| SHA-1 | `b27ca3b3aea9bd60f1c35f2937eb91048b4fbfc8` |
| SHA-256 | `2bf452e908e159375e86beac7217cc9f3c4ebe31b56ddef74c6f4ed3582255d0` |
| SHA3-384 | `0369cf04548703564eaf1936fdcf0b59d01c4bb81d8ed8a7d24d723f77108423e6ea27a689234eb901dbe78e9233f426` |
| TLSH | `T144161200CF6B9116C8944073EDCA8B114A7532E1CE88D9D55346A696DF3A3E3B3DA1FB` |
| SSDEEP | `49152:bu59hBpa/dbZmoeNMt3T5v584hpla24E1oi+KpIjVI8QyHAWC9u7FECL1A6FhS2/:bqXpaWGK` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_2bf452e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bf452e908e159375e86beac7217cc9f3c4ebe31b56ddef74c6f4ed3582255d0"
    family = "unknown"
    file_name = "macho_2bf452e908e1.bin"
    file_type = "macho"
    first_seen = "2026-12-23 05:41:39"
  condition:
    hash.sha256(0, filesize) == "2bf452e908e159375e86beac7217cc9f3c4ebe31b56ddef74c6f4ed3582255d0"
}
```

### Sample 18: `3a88d307c5a6c999`

| Field | Value |
|---|---|
| SHA-256 | `3a88d307c5a6c9999c01387098b77f9224458e75bd1dddf02b939e72df8b3b72` |
| Family label | `unknown` |
| File name | `md5001000050696.tmp` |
| File type | `exe` |
| First seen | `2026-12-23 05:30:47` |
| Reporter | `ni_fi_70` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `260ffd98763e89eb1b89bc8da798315f` |
| SHA-1 | `6c2dddf55f9cca2374937f1cd2074e1bac88dc85` |
| SHA-256 | `3a88d307c5a6c9999c01387098b77f9224458e75bd1dddf02b939e72df8b3b72` |
| SHA3-384 | `d2504136543044fd8507cd5a30f5e83863922f1a859a98dc228bbe7a778fd86f6e0d9274dc7cb46fd8c638579ad0f31b` |
| IMPHASH | `cbe375a2d5629c84e908133112335724` |
| TLSH | `T15FA25B03EBF155BDC075C379861B5932EABE7C481631728B6BD15B133EA5B10A2B8372` |
| SSDEEP | `384:sy1JEJi9QeRJ7EkmvBvxeV3oJ+aPXNis4AQGYWW0W:dT2uyBwVJgXNBQj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_3a88d307
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a88d307c5a6c9999c01387098b77f9224458e75bd1dddf02b939e72df8b3b72"
    family = "unknown"
    file_name = "md5001000050696.tmp"
    file_type = "exe"
    first_seen = "2026-12-23 05:30:47"
  condition:
    hash.sha256(0, filesize) == "3a88d307c5a6c9999c01387098b77f9224458e75bd1dddf02b939e72df8b3b72"
}
```

### Sample 19: `98e02b0ed5b9c6cd`

| Field | Value |
|---|---|
| SHA-256 | `98e02b0ed5b9c6cd7c96a833019d7ed6770f17d1b1c4073b162102bdddd52555` |
| Family label | `unknown` |
| File name | `stage1_98e02b0ed5b9.zsh` |
| File type | `zsh` |
| First seen | `2026-12-23 05:29:28` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, macOS, stage1, zsh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `72ebcd363ffeae48356bea6ec38c1a98` |
| SHA-1 | `dcc6c23097133a2245c803a33825cf301ef66d01` |
| SHA-256 | `98e02b0ed5b9c6cd7c96a833019d7ed6770f17d1b1c4073b162102bdddd52555` |
| SHA3-384 | `06a65be420bd0383a30324b0d7b2fc76359bfdb28b7c39e3c4e5948ffa65b370232ad53d13ca97bce8b80b85ddc6b538` |
| TLSH | `T1B2613A4ADC7884B3C5B50125BB6AF0944FCE3AD816F8B4A4F07156C806EDFC96848119` |
| SSDEEP | `96:U7bdR9786FhzgVhmk8OITyQl9BeJDE+SDCmOWXkveaj:U7hj786DzgVSeE9BexSCmU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `zsh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_98e02b0e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98e02b0ed5b9c6cd7c96a833019d7ed6770f17d1b1c4073b162102bdddd52555"
    family = "unknown"
    file_name = "stage1_98e02b0ed5b9.zsh"
    file_type = "zsh"
    first_seen = "2026-12-23 05:29:28"
  condition:
    hash.sha256(0, filesize) == "98e02b0ed5b9c6cd7c96a833019d7ed6770f17d1b1c4073b162102bdddd52555"
}
```

### Sample 20: `495a6cd4e425c34a`

| Field | Value |
|---|---|
| SHA-256 | `495a6cd4e425c34a3286f50e3d06246cd5f5fe6ec81be1085aebf7ee5a4a4f2c` |
| Family label | `unknown` |
| File name | `fuck_niggers_29.hta` |
| File type | `hta` |
| First seen | `2026-12-23 05:15:04` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54dc2281d2c4513e4c85e29578af9158` |
| SHA-1 | `e71e71197f699cbc905fb4b56ad28c4667ae0a42` |
| SHA-256 | `495a6cd4e425c34a3286f50e3d06246cd5f5fe6ec81be1085aebf7ee5a4a4f2c` |
| SHA3-384 | `0d18523b124de5a2a25a706fcd4d678fb9f37eb34b7583436b3bfe375d37fb11f4fd2580a6d4af97f3ab483649c27d44` |
| TLSH | `T14142198CA99571B0E24353DD77AF691B126454E3240CCC40F58DADB47F1A2CC8657F65` |
| SSDEEP | `192:sHRNsGeTHQpD+da6+888+UV7tDoj/pxzACGqA+5xjjGKjxBMHh:sHN+/DV7k/3ACGqA+3jHxBMHh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_495a6cd4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "495a6cd4e425c34a3286f50e3d06246cd5f5fe6ec81be1085aebf7ee5a4a4f2c"
    family = "unknown"
    file_name = "fuck_niggers_29.hta"
    file_type = "hta"
    first_seen = "2026-12-23 05:15:04"
  condition:
    hash.sha256(0, filesize) == "495a6cd4e425c34a3286f50e3d06246cd5f5fe6ec81be1085aebf7ee5a4a4f2c"
}
```

### Sample 21: `b0f613fc8bbc2d28`

| Field | Value |
|---|---|
| SHA-256 | `b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d` |
| Family label | `unknown` |
| File name | `b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d` |
| File type | `gz` |
| First seen | `2026-12-23 05:05:46` |
| Reporter | `chka` |
| Tags | `archive, gz, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8fc906fe206ddeb9948577fcf54fb415` |
| SHA-1 | `5c5e17892b992c95b84bafeff7e23a614d743c93` |
| SHA-256 | `b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d` |
| SHA3-384 | `5b59861088c439b00650c84f7810a13395dc8a483f6020b35394df4db735bac896d5f71e982b838852d897e65e2dc246` |
| TLSH | `T1DA6833D88C829937E0B81420F5EE1B967DD946F7D76A900B88310F5CEEC937DCA6B611` |
| SSDEEP | `3145728:FGuX9tau8s2hjjIFzZ25AjDGXacREU5Zr+thhhZS/:FGBu8s2h4wa7UEi` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_b0f613fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d"
    family = "unknown"
    file_name = "b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d"
    file_type = "gz"
    first_seen = "2026-12-23 05:05:46"
  condition:
    hash.sha256(0, filesize) == "b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d"
}
```

### Sample 22: `ef6c5a51d07b6e6b`

| Field | Value |
|---|---|
| SHA-256 | `ef6c5a51d07b6e6bfe33a26be209ebe6a43ba8f4e087bbb5a53ee91051615284` |
| Family label | `unknown` |
| File name | `mips` |
| File type | `elf` |
| First seen | `2026-12-23 04:56:03` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c57ac8cceef19d9dce8cbc0bc6b1f84b` |
| SHA-1 | `0169c783ab4326306cdb4dcd7195ec5ec6f9854a` |
| SHA-256 | `ef6c5a51d07b6e6bfe33a26be209ebe6a43ba8f4e087bbb5a53ee91051615284` |
| SHA3-384 | `5adf9bc4d5734da246874135191055f73973da1e07dfca0b671d6184f63db3484262ef38dc938c6d4997fabe2cca25fd` |
| TLSH | `T17B345D43B7118F62C21DA2710AF389119FEB1A930BE289959779D6067B2175C3C3FFA4` |
| SSDEEP | `3072:ehDQ6hOYpm7nLC2pfS0kcaW/d6nd5t5sQ8FnBd3EdO7YbWF9+CIEiUJdBV8hnprG:QDQ6hOIqi+d6x54vSOkWfZfP85RdD+p` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_ef6c5a51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef6c5a51d07b6e6bfe33a26be209ebe6a43ba8f4e087bbb5a53ee91051615284"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-23 04:56:03"
  condition:
    hash.sha256(0, filesize) == "ef6c5a51d07b6e6bfe33a26be209ebe6a43ba8f4e087bbb5a53ee91051615284"
}
```

### Sample 23: `b94b195f5c0e9290`

| Field | Value |
|---|---|
| SHA-256 | `b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd` |
| Family label | `unknown` |
| File name | `b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd` |
| File type | `elf` |
| First seen | `2026-12-23 04:27:06` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a15c47f23dab77547c20050d8e504990` |
| SHA-1 | `4b3cc209ce8762482b41b2f4c1fcf7be51b67614` |
| SHA-256 | `b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd` |
| SHA3-384 | `559a9ec5503cd17afd87dfc67a5a24c679355c76557a445e97be752884d7f691b5b842195354926c95927f8b5ed39a8d` |
| TLSH | `T1F6065C4BE5E390BCC16FC4344B9BC563AA7074A402347A3B3784AA351AB3E64676DF71` |
| TELFHASH | `t1a451660a993d4be6d5a22c24ec252bd34117c6295352d705ff62cec06d2f446f614d8e` |
| SSDEEP | `98304:zCWbRgH+GRukEI7r+68kxJ52aK/ELgFQRCbUPnKg98vL0:AYYKg9T` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_b94b195f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd"
    family = "unknown"
    file_name = "b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd"
    file_type = "elf"
    first_seen = "2026-12-23 04:27:06"
  condition:
    hash.sha256(0, filesize) == "b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd"
}
```

### Sample 24: `b81764a312c50c87`

| Field | Value |
|---|---|
| SHA-256 | `b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f` |
| Family label | `CoinMiner` |
| File name | `b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f` |
| File type | `exe` |
| First seen | `2026-12-23 04:27:02` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `adae960722e1b1370fbef9718ebfffe8` |
| SHA-1 | `f8b92c78a68166eb7bffa76b8c92a622d3bac5c5` |
| SHA-256 | `b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f` |
| SHA3-384 | `7d47728a43c2f463c453e7259f1936dd4e360cf1c547db80a4f9c21106eaa315ac8e63daf5e456c60c8a8cbc6473bbde` |
| IMPHASH | `795868b1885fe6be8e87a20690984c08` |
| TLSH | `T185F54C5BE5A380ECC12FD1354757EA73EA71B81902347E6B16A4DB312F22E505B2EF18` |
| SSDEEP | `98304:ozY9ZHMJZpd/oGPyFzgfktw6a7cB2lFYVs4Cmi0:OwawBmj` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_024_b81764a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f"
    family = "CoinMiner"
    file_name = "b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f"
    file_type = "exe"
    first_seen = "2026-12-23 04:27:02"
  condition:
    hash.sha256(0, filesize) == "b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f"
}
```

### Sample 25: `f5aedaef22db7f47`

| Field | Value |
|---|---|
| SHA-256 | `f5aedaef22db7f4737dab0773feafc63469bdaf2115c3c67eda6cc006eb41230` |
| Family label | `unknown` |
| File name | `7-Eleven.apk` |
| File type | `apk` |
| First seen | `2026-12-23 04:26:43` |
| Reporter | `masaomi346` |
| Tags | `apk` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b7f9ab5fd61e20d5b142496977d28089` |
| SHA-1 | `0b210425dc547408791b1474d80690d2dc32836d` |
| SHA-256 | `f5aedaef22db7f4737dab0773feafc63469bdaf2115c3c67eda6cc006eb41230` |
| SHA3-384 | `7b911347273f5f2f6f3c1d15ccf1cd3702556ae0c0c229b4ed723c39534cf07d73ba8eb84407c4f31a9e882f2029e8a1` |
| TLSH | `T1E5672357FF84A97AF4F283324835A721E9478C358B53928B9950323C68B36D51F89ECD` |
| SSDEEP | `393216:f68KwdtR5lJ3f86K1YhjBFwDui3FcNRhY3w5uDy4hQveCRTMeLHlN1AXEwQ90B6q:f/KwRPJE314FDorG4G2C6eLFN10Q8z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `apk`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_f5aedaef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5aedaef22db7f4737dab0773feafc63469bdaf2115c3c67eda6cc006eb41230"
    family = "unknown"
    file_name = "7-Eleven.apk"
    file_type = "apk"
    first_seen = "2026-12-23 04:26:43"
  condition:
    hash.sha256(0, filesize) == "f5aedaef22db7f4737dab0773feafc63469bdaf2115c3c67eda6cc006eb41230"
}
```

### Sample 26: `a958157f567d3ae6`

| Field | Value |
|---|---|
| SHA-256 | `a958157f567d3ae6b41475dd3778334720ef477d48d0f390eda488eec0789ec5` |
| Family label | `njrat` |
| File name | `01cdf9fbc0f0af9e73a93241b6b9d4ca.exe` |
| File type | `exe` |
| First seen | `2026-12-23 04:05:08` |
| Reporter | `abuse_ch` |
| Tags | `exe, njrat, RAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `01cdf9fbc0f0af9e73a93241b6b9d4ca` |
| SHA-1 | `1808fe2d2ed9fd4e7bc47333048ee3db65b74b24` |
| SHA-256 | `a958157f567d3ae6b41475dd3778334720ef477d48d0f390eda488eec0789ec5` |
| SHA3-384 | `50a6dd8110a1774bcf0466968d46f083a1aa417e69f64d6dfbcdd9deb974adc91b1a97d1fcb0d265afacd65cf10591e3` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T16FA2084E77548618C3AD1AB809B3232487B1F68B8D41DF4B0CDA50DE6F236D0A556EFD` |
| SSDEEP | `384:/W6pUSl8WEXMpW8gjm6BIXfJhcBdrmHMaOWQ+dcs//34LAZSTH3O:O6pUq8WEXoW8gjm6gxiBdCMWQuHqNO` |

#### Technical Assessment

- The sample is tracked as `njrat` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_njrat_026_a958157f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a958157f567d3ae6b41475dd3778334720ef477d48d0f390eda488eec0789ec5"
    family = "njrat"
    file_name = "01cdf9fbc0f0af9e73a93241b6b9d4ca.exe"
    file_type = "exe"
    first_seen = "2026-12-23 04:05:08"
  condition:
    hash.sha256(0, filesize) == "a958157f567d3ae6b41475dd3778334720ef477d48d0f390eda488eec0789ec5"
}
```

### Sample 27: `94811220cec04fd9`

| Field | Value |
|---|---|
| SHA-256 | `94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151` |
| Family label | `unknown` |
| File name | `94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151` |
| File type | `elf` |
| First seen | `2026-12-23 04:03:29` |
| Reporter | `anonymous` |
| Tags | `ARM, cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `45faa25d5a2f436f6817c1dfb19a3797` |
| SHA-1 | `b891eadce44e2234e730b9e35d3fc547a458f36f` |
| SHA-256 | `94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151` |
| SHA3-384 | `f2dfeaa80cc4b223f3677f881063a5b7051d9a5975aebde077786e93f13a20f342e12b9b2126fdd3f59de77a30f73f56` |
| TLSH | `T1110154A5D3D0A979C4F490BE58170316B36D8F80F1C2731347487655FD24DBC6C1B459` |
| SSDEEP | `12:BAL/4QvktdlzvOGC4aHkmrXnruY4nrzTrPQs0fx0CZvekCH:uTcRKGpa7Urz/ISqjS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_027_94811220
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151"
    family = "unknown"
    file_name = "94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151"
    file_type = "elf"
    first_seen = "2026-12-23 04:03:29"
  condition:
    hash.sha256(0, filesize) == "94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151"
}
```

### Sample 28: `d522bd93b4e5bbec`

| Field | Value |
|---|---|
| SHA-256 | `d522bd93b4e5bbecbedde2a5f36cad96c9dc90167d8b6be2a3ebe0dedde51b80` |
| Family label | `unknown` |
| File name | `macho_d522bd93b4e5.bin` |
| File type | `macho` |
| First seen | `2026-12-23 03:56:21` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b9bf5d7f90bd88b522a45ae48dfd1f48` |
| SHA-1 | `db8e9663ccda46a72ab37e02687186ca4820a209` |
| SHA-256 | `d522bd93b4e5bbecbedde2a5f36cad96c9dc90167d8b6be2a3ebe0dedde51b80` |
| SHA3-384 | `709ae0cb8b3c2d90a2a8e4793ea706c195e7f7db3128e3cd4b51b14c75aabc72d2fb4fd63d8cb8945b4acfc4bf87b9d4` |
| TLSH | `T1921612208E1FA1A6D9511033BDCD4F4D0AB019B0CE4DE9DA5790A257EE3B6E3E35217B` |
| SSDEEP | `49152:l3NgN3/p+mOLtrMrQ74lyMZ+TcupklV5ZQyULDdEtENaz4:l3uuP` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_028_d522bd93
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d522bd93b4e5bbecbedde2a5f36cad96c9dc90167d8b6be2a3ebe0dedde51b80"
    family = "unknown"
    file_name = "macho_d522bd93b4e5.bin"
    file_type = "macho"
    first_seen = "2026-12-23 03:56:21"
  condition:
    hash.sha256(0, filesize) == "d522bd93b4e5bbecbedde2a5f36cad96c9dc90167d8b6be2a3ebe0dedde51b80"
}
```

### Sample 29: `658afc31a20c4aae`

| Field | Value |
|---|---|
| SHA-256 | `658afc31a20c4aae8423e1298c8bfdcf3112d2c1d4fd0725ad9c0728edb59ae7` |
| Family label | `unknown` |
| File name | `macho_658afc31a20c.bin` |
| File type | `macho` |
| First seen | `2026-12-23 03:54:59` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9de0f30834c01fa41363ac362d51921b` |
| SHA-1 | `7a9f693b7abf8531a0f55f1764732c9e63b738b2` |
| SHA-256 | `658afc31a20c4aae8423e1298c8bfdcf3112d2c1d4fd0725ad9c0728edb59ae7` |
| SHA3-384 | `81f287b8b35e063c426556e81de990890b0e862d9959065853bf93e2b0019c2dbd850c5f9a1517ded8813e7417abb3dd` |
| TLSH | `T1E32612408BAB5097D99A5033ACCB8B15497535D0CE88DEE423526296CF37393F2A74FB` |
| SSDEEP | `49152:NMp3z3M1hllhq4ejYljzc2lOuK87k6kIOlIt5AcUaQ0RZ3en1nblSkQ76RjzamlN:NULxIOlluQ0K` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_029_658afc31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "658afc31a20c4aae8423e1298c8bfdcf3112d2c1d4fd0725ad9c0728edb59ae7"
    family = "unknown"
    file_name = "macho_658afc31a20c.bin"
    file_type = "macho"
    first_seen = "2026-12-23 03:54:59"
  condition:
    hash.sha256(0, filesize) == "658afc31a20c4aae8423e1298c8bfdcf3112d2c1d4fd0725ad9c0728edb59ae7"
}
```

### Sample 30: `eb7ce3e1f68bf179`

| Field | Value |
|---|---|
| SHA-256 | `eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7` |
| Family label | `WannaCry` |
| File name | `eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7` |
| File type | `dll` |
| First seen | `2026-12-23 03:48:05` |
| Reporter | `zam89` |
| Tags | `dll, honeypot, trojan.wannawannacry, WannaCry` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d3f8757e86037f6240d3c21a7a8ee425` |
| SHA-1 | `08d0d1f0af431e9c7d1c66c2da4383de9f85d2c8` |
| SHA-256 | `eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7` |
| SHA3-384 | `4eea0254dcbaeb83b063d31c30f288bef1ed1d35f635db2b8b57c859011d42f2f7dfd5bf0e5f0d933f39f88551fc2407` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T161362378772CA1FCE116157094238539AA773CA6627D970FCB948B520E037A5BFB4F0A` |
| SSDEEP | `24576:SbLgddQhfdmMSirYbcMNgef0JLJMfcH9PO6LLuYAMEcp:SnAQqMSPbcBV1JM0H9PAMEc` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_030_eb7ce3e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7"
    family = "WannaCry"
    file_name = "eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7"
    file_type = "dll"
    first_seen = "2026-12-23 03:48:05"
  condition:
    hash.sha256(0, filesize) == "eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7"
}
```

### Sample 31: `f1eaca9652cc9707`

| Field | Value |
|---|---|
| SHA-256 | `f1eaca9652cc9707113245eadd675aae105b27ae4e04c2df16dc8e47815c3c6e` |
| Family label | `CoinMiner` |
| File name | `91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52` |
| File type | `exe` |
| First seen | `2026-12-23 03:27:17` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3426518800e1ef83da087431195532c` |
| SHA-1 | `49eef732514e0409d3f91cd513565523286b0838` |
| SHA-256 | `f1eaca9652cc9707113245eadd675aae105b27ae4e04c2df16dc8e47815c3c6e` |
| SHA3-384 | `766b74ff7e744f1773346aec523787bf12815e7ca799012f0a363645b7e06441a8a542e1390916b2e5a8caa23775ca7d` |
| IMPHASH | `090b23a3b033c1a0006f1270d111ad6f` |
| TLSH | `T12F866C17F19350ECC56BD170871BA773F671F8690234BE6B2664DB312E12E905B2EB28` |
| SSDEEP | `98304:HLT6wK6stlxOHwqcXa3Iy3vXMUYv4lMUlSKptSa/2a0uYAXqyS+OwRSo74cJmHAv:vfuRuu+XJmhsA2G2yN2` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_031_f1eaca96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1eaca9652cc9707113245eadd675aae105b27ae4e04c2df16dc8e47815c3c6e"
    family = "CoinMiner"
    file_name = "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
    file_type = "exe"
    first_seen = "2026-12-23 03:27:17"
  condition:
    hash.sha256(0, filesize) == "f1eaca9652cc9707113245eadd675aae105b27ae4e04c2df16dc8e47815c3c6e"
}
```

### Sample 32: `91f5a1cbccb2e094`

| Field | Value |
|---|---|
| SHA-256 | `91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52` |
| Family label | `CoinMiner` |
| File name | `91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52` |
| File type | `exe` |
| First seen | `2026-12-23 03:26:53` |
| Reporter | `singulariti` |
| Tags | `CoinMiner, exe, upx, xmrig` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f813ff14687d3c1149abea24d3ebb907` |
| SHA-1 | `b5fd0ddc89c9a5e108ae9e609be13dd4d28498e2` |
| SHA-256 | `91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52` |
| SHA3-384 | `358a2a31d13caa60c92907a801bdecd88ce8e17bb8f2c18a73b299cbb5e3dbf9731fb0efb1a13ff9100d66600333a407` |
| IMPHASH | `8591292e0f274357f3fd24d7fa5756bb` |
| TLSH | `T1E4E53371C0CE66F2C70C2B7C3C0AA0E4AC8E144167FAA9399FFD63F669749F5585A106` |
| SSDEEP | `49152:HLcbH/9gQKfznhWDFRVUD4BAL2bZKvKLznnHXbqqyMD+j7jhEnmJdnfQ:Hgbi19kFLeL1vQbbxAWnSnf` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_032_91f5a1cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
    family = "CoinMiner"
    file_name = "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
    file_type = "exe"
    first_seen = "2026-12-23 03:26:53"
  condition:
    hash.sha256(0, filesize) == "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
}
```

### Sample 33: `98e45a94a02ee688`

| Field | Value |
|---|---|
| SHA-256 | `98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543` |
| Family label | `Mirai` |
| File name | `98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543` |
| File type | `elf` |
| First seen | `2026-12-23 03:26:48` |
| Reporter | `singulariti` |
| Tags | `elf, mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83b864f06e7ac793c3f616551a4e7cea` |
| SHA-1 | `59c1a167c4e6316aa6620c9a8057cf4d6b67668b` |
| SHA-256 | `98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543` |
| SHA3-384 | `3da0a3741b13ecef0262e29413175ace1ff49b640866f563a91bae9273fbb26614ab19bbab3b589350914872291a1e31` |
| TLSH | `T124257D2AB2B2F17CD00BC03457DBCAA24535F47525322D7B27C4DA353EA6CE12369B66` |
| TELFHASH | `t1d1d19bb04afa39b0e6dbd901b322f0b558b214e522e539f056367d94dfc4f801ca6c2b` |
| SSDEEP | `24576:HdzIrNghz4fZWvgE9Z1bBjkzL+7YC1DhH:HKrNguMgE9ZZBjkRs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_033_98e45a94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543"
    family = "Mirai"
    file_name = "98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543"
    file_type = "elf"
    first_seen = "2026-12-23 03:26:48"
  condition:
    hash.sha256(0, filesize) == "98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543"
}
```

### Sample 34: `f4b0ca0cba93d75e`

| Field | Value |
|---|---|
| SHA-256 | `f4b0ca0cba93d75e65aeb64668cb3fb1a6ee875d05abcc6e6917d7979168f85a` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-23 03:14:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0edc2c4b98daa5dbb1b62c986ff28b2b` |
| SHA-1 | `be71f9e7b7dab0024c6d576b8975f84864fa766a` |
| SHA-256 | `f4b0ca0cba93d75e65aeb64668cb3fb1a6ee875d05abcc6e6917d7979168f85a` |
| SHA3-384 | `644756c42ac8156a1a5a5e34beec5dee8a1bcaa48e983a6a41403f300d674e9ac910553fc7bb9579c69010738dc5c5cd` |
| TLSH | `T190556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSQ:SDjxB4m5n8XlaPWi+d+a4TjxQP46` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_034_f4b0ca0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f4b0ca0cba93d75e65aeb64668cb3fb1a6ee875d05abcc6e6917d7979168f85a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 03:14:03"
  condition:
    hash.sha256(0, filesize) == "f4b0ca0cba93d75e65aeb64668cb3fb1a6ee875d05abcc6e6917d7979168f85a"
}
```

### Sample 35: `527d4e14d4693e14`

| Field | Value |
|---|---|
| SHA-256 | `527d4e14d4693e141bb9434b7ba8240d109f69b4533fb7e140d90669cbb9ed55` |
| Family label | `RemusStealer` |
| File name | `Setup.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:13:51` |
| Reporter | `josie` |
| Tags | `exe, RemusStealer, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df8caf9ce64ff969948f07b297f04e6e` |
| SHA-1 | `ab3b4f0448f38b8770df527f1e4bb537463c561c` |
| SHA-256 | `527d4e14d4693e141bb9434b7ba8240d109f69b4533fb7e140d90669cbb9ed55` |
| SHA3-384 | `c7f20f8701324a3261703761a45ab6b316f6252f7b5b52795e984d976f27ceee377098125d3b1c717ab39b83ab7db143` |
| IMPHASH | `4f2f006e2ecf7172ad368f8289dc96c1` |
| TLSH | `T136B65A073A9191B6D4DAFB39D4624565A670BC2CC33133EB2F51AAB02F357C2BA75B04` |
| SSDEEP | `24576:6Qaz6sjOS6PLZiJdhY8ukbIMnqY+Y2uGLiqRouUyV3v6G:wOsaVPYLy8uk5nnKtf` |

#### Technical Assessment

- The sample is tracked as `RemusStealer` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_RemusStealer_035_527d4e14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "527d4e14d4693e141bb9434b7ba8240d109f69b4533fb7e140d90669cbb9ed55"
    family = "RemusStealer"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:13:51"
  condition:
    hash.sha256(0, filesize) == "527d4e14d4693e141bb9434b7ba8240d109f69b4533fb7e140d90669cbb9ed55"
}
```

### Sample 36: `316be10e1150a624`

| Field | Value |
|---|---|
| SHA-256 | `316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a` |
| Family label | `unknown` |
| File name | `316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a.bin` |
| File type | `macho` |
| First seen | `2026-12-23 03:06:30` |
| Reporter | `Tuxxin` |
| Tags | `macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4c4fd2af18e2f5bd1bcfefd0736c21f8` |
| SHA-1 | `c7bf456869ca0c925d1aa3607f4751d389013db0` |
| SHA-256 | `316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a` |
| SHA3-384 | `c4734e215dcf207603444480f27ecc13e32e048c663c2561bb88ebd61ee762ce62077a4fec8387739193e8c4d739625f` |
| TLSH | `T1D9969E16F76C502AC3D692BD8E6ECB2CB211F53C493067EB3290EB9D1DE66105F26D84` |
| SSDEEP | `98304:lBdepFMvVMD0NI00y3xM7TY+MFmAR2sEDK7Yv5eJ65Uc4uaUvG2TUMyOtNAmwJ8L:lBk0Bh4CH3M9OiEigUv` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_316be10e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a"
    family = "unknown"
    file_name = "316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a.bin"
    file_type = "macho"
    first_seen = "2026-12-23 03:06:30"
  condition:
    hash.sha256(0, filesize) == "316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a"
}
```

### Sample 37: `6b092418151ebe29`

| Field | Value |
|---|---|
| SHA-256 | `6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9` |
| Family label | `unknown` |
| File name | `6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:04:07` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7d0f8ed27af4285d0250aa33a4b48381` |
| SHA-1 | `f2459e7fad8b0d1557d34ebd542e5a5d3b108452` |
| SHA-256 | `6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9` |
| SHA3-384 | `42078c5fd733b4f7268fd01c06d72d8135b6afe418979153a7685cc2e64ddb00dbad1b1b4db2d17dfbb2d710825ef6aa` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T1E5E123B363361DF3E23917BE8143978A61FD773402A20A480E2814061092D157CB4FD3` |
| SSDEEP | `24:ev1GSkiiljEowSYUIBs7Myt8XZh9h9ClfA9FA50yq8PM1Aup+:qkfj2NxWwy6XZh9hMlQA5T9PMqb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_6b092418
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9"
    family = "unknown"
    file_name = "6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:04:07"
  condition:
    hash.sha256(0, filesize) == "6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9"
}
```

### Sample 38: `d812284a73bf4c6d`

| Field | Value |
|---|---|
| SHA-256 | `d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e` |
| Family label | `unknown` |
| File name | `d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:03:27` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cae62b15a5cb041550358330457f63e0` |
| SHA-1 | `58a2d4ee2ea2438defb97d8fd18c3739f09cfaea` |
| SHA-256 | `d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e` |
| SHA3-384 | `015eb81be6fa996e44d83341e24fd745265a20eb714a041128f4843cb6aaf4f2ba911aaa399dc2b6f631148e5e2b661b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10E22F9457FE8A610E1BF1B3864BB42102772F9675B36CB1F09D9205E3D326909E11BF9` |
| SSDEEP | `192:Zog06kfYGPTKzyeQ4MIg1nTaaFH18V1ehURItjtrKA27u:ZoxLuz381nTaaqMu6hh` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_d812284a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e"
    family = "unknown"
    file_name = "d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:27"
  condition:
    hash.sha256(0, filesize) == "d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e"
}
```

### Sample 39: `6ca88b01d345464c`

| Field | Value |
|---|---|
| SHA-256 | `6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee` |
| Family label | `unknown` |
| File name | `6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:03:23` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `35d6802df86038e0aec065243a9ae311` |
| SHA-1 | `866e439a2d9914f384a9796680f8dd2e28727871` |
| SHA-256 | `6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee` |
| SHA3-384 | `11102ceb9f9f458128b935053250bca3734ec2cbfdea1ffd7c583489fc06f2fee5a9bf3dbfeda562a92b8632cdf9c8d5` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1051208096FE99615E4FF037C54B357441371FA06AA26EBAF0CCC205E3EA6A405A247FD` |
| SSDEEP | `96:YI80QPaR4TSRjUIhA742KWLP44Jgh5te+1fvYe/vnDfpxlS0d:k0xCTSRjUI27lKnfhn/1flDRxt` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_6ca88b01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee"
    family = "unknown"
    file_name = "6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:23"
  condition:
    hash.sha256(0, filesize) == "6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee"
}
```

### Sample 40: `2d96a019c3fa7be5`

| Field | Value |
|---|---|
| SHA-256 | `2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d` |
| Family label | `unknown` |
| File name | `2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:03:18` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82a222943750898dd0f926243a106f7a` |
| SHA-1 | `59da0cf1f923d483ec84909a65991af82c570c28` |
| SHA-256 | `2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d` |
| SHA3-384 | `220d9cf12c7078370f933a3d70e6b396e3d45f3901f5dfd3e3ee3b42dc65690612a7746ba3ea39c3e8fb814c8b22bf00` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T125C33B0837FC812AEAFF4B78947146420B72BE5B9956EB0D1C9114EE0A763E0C915BF7` |
| SSDEEP | `3072:jgWH9pAInMGdzTQtVi50mTbE6zK89QHjLudR1kf:0WdpAI1dTQtVi50wO8931` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_040_2d96a019
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d"
    family = "unknown"
    file_name = "2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:18"
  condition:
    hash.sha256(0, filesize) == "2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d"
}
```

### Sample 41: `515ab9adf26122da`

| Field | Value |
|---|---|
| SHA-256 | `515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80` |
| Family label | `VShell` |
| File name | `515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:03:13` |
| Reporter | `Tuxxin` |
| Tags | `exe, VShell` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9b8706e078a733eef585068404265ee2` |
| SHA-1 | `b6b50f1718b356d58663d8451a246abeaf911a18` |
| SHA-256 | `515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80` |
| SHA3-384 | `ebc5bd4695fd7bad2b4698cae4447b1e5e5092781b7f60b38f088b369eed58faf04a12f0f018a72f0ae0fe92dcdcb66f` |
| IMPHASH | `e82dd51b077167be63c004bed23d0c1e` |
| TLSH | `T17891A5C5F75BE6B2EC1C17F500A3B9A4C4682E1482BC9B464FE16F0C7C111AA3D2EA52` |
| SSDEEP | `48:6I7lwe70Qy08SBJdSR1Ig9TPe1YpV1ZsSZIXxhxhwcRaK:Pl1e09Lq1Ig9T2Enwp` |

#### Technical Assessment

- The sample is tracked as `VShell` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_VShell_041_515ab9ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80"
    family = "VShell"
    file_name = "515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:13"
  condition:
    hash.sha256(0, filesize) == "515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80"
}
```

### Sample 42: `3711b5a7aa15b4f0`

| Field | Value |
|---|---|
| SHA-256 | `3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9` |
| Family label | `QuasarRAT` |
| File name | `3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:03:08` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ba1d7abac0d46138528bd324a566e1ba` |
| SHA-1 | `45441bbae3ced9619d81415768809ae9eef62ce8` |
| SHA-256 | `3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9` |
| SHA3-384 | `dc5ae6bcf67d65a394380c6d8594b978277f52a9546763d941e6a323448fb473fc570c0a7b642401a4cb9f42cdd9533b` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T10206335782329F66CD437E36303967C836C59F83EC42EBFACA0438566B929B4457DC85` |
| SSDEEP | `49152:bkfpKI8OslkWyEVkHplsZ79WmqfVjydCNT1/J0ryPI1Dy/KihvLhu3TnMTucW/Ow:mZ8Qru9xUhyCNhPI1Poz48W/O6YRV` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_042_3711b5a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9"
    family = "QuasarRAT"
    file_name = "3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:08"
  condition:
    hash.sha256(0, filesize) == "3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9"
}
```

### Sample 43: `628722b21442e5fb`

| Field | Value |
|---|---|
| SHA-256 | `628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927` |
| Family label | `QuasarRAT` |
| File name | `628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927.exe` |
| File type | `exe` |
| First seen | `2026-12-23 03:02:14` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a78f7b7d72c2d19e90af9c398ab8ff41` |
| SHA-1 | `eb793ea8496a15a63aca08579beaced46a2879d1` |
| SHA-256 | `628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927` |
| SHA3-384 | `4cde2fdb80345ce434371b6ac93b8b3443e657f2644ca53db2d247d6aec335d7dbfa553cc01983f8ffe5dd0f5255ded6` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T13F067C553BF85F37E16F977795B0144263F0F82AB363EB0B6181A36A1C93B6058027A7` |
| SSDEEP | `49152:O4OZNU5z6ffggWkVAjJeJ6Hgg9v9THHB72eh2NTGZow27knjKf:O4F5z6HggkjUEAAZo3knjw` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_043_628722b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927"
    family = "QuasarRAT"
    file_name = "628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:02:14"
  condition:
    hash.sha256(0, filesize) == "628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927"
}
```

### Sample 44: `303aec4ab66f1b5f`

| Field | Value |
|---|---|
| SHA-256 | `303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6` |
| Family label | `unknown` |
| File name | `303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:59:13` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a28987607547f980c86ee28ae0b62c12` |
| SHA-1 | `0838b48634e3e9ff80ef2e86217220d5c27fa676` |
| SHA-256 | `303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6` |
| SHA3-384 | `71d794029150cf0a4708a6426517356466940f9362896844fafec2cb788cc91166ba093c24b67d52c26d720ba777ac5f` |
| TLSH | `T13422ED17F3E5DDFFC8AA577409A712703223C836DB428783680C46547FAB29E6EA5644` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMOXctsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dxMtsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_303aec4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6"
    family = "unknown"
    file_name = "303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:59:13"
  condition:
    hash.sha256(0, filesize) == "303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6"
}
```

### Sample 45: `7a62cf47d03d5e39`

| Field | Value |
|---|---|
| SHA-256 | `7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee` |
| Family label | `CobaltStrike` |
| File name | `7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:58:11` |
| Reporter | `Tuxxin` |
| Tags | `CobaltStrike, exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fbfaea17dc8cf8043443aabbabb39b93` |
| SHA-1 | `3fa47a5020b02e2467ea7db2810e49a2106b13ef` |
| SHA-256 | `7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee` |
| SHA3-384 | `fa0bd9764eb0349d1dd99e307653d5757204614fdbf575d9155a737c62f9d37a62aa539d982676efdb1b16223a00ebad` |
| IMPHASH | `147442e63270e287ed57d33257638324` |
| TLSH | `T12E92DA3FE71368E9C506D57845FF3733DCB239B345E6932A1724D2B42E106A46E6A610` |
| SSDEEP | `192:HV7qaCF6Op1t2dobVXujRDcBaXWQjwOT/2xvlQboWF8qa1Dojjgi:xqaCF31cix+Dc4zjXdFF46gi` |

#### Technical Assessment

- The sample is tracked as `CobaltStrike` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CobaltStrike_045_7a62cf47
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee"
    family = "CobaltStrike"
    file_name = "7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:58:11"
  condition:
    hash.sha256(0, filesize) == "7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee"
}
```

### Sample 46: `04e13b0d3fbb4669`

| Field | Value |
|---|---|
| SHA-256 | `04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9` |
| Family label | `Mirai` |
| File name | `04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:58:05` |
| Reporter | `Tuxxin` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `045b381d579faa88a58fc56c0ee42421` |
| SHA-1 | `5571658482809b87eaf7334c3d60b3705be88cb1` |
| SHA-256 | `04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9` |
| SHA3-384 | `b3fd09003d98f9fd1cc86b1d2abcc9523316d1e848ce4c6d81baaad2218598cbf5f668f9bd6f1cc892743aa6d7b6fd18` |
| TLSH | `T162B3AE32ED991E98D0155A70B4F2AF394B23D4F081871EBA54E9C26DA1C3EC8B509BF4` |
| SSDEEP | `1536:NfNi25/E4oSqZIBC4VsMH8uYYmUlFK5bzJ7iObaCn7XHIi:NVmReC4r8BaM5hJbaKXIi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_04e13b0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9"
    family = "Mirai"
    file_name = "04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:58:05"
  condition:
    hash.sha256(0, filesize) == "04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9"
}
```

### Sample 47: `671d8c70f9ecdc6f`

| Field | Value |
|---|---|
| SHA-256 | `671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371` |
| Family label | `unknown` |
| File name | `671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:53:57` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `80f20c3f6c5be4f3a23f42315be8b7fb` |
| SHA-1 | `ab770d7c95b07f798fb0ae614c6280e7929450bd` |
| SHA-256 | `671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371` |
| SHA3-384 | `7e9c6a1f6b274d59455958cc3096875a1e6fec5b54dc3f8a951db71824227d39c093b2971939f2d60b2eadedf6905d31` |
| IMPHASH | `ad2fc34c3bac0db12fd16e9ab4240af2` |
| TLSH | `T15C233A0EF3A354FCC60BC57481D75B72FA71FC525960AF3E8264DB361E20E506E1AA29` |
| SSDEEP | `768:+FivhmGS8/eDe1NNLPkwxCit9bD8CMOyY7mGNGNEjJDG/N1I1Xj:OohmG7mDyNLPkwxCq9/8CMHY7mGJ1KY1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_047_671d8c70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371"
    family = "unknown"
    file_name = "671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:53:57"
  condition:
    hash.sha256(0, filesize) == "671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371"
}
```

### Sample 48: `76c04a0a85e9c8c1`

| Field | Value |
|---|---|
| SHA-256 | `76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a` |
| Family label | `Meterpreter` |
| File name | `76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:49:09` |
| Reporter | `Tuxxin` |
| Tags | `exe, Meterpreter` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06ca481a91ba58579cf36b4068382ca2` |
| SHA-1 | `98a56a273e9af7d2a03f005d98d58996be285951` |
| SHA-256 | `76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a` |
| SHA3-384 | `620e0c7255772fab064ba29d648fe75cddcd30c4d8cc34642a554df7496376d3868bf12cad77a492e4fa48f4198c67c4` |
| IMPHASH | `c2d02fc98f1d75d7b9457468ec75da0e` |
| TLSH | `T118F1458373156CB6FA790BFEC243CFD7A2FC7B205363075A0264002A615152AB971F82` |
| SSDEEP | `24:eFGSGlnpFaknehtht6dp5XWYfwKZqGeNDMSCvObp:iGlnfnehthEdpoMSD9C2` |

#### Technical Assessment

- The sample is tracked as `Meterpreter` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Meterpreter_048_76c04a0a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a"
    family = "Meterpreter"
    file_name = "76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:49:09"
  condition:
    hash.sha256(0, filesize) == "76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a"
}
```

### Sample 49: `4e910308cede954d`

| Field | Value |
|---|---|
| SHA-256 | `4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb` |
| Family label | `unknown` |
| File name | `4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:49:00` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `23274a26ee8cbf74be66e6862ab9f1ea` |
| SHA-1 | `38a2ee3fd973d4c96fb7addf457af8ae444995b8` |
| SHA-256 | `4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb` |
| SHA3-384 | `7623ba72666205f98b3e596ec87a9b6f360f9fdb2af01019b54b0a1b3f24eb042f37fdd0a6756ae55b7963fbeb4994b1` |
| IMPHASH | `09a62c21eaa16b6e28afb553d1d48757` |
| TLSH | `T16A63E7E17FE8EEAAEA55027C93DBF771673DF9D00251673711B859311B62E813E82202` |
| SSDEEP | `1536:+6LkS3gs2ils0sq8ZnB//m/sx1Pb5/yhl7DVABA:+0P2cs0sq8zX1P1/yb2BA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_4e910308
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb"
    family = "unknown"
    file_name = "4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:49:00"
  condition:
    hash.sha256(0, filesize) == "4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb"
}
```

### Sample 50: `5abaed14164005d8`

| Field | Value |
|---|---|
| SHA-256 | `5abaed14164005d872896de534a03d18aaae46445c932d657a4cda26da113150` |
| Family label | `unknown` |
| File name | `5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:48:21` |
| Reporter | `abuse_ch` |
| Tags | `exe, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b0c314d0dedf9cb643edebf3d1aa548` |
| SHA-1 | `fa729c753395ef018247e33b5da6b13ca2535647` |
| SHA-256 | `5abaed14164005d872896de534a03d18aaae46445c932d657a4cda26da113150` |
| SHA3-384 | `1d574c9ec177bc2c2187ece28f3badda4e188df39fbb23692f38cc5ba76c94e437a32400a438ea85d040ecd3a11f6464` |
| IMPHASH | `d42595b695fc008ef2c56aabd8efd68e` |
| TLSH | `T1DC564A07EC9549E9C0AAE2358A679213BF717C485B3523D32B90F7282F76BD06E79740` |
| SSDEEP | `49152:f8mJn0gZ8q/27oqLcboC0hJSYCTfjcwagcDJmXxCtI6b+IAUSDpNTkXlh3fK7K9d:fB4q/wEnGguICtLK37EhmaE7E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_5abaed14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5abaed14164005d872896de534a03d18aaae46445c932d657a4cda26da113150"
    family = "unknown"
    file_name = "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:48:21"
  condition:
    hash.sha256(0, filesize) == "5abaed14164005d872896de534a03d18aaae46445c932d657a4cda26da113150"
}
```

### Sample 51: `5122c01460348998`

| Field | Value |
|---|---|
| SHA-256 | `5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c` |
| Family label | `unknown` |
| File name | `5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:48:02` |
| Reporter | `Tuxxin` |
| Tags | `exe, upx` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `07ed90dcbf5065c6664aa6ae006b2afa` |
| SHA-1 | `4c31da3eaa342fb34b6b8894ebf4c32c776ba347` |
| SHA-256 | `5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c` |
| SHA3-384 | `3a4ad3a77e78506a07cdc7ffa67071a5f49e5ba94ec05f71cd2ec3af5261d3295625f1229b5564b8313b0a95b70e25ef` |
| IMPHASH | `6ed4f5f04d62b18d96b26d6db7c18840` |
| TLSH | `T1A0C53329BBABE340FEA4D33AF5B904402A65B5DB35E4635A5C87D503D3B64F428C3836` |
| SSDEEP | `49152:dIWHb3RbwOi985LpdHrAF27zE2ewaAPYT1hcQQQ3rDt0vM6M6MhkWIiamg:dIy3RbwXEfH7A7tCYT1hvrDtGMB6hu3` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_051_5122c014
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c"
    family = "unknown"
    file_name = "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:48:02"
  condition:
    hash.sha256(0, filesize) == "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c"
}
```

### Sample 52: `7ffe8632209bf591`

| Field | Value |
|---|---|
| SHA-256 | `7ffe8632209bf591451916f7ef8c5e20b92e7fd55a6e70887ccafed9cd1fa217` |
| Family label | `unknown` |
| File name | `radC75D9.tmp.ps1` |
| File type | `ps1` |
| First seen | `2026-12-23 02:46:57` |
| Reporter | `BastianHein_` |
| Tags | `ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `608678411d6a92e193047fa558f3aa7a` |
| SHA-1 | `89c375f13d9c7920748ba23dc415db92cd1523d1` |
| SHA-256 | `7ffe8632209bf591451916f7ef8c5e20b92e7fd55a6e70887ccafed9cd1fa217` |
| SHA3-384 | `26373b3697812dd36653aff393ac8b0d48c417dd8748006a7a73b03cdbe32879415ed55781cde88e50a834fced00de4f` |
| TLSH | `T11E41A7E36223587408019BF7E921F9C7AD0C103D63F5B061B9E46028B7D5C3BE369697` |
| SSDEEP | `48:JWKTCOwJtrqRV/3LN9xzEQadfvk6I0MCFqanyx5dD:JB/3pDMqJxH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_7ffe8632
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ffe8632209bf591451916f7ef8c5e20b92e7fd55a6e70887ccafed9cd1fa217"
    family = "unknown"
    file_name = "radC75D9.tmp.ps1"
    file_type = "ps1"
    first_seen = "2026-12-23 02:46:57"
  condition:
    hash.sha256(0, filesize) == "7ffe8632209bf591451916f7ef8c5e20b92e7fd55a6e70887ccafed9cd1fa217"
}
```

### Sample 53: `5c4378e39e4a0103`

| Field | Value |
|---|---|
| SHA-256 | `5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1` |
| Family label | `unknown` |
| File name | `5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:46:25` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ca01372813924c809bf01fe836dedb0` |
| SHA-1 | `09dcac563e15bbec6672c25c3a1a1c889d636eb5` |
| SHA-256 | `5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1` |
| SHA3-384 | `8226374009b13fea046fdeae9244fecb712c240159f0cfc98cbd66279c3d46b8f3faf1b4e55bd6fe8b06df82236283ca` |
| TLSH | `T1A1E14482BDD6CE3BCCA9627A1673C6203372C951AB439B07210C48753D83AEC6D76BD5` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsfLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvSg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_5c4378e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1"
    family = "unknown"
    file_name = "5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:46:25"
  condition:
    hash.sha256(0, filesize) == "5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1"
}
```

### Sample 54: `d906f868d92cdc2d`

| Field | Value |
|---|---|
| SHA-256 | `d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165` |
| Family label | `Snowlight` |
| File name | `d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:46:20` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8102c3ed8aa2d9cd7bdc543d93f103c8` |
| SHA-1 | `7a28d0675f658c9365457bfa76c68e65647d1c28` |
| SHA-256 | `d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165` |
| SHA3-384 | `1f7887737eb9a1fa874853215aeefbc2a070daac820c3ba12bbaab1db6974b20bdaab2d3e69e0b42daa08dabdd42a4b2` |
| TLSH | `T1F4E15207E2D5CE72D8CD133847935749213AC86EAB83EF03650C5999EE43BDC7A63652` |
| TELFHASH | `t159b02b025470414c8ff221380c24cc831202c1a3c9415f608d40f740ca3f08d804cf4d` |
| SSDEEP | `192:fsuqD7vccFQ146Xwz7cSym4S2ofahbpZiQ:fsue7cvJAFym4Sw/` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_054_d906f868
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165"
    family = "Snowlight"
    file_name = "d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:46:20"
  condition:
    hash.sha256(0, filesize) == "d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165"
}
```

### Sample 55: `9e9967223a6daa2b`

| Field | Value |
|---|---|
| SHA-256 | `9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f` |
| Family label | `unknown` |
| File name | `9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f.msi` |
| File type | `msi` |
| First seen | `2026-12-23 02:46:12` |
| Reporter | `Tuxxin` |
| Tags | `msi` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b963bdc2e63bb91794107111b55ab32a` |
| SHA-1 | `3d3a9cafde1c63f5a6aa1ce97e26a35a3faa9964` |
| SHA-256 | `9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f` |
| SHA3-384 | `fcc8a4a7ba3389525d6cc3c161e34bb81a69795b4a7fc66974f5ea75f4a9cfe225168820aa40f67a01a905f0f7dc1488` |
| TLSH | `T1812219863902CA73C1406B754A530B49577A2C40DF8712077BFD739D6FBA5E039AA3E6` |
| SSDEEP | `96:5yWVNmdQhGAL/FCwQlM5WuCZ+bvL5EznQz0BwMhFWbAotIaNZDFxCSd9hAX+1109:xSAz4wvQCvL5Y3BwMWFtZDiSN30E8cA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_9e996722
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f"
    family = "unknown"
    file_name = "9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f.msi"
    file_type = "msi"
    first_seen = "2026-12-23 02:46:12"
  condition:
    hash.sha256(0, filesize) == "9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f"
}
```

### Sample 56: `d87fd40aa71d4f7e`

| Field | Value |
|---|---|
| SHA-256 | `d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d` |
| Family label | `Amadey` |
| File name | `d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:43:03` |
| Reporter | `Tuxxin` |
| Tags | `Amadey, exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed60561ac8836ae779364b40b77a884c` |
| SHA-1 | `b8832162e9add01462e2d5de82933d7bcf0c5d53` |
| SHA-256 | `d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d` |
| SHA3-384 | `8b5d1a2e3609b5853dc2f2d9c59295abcbf61e572eb6722c1d281e7ec19b13eae29756a4b2b151d0531f89819df6254e` |
| IMPHASH | `0d3c44be4726ca9d807ea242ceb49c39` |
| TLSH | `T1A7E59D12FF414536F9C20271E2BE8BB24938A624032A85DB96D16D78AD312F3763D75F` |
| SSDEEP | `98304:URTc+vmIA1vFcyPcKJbMWKxXlaOVRZQuC:UmwmIA1vFcycObFKxFQuC` |
| ICON-DHASH | `f4c692b3b296dc70` |

#### Technical Assessment

- The sample is tracked as `Amadey` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Amadey_056_d87fd40a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d"
    family = "Amadey"
    file_name = "d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:43:03"
  condition:
    hash.sha256(0, filesize) == "d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d"
}
```

### Sample 57: `a2f2a2549f8460d4`

| Field | Value |
|---|---|
| SHA-256 | `a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8` |
| Family label | `unknown` |
| File name | `a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:42:57` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed558f95388fd66494a673366640baf1` |
| SHA-1 | `cec7c5744c6c3baf43f7a355251e8dd8eda5baf0` |
| SHA-256 | `a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8` |
| SHA3-384 | `2436c3ab54a61463b196e246369f2103e64efcf9ff531d5933b3329d53bdb689ac70f9ca78d40a135364939d72055afe` |
| TLSH | `T147E12382BDD6CE3BCCA9627A1673C6203372C551AB439B17210C48753D83AAC6D76B95` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:8xJFWLccScsVLmg/vdpklpqxMYc3O9Ff721a5BI31HBgVcgOu8+TiImDW:tccSvgg/F+QGO9FfN+1H6VcggDW` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_a2f2a254
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8"
    family = "unknown"
    file_name = "a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:42:57"
  condition:
    hash.sha256(0, filesize) == "a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8"
}
```

### Sample 58: `463f6d0bae38e03e`

| Field | Value |
|---|---|
| SHA-256 | `463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109` |
| Family label | `unknown` |
| File name | `463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:41:44` |
| Reporter | `Tuxxin` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c3f1d4c59963d9fd2ced29c7cd133931` |
| SHA-1 | `4e3b9d251c639cacf7cd11397875fccaa4f83b79` |
| SHA-256 | `463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109` |
| SHA3-384 | `5593bbd25ca499409ce4b3570a0ef8c1e5bf5308e08c994b9ff387835e7182ea3d6e2695f99e9d58600f46c062187421` |
| TLSH | `T1F722EC17F3E5DDFFC8AA577409A312703223C836DB428783680C46543FAB29E6EA6644` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:B74+elu6BS8TddeqMO9tsVVQEnqN42mqMf7q1aiBcNQ2yMBxdxefnbuP:Bso0dx9tsVif42QfagQ23jdE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_058_463f6d0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109"
    family = "unknown"
    file_name = "463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:41:44"
  condition:
    hash.sha256(0, filesize) == "463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109"
}
```

### Sample 59: `58d5d51f36168676`

| Field | Value |
|---|---|
| SHA-256 | `58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86` |
| Family label | `Snowlight` |
| File name | `58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:41:39` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6825b7d3f149fff9e20bf0a7acd21236` |
| SHA-1 | `da4c0a2cd04f78d502301200a9d4ff5fd3259edc` |
| SHA-256 | `58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86` |
| SHA3-384 | `8fe9a7028b3a92bc920cab019065a681f2a49ab435272ddfeda5e98fece9366784f2938aafec174415d7f728ace157a9` |
| TLSH | `T180123047A2D0CE3FC8D9533844A7122472B794BEDF629713064915B63F427E81E6EB8B` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:GqTVJWWGXzS6WH5ML09V1J9G8Ymt+hrsrwegVekrf7mxaamBFBp8sBRnsH5vZAC:GqnWWHJZMWT1YmAhrsnurfjTr8sbnsl` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_059_58d5d51f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86"
    family = "Snowlight"
    file_name = "58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:41:39"
  condition:
    hash.sha256(0, filesize) == "58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86"
}
```

### Sample 60: `776d97a611b8560b`

| Field | Value |
|---|---|
| SHA-256 | `776d97a611b8560be8acfee3a830aabd8beffa67523c7e38a221e50dcbac9b5c` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-23 02:40:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f0ad55b8a69e922afcc43166cf589fef` |
| SHA-1 | `75a7923f16352fcf67d1cf9adfb0c9dcdb9333df` |
| SHA-256 | `776d97a611b8560be8acfee3a830aabd8beffa67523c7e38a221e50dcbac9b5c` |
| SHA3-384 | `189240da91e1cec413c6a3abd78c73a6f620009c4a75df78dfb6ed905229971246b18927fd5be054f5922d18184ed3b4` |
| TLSH | `T121556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSi:SDjxB4m5n8XlaPWi+d+a4TjxQP40` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_060_776d97a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "776d97a611b8560be8acfee3a830aabd8beffa67523c7e38a221e50dcbac9b5c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:40:04"
  condition:
    hash.sha256(0, filesize) == "776d97a611b8560be8acfee3a830aabd8beffa67523c7e38a221e50dcbac9b5c"
}
```

### Sample 61: `e86e78f63d013a52`

| Field | Value |
|---|---|
| SHA-256 | `e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3` |
| Family label | `unknown` |
| File name | `e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3.bin` |
| File type | `gz` |
| First seen | `2026-12-23 02:37:37` |
| Reporter | `IDON` |
| Tags | `gz, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d2499dd6e3b913b51ab6c1ebe78ef922` |
| SHA-1 | `65a0889e3c5576e126f5a1ae40c0c0b34023c1bd` |
| SHA-256 | `e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3` |
| SHA3-384 | `bdfa6787fd0cb520da1a409d4c3f4a1d5bad021a8b98e5d775b0972ad6c538859f44a0eeed6736beebbec2a1c4f84c09` |
| TLSH | `T126663338792218E3A3A4609C46198C77EC48D636D3C437DF32DBD48F66B652B3A36587` |
| SSDEEP | `196608:LxviHsExmyP5RBaMIIpT9+iO10MEAM29VAXwudeN6L:BiHjxDbB/XpT9+iU5ZAXwtm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `gz`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_e86e78f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3"
    family = "unknown"
    file_name = "e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3.bin"
    file_type = "gz"
    first_seen = "2026-12-23 02:37:37"
  condition:
    hash.sha256(0, filesize) == "e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3"
}
```

### Sample 62: `3548922c0e0efe8a`

| Field | Value |
|---|---|
| SHA-256 | `3548922c0e0efe8a933529b5b951981315be508483509d3507ace7d9949b6917` |
| Family label | `unknown` |
| File name | `Setup.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:36:57` |
| Reporter | `josie` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1c6f9b0491ad7ea5f06948c70a645f94` |
| SHA-1 | `f715bcdf86cf3d375d7a8db85307e4260c787ce9` |
| SHA-256 | `3548922c0e0efe8a933529b5b951981315be508483509d3507ace7d9949b6917` |
| SHA3-384 | `0800248da6eb24af1c529e9afebb19b40f408164b94010104967d8d5c9dc22398dcdda7370139ba9cee61750d4e0a0ec` |
| IMPHASH | `29851340cd250dd7bb450e1dd6324316` |
| TLSH | `T11BF40202FAA545EAC469C67942629535E7B23C440B34EAFF738C271A1F37AE18D3DB11` |
| SSDEEP | `12288:8jBYFjIWt+7yb9vLNjUHIvFxY/acy9VO1WPRQjE8Yr4JSp3awD:wYFjIoxFBUo9W/6mWuw4` |
| ICON-DHASH | `0c3371d4d469330c` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_062_3548922c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3548922c0e0efe8a933529b5b951981315be508483509d3507ace7d9949b6917"
    family = "unknown"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:36:57"
  condition:
    hash.sha256(0, filesize) == "3548922c0e0efe8a933529b5b951981315be508483509d3507ace7d9949b6917"
}
```

### Sample 63: `c0e148cff173ae30`

| Field | Value |
|---|---|
| SHA-256 | `c0e148cff173ae30579858adf123fd0d8a102b60dc3130c304d4df1fc0708a0f` |
| Family label | `unknown` |
| File name | `macho_c0e148cff173.bin` |
| File type | `macho` |
| First seen | `2026-12-23 02:36:50` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `052ef3a17b46fc578e976ccbf3d5ae79` |
| SHA-1 | `f1ed2afad84eaf51a538b802f73f97661afa30a3` |
| SHA-256 | `c0e148cff173ae30579858adf123fd0d8a102b60dc3130c304d4df1fc0708a0f` |
| SHA3-384 | `bb2227acaf4d1a0e91fa48c1101e459199b9a64deb3c269b360396fa2dc34c086a1e1411b432ff3298d0f72b1ef33fdd` |
| TLSH | `T12A2623509726361AE88372361D263F913C641EF04D00AAFB6A25FB763D31FCB645B672` |
| SSDEEP | `49152:Znn5YGT/7wBSqpNs6GBfoZA89gNTu/2YycroL/J7HBzmTQulNs8UBtgtG4/4lfuj:9n5YwYXroL6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_063_c0e148cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0e148cff173ae30579858adf123fd0d8a102b60dc3130c304d4df1fc0708a0f"
    family = "unknown"
    file_name = "macho_c0e148cff173.bin"
    file_type = "macho"
    first_seen = "2026-12-23 02:36:50"
  condition:
    hash.sha256(0, filesize) == "c0e148cff173ae30579858adf123fd0d8a102b60dc3130c304d4df1fc0708a0f"
}
```

### Sample 64: `0efb86796548ab14`

| Field | Value |
|---|---|
| SHA-256 | `0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d` |
| Family label | `unknown` |
| File name | `0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:36:43` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6301a4fd5de2cc1bd90afc9072004cb1` |
| SHA-1 | `eaef2ceb42a25e935849f462c442de58a69a1f0b` |
| SHA-256 | `0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d` |
| SHA3-384 | `885cd72d26fe9bdb58b7c4cee8e8caad8e5be845c34b0923dba2d6d5c764d9849079f7e7be07d723e0b1f0ddae4d6136` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1F595F107F74AD309DA1A1E781171C36B9265F8193B9BD64FE4FA3F5C899B0C11C292CA` |
| SSDEEP | `24576:lnbU4Vs8Ew6O4ViBfb1s0X2BOkuG/WZNnUvHA/kodSZuwixsMwiqMH7lmOTpHA:ljV0w67oZl2Bk3iHA//LzHA` |
| ICON-DHASH | `f0e898e8b896f070` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_0efb8679
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d"
    family = "unknown"
    file_name = "0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:36:43"
  condition:
    hash.sha256(0, filesize) == "0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d"
}
```

### Sample 65: `6c21019cb3bc8247`

| Field | Value |
|---|---|
| SHA-256 | `6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917` |
| Family label | `unknown` |
| File name | `6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:36:37` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `775cb4c327418d5f512e714c294332d6` |
| SHA-1 | `63a1702d91a89c481bc0cf9b03511ce0ec585372` |
| SHA-256 | `6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917` |
| SHA3-384 | `56d028e31b853a680915719e7d3d3408640f2c3e2779a64ee3d48da0b17509f2085115fea4a7c0ada552fe74256bd720` |
| IMPHASH | `9d317f09cf03b19bcb88bbd95d6fc76e` |
| TLSH | `T173D64A66B402E98CC24AD8B42E5DF299AE253C44CF248DE773D4FF3D6EB0A502573664` |
| SSDEEP | `98304:ladlMtc2kUCn2QC9mmmQ7eFBS29uzmREzpYNRkl+:kepzeFBS29dKWkl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_6c21019c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917"
    family = "unknown"
    file_name = "6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:36:37"
  condition:
    hash.sha256(0, filesize) == "6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917"
}
```

### Sample 66: `02a4281e384f432f`

| Field | Value |
|---|---|
| SHA-256 | `02a4281e384f432f7fd33758edd40479de14a0ae75cb28c713fe64d76954cf02` |
| Family label | `unknown` |
| File name | `macho_02a4281e384f.bin` |
| File type | `macho` |
| First seen | `2026-12-23 02:35:25` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff3c9bb8af499b9f76e12b2e37078f0f` |
| SHA-1 | `c4cacc14d1143211f61c2c56990c6ab5bfd98fb7` |
| SHA-256 | `02a4281e384f432f7fd33758edd40479de14a0ae75cb28c713fe64d76954cf02` |
| SHA3-384 | `a08b41c5a07adfed46a2d6a98d3a32db7313ad3714361ff817e4e0f96f3aaf58cad740caa9bd7867bec42227a1826d21` |
| TLSH | `T1D33612404FAA8156E5D840739DCA8F150A7432E0CF89E9E9531651A78F373D3B3AB1EB` |
| SSDEEP | `49152:CutJyW4WAsnJPnAcSHDXm49EbNOePm+QTrf72ujA0LYqDXDqtfSEaTwC1mU3DIoe:1xrrzRaPrugh+P` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_066_02a4281e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02a4281e384f432f7fd33758edd40479de14a0ae75cb28c713fe64d76954cf02"
    family = "unknown"
    file_name = "macho_02a4281e384f.bin"
    file_type = "macho"
    first_seen = "2026-12-23 02:35:25"
  condition:
    hash.sha256(0, filesize) == "02a4281e384f432f7fd33758edd40479de14a0ae75cb28c713fe64d76954cf02"
}
```

### Sample 67: `4ba87ed55c74e64c`

| Field | Value |
|---|---|
| SHA-256 | `4ba87ed55c74e64c0ed882eae5c6a424c25e242230c11abfca268fe4dfa4126e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-23 02:35:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8a379f63021399edf4842eee45046d73` |
| SHA-1 | `8f07cf39825a2aee8913c334a2d95e09027fbbfa` |
| SHA-256 | `4ba87ed55c74e64c0ed882eae5c6a424c25e242230c11abfca268fe4dfa4126e` |
| SHA3-384 | `1739324b5210fcbfed4c98cdfccb4d145c1fadc062ebd7a891d70577468d47defbc1f550ff94eb89ea6f608d08680326` |
| TLSH | `T19D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSk:SDjxB4m5n8XlaPWi+d+a4TjxQP4K` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_067_4ba87ed5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ba87ed55c74e64c0ed882eae5c6a424c25e242230c11abfca268fe4dfa4126e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:35:04"
  condition:
    hash.sha256(0, filesize) == "4ba87ed55c74e64c0ed882eae5c6a424c25e242230c11abfca268fe4dfa4126e"
}
```

### Sample 68: `592b2cf3d8b075ee`

| Field | Value |
|---|---|
| SHA-256 | `592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c` |
| Family label | `unknown` |
| File name | `592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:33:58` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1827856795e7a00131b0cf89bc16f63` |
| SHA-1 | `1b7f23d201d70019c4f8e30872220ebc86a18f61` |
| SHA-256 | `592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c` |
| SHA3-384 | `1d2a0d0a9bb32334390a57ee9f2aa9e3f729e4ff34e814998042101fc87c246938648dfde94ea2ae4f39ceed58e9ea2a` |
| TLSH | `T180E523979BDC052AE4BB08F5693286361F32FC56D272E74D18A4E0FE2C597249E107B3` |
| SSDEEP | `49152:rk+8gakzOS3vWc0xRLQbIFh/mwYwsakzOS3vWc0xRLQbIFh/uw:rkHfYvl0Ss/1Yvl0Ss/` |
| ICON-DHASH | `c8a4d4dcdcf6e6cb` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_068_592b2cf3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c"
    family = "unknown"
    file_name = "592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:33:58"
  condition:
    hash.sha256(0, filesize) == "592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c"
}
```

### Sample 69: `ba8e6656db3e10d9`

| Field | Value |
|---|---|
| SHA-256 | `ba8e6656db3e10d9d248d162e6f8dff01d430ecc8a84bb837f2734188cc39147` |
| Family label | `unknown` |
| File name | `agent` |
| File type | `elf` |
| First seen | `2026-12-23 02:33:05` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06ad0269818a8f0a8d6091c2bf419ae2` |
| SHA-1 | `2d6a3cb7a735f69b58a5736e034a77222d043e7d` |
| SHA-256 | `ba8e6656db3e10d9d248d162e6f8dff01d430ecc8a84bb837f2734188cc39147` |
| SHA3-384 | `497227f2b34dd79dadaba7cd16519efb548da4e59ffd5af99b215108dcc28710030d74b786f4d0f4575fa87e8110b238` |
| TLSH | `T1B8165C43F6B154ECD8A9C834835E6133F665FC4D47203AA75BD49B203E65FA0AF29B81` |
| SSDEEP | `98304:Le+zXmOogJ3xXz9ue766RlMzmn91YtTYoCsJ:Le+COzx2zAu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_069_ba8e6656
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba8e6656db3e10d9d248d162e6f8dff01d430ecc8a84bb837f2734188cc39147"
    family = "unknown"
    file_name = "agent"
    file_type = "elf"
    first_seen = "2026-12-23 02:33:05"
  condition:
    hash.sha256(0, filesize) == "ba8e6656db3e10d9d248d162e6f8dff01d430ecc8a84bb837f2734188cc39147"
}
```

### Sample 70: `dc74e4dd3ffc330d`

| Field | Value |
|---|---|
| SHA-256 | `dc74e4dd3ffc330dbb9a47cd8f64f4c23baab733fe54fa802c3f3535f3619ba7` |
| Family label | `unknown` |
| File name | `xid` |
| File type | `sh` |
| First seen | `2026-12-23 02:32:07` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d3892eef0cbd537c9b3b5d2d7cb9757` |
| SHA-1 | `08ef7e602874cd39e5055f600a9e94b3593225a6` |
| SHA-256 | `dc74e4dd3ffc330dbb9a47cd8f64f4c23baab733fe54fa802c3f3535f3619ba7` |
| SHA3-384 | `692be58ca3ce4ed643daacf42a41af62e9f54e0a9b97e5df818f721fd1ab3634fd374082f4d20f1526bf4ba1541e8b38` |
| TLSH | `T1219175A6FCB48CB674CC403C268F619669420D3B48187D69708FF4A47F7C1A8B868BB1` |
| SSDEEP | `96:6OXl7rgxeVTqliXAeWaGGBZ8RnfNR75sy/WcifLOUZSM8:l7cxeVTqliXAeWn+yW1LP8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_070_dc74e4dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc74e4dd3ffc330dbb9a47cd8f64f4c23baab733fe54fa802c3f3535f3619ba7"
    family = "unknown"
    file_name = "xid"
    file_type = "sh"
    first_seen = "2026-12-23 02:32:07"
  condition:
    hash.sha256(0, filesize) == "dc74e4dd3ffc330dbb9a47cd8f64f4c23baab733fe54fa802c3f3535f3619ba7"
}
```

### Sample 71: `57189f231eea4001`

| Field | Value |
|---|---|
| SHA-256 | `57189f231eea400144354ac33ae1a771bd95fc539ad5649bf2795654f7f50f34` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-23 02:32:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8082e8d5d82f629d36da8ba2419b481d` |
| SHA-1 | `01defecc2fd8da6b8c35fceed009a13d829a2b11` |
| SHA-256 | `57189f231eea400144354ac33ae1a771bd95fc539ad5649bf2795654f7f50f34` |
| SHA3-384 | `eba629aee7954f4ce42f7cda8309bb5f04ac0714823a3c9f67f02da94a26ef9104456f9107baf94d863b118703a2e0d6` |
| TLSH | `T195556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSg:SDjxB4m5n8XlaPWi+d+a4TjxQP4y` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_071_57189f23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57189f231eea400144354ac33ae1a771bd95fc539ad5649bf2795654f7f50f34"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:32:04"
  condition:
    hash.sha256(0, filesize) == "57189f231eea400144354ac33ae1a771bd95fc539ad5649bf2795654f7f50f34"
}
```

### Sample 72: `d667caa137ffe5db`

| Field | Value |
|---|---|
| SHA-256 | `d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510` |
| Family label | `unknown` |
| File name | `d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510.bin` |
| File type | `elf` |
| First seen | `2026-12-23 02:29:31` |
| Reporter | `IDON` |
| Tags | `elf, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4fb8f4a00ac19ad9917c39dc1fb90c57` |
| SHA-1 | `a20d9696b2cb924c15d7baa1ef874f3fe3aba8ae` |
| SHA-256 | `d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510` |
| SHA3-384 | `e2f41e579a9aab3668401fe6fb9db669c590bcab6194e3b632cd9b2e9c6167cbed12cecd5b65e12f5acc1e02a1c9c4e2` |
| TLSH | `T1BA040212A56142FEC2CEC2B68BDB534FBE3278D462897B95690D75214E64EA13B0B7C0` |
| TELFHASH | `t17cf02272084e24a2b38fb5b3330ceb35487308a31ee832e595b228f8d621bd21a71402` |
| SSDEEP | `3072:aNQ6svQol02nYRsuDZBFjj4ex+bCY6tS+SBWnEh0604pob5KoVwNmt2M+tOIu:ans5l0oluzF3R+k9TnEhT04i5KoVsM++` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_d667caa1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510"
    family = "unknown"
    file_name = "d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510.bin"
    file_type = "elf"
    first_seen = "2026-12-23 02:29:31"
  condition:
    hash.sha256(0, filesize) == "d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510"
}
```

### Sample 73: `612fb1f57975e589`

| Field | Value |
|---|---|
| SHA-256 | `612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878` |
| Family label | `unknown` |
| File name | `612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:28:55` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `63580fae4af9a31ee558e60a49c2a6de` |
| SHA-1 | `c6504a1463697746f5f96b0a12b9faad486e7f6b` |
| SHA-256 | `612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878` |
| SHA3-384 | `f701c5f02ffbae8412e96985a5cc0f955ca1f59f5af43319805650a6c0fdb4a3d15fec7974319fa726e817ecf2230810` |
| IMPHASH | `471485476459c716374c5ae96580f71f` |
| TLSH | `T1C1254972B3C2F0A2DFE215B2C9B552360C38B867173889F7729B292DC9A1EF06575315` |
| SSDEEP | `24576:Vbi/QhDC8mY93kyw8hC2A5CxLbRpWrzzZyP4UMdtm:M/QMnl5YL7WzZyQRd0` |
| ICON-DHASH | `44c46c68f0f2d004` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_073_612fb1f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878"
    family = "unknown"
    file_name = "612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:28:55"
  condition:
    hash.sha256(0, filesize) == "612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878"
}
```

### Sample 74: `92b422fb61ae6998`

| Field | Value |
|---|---|
| SHA-256 | `92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5` |
| Family label | `ConnectWise` |
| File name | `92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5.msi` |
| File type | `msi` |
| First seen | `2026-12-23 02:27:53` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46b69d79b040fec75e6265083831d86c` |
| SHA-1 | `cf9a6dc171cb8e43cbff01718cc7fa7e021b1d8f` |
| SHA-256 | `92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5` |
| SHA3-384 | `d029a11947606b12ed98faa70b0042256a74568a5616d23c551a09adc9226fa52ba587d6e5b99e49b1f0e97b05c48e8e` |
| TLSH | `T1CCA6232027F99129F1FA0639EE3992B529767D10DB23D06F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:mMOo/K6Sdr3tSiCFKpj10DMOo/K6Sdr3t+MOo/K6Sdr3t/MOo/K6Sdr3t:myK6cQ1K70DyK6cUyK6chyK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_074_92b422fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5"
    family = "ConnectWise"
    file_name = "92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5.msi"
    file_type = "msi"
    first_seen = "2026-12-23 02:27:53"
  condition:
    hash.sha256(0, filesize) == "92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5"
}
```

### Sample 75: `a2061c349aab6cc6`

| Field | Value |
|---|---|
| SHA-256 | `a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd` |
| Family label | `unknown` |
| File name | `a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:26:42` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d80936ee8c6876d05979ea72b9c4ae5f` |
| SHA-1 | `fd381aec9d970637ed54f0c165ffe1e769a7b9e2` |
| SHA-256 | `a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd` |
| SHA3-384 | `c29303ad8fee2b7039f382726d7e06dc109edb4884fc3cce84fbb4d1282eb73f567989dea82848d2ed761a10c7fd40e3` |
| IMPHASH | `07762f0653c3d3830414ad918820186e` |
| TLSH | `T19A03095AB38394FCD24BD27446EB3B33BC71BC6345619E3F1294E6B11E11E606B2DA24` |
| SSDEEP | `768:oX/ezN5Ro20BsmbsRxciFUNrjXOQxuvZ1bPPUAy:cW3WzkUrNvOQsvZa` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_075_a2061c34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd"
    family = "unknown"
    file_name = "a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:26:42"
  condition:
    hash.sha256(0, filesize) == "a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd"
}
```

### Sample 76: `ebe75f15fbb25a23`

| Field | Value |
|---|---|
| SHA-256 | `ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557` |
| Family label | `unknown` |
| File name | `ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:26:36` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0288ca273cb8d569797eb934ae105164` |
| SHA-1 | `f28650c0baef438ed4dc1888ffac0b23acbc2add` |
| SHA-256 | `ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557` |
| SHA3-384 | `3948d13d7645de0afcca0b28ffc2858e1228cd0965e402bfc77e282a4e399bacde7b3364dc8d3fc064d6b0609ebdbf60` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T13714020B73E9930AC16EE7346AB2420103757759AAF3F64C0DE7486C1E16BB0AE55F87` |
| SSDEEP | `6144:ZrFffIz+hTQiYyjoiGOMQoA6bcN0CUQh9ZtL7:ZNmMQiYyCYzpL` |
| ICON-DHASH | `2b5569696969552b` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_076_ebe75f15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557"
    family = "unknown"
    file_name = "ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:26:36"
  condition:
    hash.sha256(0, filesize) == "ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557"
}
```

### Sample 77: `1c1e51cb6b89c621`

| Field | Value |
|---|---|
| SHA-256 | `1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1` |
| Family label | `ConnectWise` |
| File name | `1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:26:29` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, exe, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `838866036775e08586f3380570b9418d` |
| SHA-1 | `f40094ac64b2fd4e00ee916e677c5222744cbf51` |
| SHA-256 | `1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1` |
| SHA3-384 | `6cfef0467871dcd87bb01e03c60be644ae50c15a41af2de270af6fa7eefa77f3879c980edaed316de1e8903d5922f24f` |
| IMPHASH | `9771ee6344923fa220489ab01239bdfd` |
| TLSH | `T1A8D61211B3EA44B5D2BB0A38D8BA92659631BC154756C3EF9394BD6D2D33BC08E31372` |
| SSDEEP | `196608:FGYfefPpT8f9haTTmKqssj4T8f9haET8f9haZT8f9hah:FaK9haHm9sskK9haEK9haZK9hah` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_077_1c1e51cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1"
    family = "ConnectWise"
    file_name = "1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:26:29"
  condition:
    hash.sha256(0, filesize) == "1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1"
}
```

### Sample 78: `d3f0abc0c574935e`

| Field | Value |
|---|---|
| SHA-256 | `d3f0abc0c574935e8eefbaea49a93c1cebf4c155d8cf9a0f1d2af2d320f21a67` |
| Family label | `unknown` |
| File name | `su9wyp.sh` |
| File type | `sh` |
| First seen | `2026-12-23 02:26:08` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d10ae9e30546f35636f3778e5258b127` |
| SHA-1 | `0dd5d9b6fbaeeff353d1ebcbc035d94c7ff9a13f` |
| SHA-256 | `d3f0abc0c574935e8eefbaea49a93c1cebf4c155d8cf9a0f1d2af2d320f21a67` |
| SHA3-384 | `c4b7bb9edaaf850523975bf7a6b72b880c60758c9f1c4883206996175a2133f52509a69dd1bb4aaa183a6620f81fec77` |
| TLSH | `T1F3D1BCBFB22AD83A399FD83637A099CD8543B4C33C11DD4DB45CA850AF9B941B925738` |
| SSDEEP | `96:5Fin+uKBiqTamLrDCkxwqyWuIRJxQ+WTvWPpHnUgGIGBKuedMD1oKl8a9ZxlsYps:rin+uOnWiB3BWoMDCoZdne` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_d3f0abc0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3f0abc0c574935e8eefbaea49a93c1cebf4c155d8cf9a0f1d2af2d320f21a67"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-23 02:26:08"
  condition:
    hash.sha256(0, filesize) == "d3f0abc0c574935e8eefbaea49a93c1cebf4c155d8cf9a0f1d2af2d320f21a67"
}
```

### Sample 79: `0c2182f7920f8621`

| Field | Value |
|---|---|
| SHA-256 | `0c2182f7920f8621ac0b496126132395d03e05d552fff924386478109c4ff0af` |
| Family label | `unknown` |
| File name | `don12089.hta` |
| File type | `hta` |
| First seen | `2026-12-23 02:26:06` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d782f9806e7dd7f92c175a3380355a7e` |
| SHA-1 | `e74e912b9a08b4e2ea99cb9877a3495c63bb8d59` |
| SHA-256 | `0c2182f7920f8621ac0b496126132395d03e05d552fff924386478109c4ff0af` |
| SHA3-384 | `7d1f6ea474cc71f35ae477b4bf309559e8ae9d4e445883238cfc81eaa6bdce91003f7cf26d9ec55e3c26c0a01df877cf` |
| TLSH | `T1E542E74CAE91B3B4E32603DD37EB2DA9236865C33408C494F54DAEA4BF0A38D4557B5A` |
| SSDEEP | `192:sRLNsGeTHQpD+da6+888+UV7tDoj/pxzy4/Riqp/UVuhFMI:sRb+/DV7k/3P/RiacAhFV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_079_0c2182f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c2182f7920f8621ac0b496126132395d03e05d552fff924386478109c4ff0af"
    family = "unknown"
    file_name = "don12089.hta"
    file_type = "hta"
    first_seen = "2026-12-23 02:26:06"
  condition:
    hash.sha256(0, filesize) == "0c2182f7920f8621ac0b496126132395d03e05d552fff924386478109c4ff0af"
}
```

### Sample 80: `6bcc8ec457416aa2`

| Field | Value |
|---|---|
| SHA-256 | `6bcc8ec457416aa2feceb2cd8a792087141d068f637e62ed14fcca182ea95fae` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-23 02:26:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82c1ea880375697e62c1aa1de239f925` |
| SHA-1 | `f254560014260bd744ea5723c80f8d2fcb6453ab` |
| SHA-256 | `6bcc8ec457416aa2feceb2cd8a792087141d068f637e62ed14fcca182ea95fae` |
| SHA3-384 | `3e6d4a8ecb284764835ea4e4077f7d23a1bc0adcc264eef89063631d10981faf391f903acb700fe8dd03470503cccb52` |
| TLSH | `T120556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS4:SDjxB4m5n8XlaPWi+d+a4TjxQP4+` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_080_6bcc8ec4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bcc8ec457416aa2feceb2cd8a792087141d068f637e62ed14fcca182ea95fae"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:26:03"
  condition:
    hash.sha256(0, filesize) == "6bcc8ec457416aa2feceb2cd8a792087141d068f637e62ed14fcca182ea95fae"
}
```

### Sample 81: `63f6603a27e5ca7b`

| Field | Value |
|---|---|
| SHA-256 | `63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba` |
| Family label | `unknown` |
| File name | `63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:24:00` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4296e9320c037517d07d2f7e005dc17` |
| SHA-1 | `dfe20ded819b71f79bf97ac82f63d4c0d0b509e4` |
| SHA-256 | `63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba` |
| SHA3-384 | `48dace3841756d05619db8828735266116a545fd290781ee44df9ea67b16fbc1329196fe0ee05b8ae32cf7b0f5d66c7a` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T115F2C50437F94715F6FE77B85CB19610473ABCA3A83AE70D1EC514CE1A72B4089A4BA7` |
| SSDEEP | `768:dOiYzTgTsa947aDs6XDO5DGpCmHWpE+xS:dczTja9VnDO5DGpTWaGS` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_63f6603a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba"
    family = "unknown"
    file_name = "63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:24:00"
  condition:
    hash.sha256(0, filesize) == "63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba"
}
```

### Sample 82: `296bf7cda61d5062`

| Field | Value |
|---|---|
| SHA-256 | `296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6` |
| Family label | `ConnectWise` |
| File name | `296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6.msi` |
| File type | `msi` |
| First seen | `2026-12-23 02:23:52` |
| Reporter | `Tuxxin` |
| Tags | `ConnectWise, msi, rmm-abuse, ScreenConnect, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a1125f4af79b1809003a0cff31ed2078` |
| SHA-1 | `ab89c221ba32ff529727f6d82beb7bd977c9ec68` |
| SHA-256 | `296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6` |
| SHA3-384 | `73959a2062963b9eee038948ba37649fd49f8c39c76a960c3d3dee2da6c494fcf62bbaf074931e87d0716b5889babe66` |
| TLSH | `T1CAA6232027F99129F1FA0739EE3992B529767D109B23C06F53693D0E1A71E40D7A23B3` |
| SSDEEP | `196608:MMOo/K6Sdr3t5iCFKpj10UMOo/K6Sdr3t+MOo/K6Sdr3tVMOo/K6Sdr3t:MyK6cX1K70UyK6cUyK6cryK6c` |

#### Technical Assessment

- The sample is tracked as `ConnectWise` by MalwareBazaar metadata.
- The observed artifact type is `msi`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_ConnectWise_082_296bf7cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6"
    family = "ConnectWise"
    file_name = "296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6.msi"
    file_type = "msi"
    first_seen = "2026-12-23 02:23:52"
  condition:
    hash.sha256(0, filesize) == "296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6"
}
```

### Sample 83: `3010ec70db5e3691`

| Field | Value |
|---|---|
| SHA-256 | `3010ec70db5e36919bfc28e7bf21dc59f36da73357de3149f7fc8db2cb434dce` |
| Family label | `unknown` |
| File name | `nomp` |
| File type | `sh` |
| First seen | `2026-12-23 02:23:03` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b5ee185b8b211d58cd46f69d1aa724ba` |
| SHA-1 | `3d68162480854e85e2225a077a58ca3170d9131c` |
| SHA-256 | `3010ec70db5e36919bfc28e7bf21dc59f36da73357de3149f7fc8db2cb434dce` |
| SHA3-384 | `e657975c53cfe1a56135d09567e8f590e22e2d296817e9ae01588324b3c397dfa772cff7099bacd94451591a490f5364` |
| TLSH | `T1359165A6FDA88CB674CC403C168F619679420D3B49187D69708FF4A47F7C5A8B828BB1` |
| SSDEEP | `96:EGXl7rgxeVTqliXAeWKLlGBZ8RnfNR75sy/WcifLOUZSM8:X7cxeVTqliXAeWK5+yW1LP8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_083_3010ec70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3010ec70db5e36919bfc28e7bf21dc59f36da73357de3149f7fc8db2cb434dce"
    family = "unknown"
    file_name = "nomp"
    file_type = "sh"
    first_seen = "2026-12-23 02:23:03"
  condition:
    hash.sha256(0, filesize) == "3010ec70db5e36919bfc28e7bf21dc59f36da73357de3149f7fc8db2cb434dce"
}
```

### Sample 84: `9fd8c903f419948d`

| Field | Value |
|---|---|
| SHA-256 | `9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e` |
| Family label | `unknown` |
| File name | `9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:22:57` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `28448f5207bd595f8a579a8177b16c7a` |
| SHA-1 | `3be755d8adbb0b4826f2ad6763ee0949e2fd6737` |
| SHA-256 | `9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e` |
| SHA3-384 | `556dcc5e8273302dd543b3e5f2d00a0994f8d14c2cd651ec7108189ce5d3cb50269f678c6fa29aea217bcee2e1efa9c1` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1B204F105736CDE3AD1BF4FB8A5B1099193BA53056503EA0B5CAD418E68733A0C2677FB` |
| SSDEEP | `3072:7weGB46Oi7J5HTtvcMyakuY9ZWRMhqh9hKPGaICfM6sB8RfKs/a9Mhd9MfvcSSil:7we6OiF9tUMyFBZsMhBPzICfV9f+M/9Q` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_084_9fd8c903
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e"
    family = "unknown"
    file_name = "9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:22:57"
  condition:
    hash.sha256(0, filesize) == "9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e"
}
```

### Sample 85: `69868a3cdcd0f602`

| Field | Value |
|---|---|
| SHA-256 | `69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc` |
| Family label | `QuasarRAT` |
| File name | `69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:22:49` |
| Reporter | `Tuxxin` |
| Tags | `exe, QuasarRAT` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2d74191626f4b49bb99abc5a6825e9e7` |
| SHA-1 | `124eec12adfa5a43e63e5586e17c8a094588a1ea` |
| SHA-256 | `69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc` |
| SHA3-384 | `3e44910c2e542a1ea0323bbd783873f5c0954d471c2b1c68098360fc65e0361b0c0c64939f9059d5a3e42caed54e223a` |
| IMPHASH | `4328f7206db519cd4e82283211d98e83` |
| TLSH | `T1C83633B3C015C7B5C0836C75BBB66AFB8122D41B68CDD69937329A63354B223DBC05E9` |
| SSDEEP | `98304:EcoyOfKWxMDYhl44wKOfZTl4pRdy65Cd+PZD3LZuD:E8Ofl+MQ4wLBepd5xZr` |
| ICON-DHASH | `e0dce26064e2ccf0` |

#### Technical Assessment

- The sample is tracked as `QuasarRAT` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_QuasarRAT_085_69868a3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc"
    family = "QuasarRAT"
    file_name = "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:22:49"
  condition:
    hash.sha256(0, filesize) == "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc"
}
```

### Sample 86: `18abc06e33338abb`

| Field | Value |
|---|---|
| SHA-256 | `18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac` |
| Family label | `unknown` |
| File name | `18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac.bin` |
| File type | `elf` |
| First seen | `2026-12-23 02:22:25` |
| Reporter | `IDON` |
| Tags | `elf, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6a2f7a38deaea0a9a203b27ca0743e14` |
| SHA-1 | `d6afbeb64814251d86346de867d820f283042bf4` |
| SHA-256 | `18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac` |
| SHA3-384 | `ece2cd8ef1a7036302ddb4a9a6918ff71076ab68bc64b1782af42b3f3381b32e73a5d4fefbad49d89c0d70c3b92ea077` |
| TLSH | `T1825151171A8270FDDAB3C6354ACE2B0642F3B06C4A36AB2564A419734D8FF198E207C7` |
| TELFHASH | `t1e3900214116d24498253106177206b74280107a103456c29c04440e45f24129c994900` |
| SSDEEP | `48:GVBhmk7UZgOP0yvxs3pEJr/Npd+/u1dzpOdgGZWXbJU6:GJmrCfwI8rVpd+8dzpOdgLU6` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_086_18abc06e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac"
    family = "unknown"
    file_name = "18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac.bin"
    file_type = "elf"
    first_seen = "2026-12-23 02:22:25"
  condition:
    hash.sha256(0, filesize) == "18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac"
}
```

### Sample 87: `04489d138a8a359c`

| Field | Value |
|---|---|
| SHA-256 | `04489d138a8a359cbe137ad068dd0754a28bda0105c087629f6001acbffc5f4b` |
| Family label | `unknown` |
| File name | `fuck_niggers_25.hta` |
| File type | `hta` |
| First seen | `2026-12-23 02:21:04` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `29682d5b10ef682d8865f83dd5658a06` |
| SHA-1 | `04d8b728d51d8e68e3282e44bb6de1af146d4db9` |
| SHA-256 | `04489d138a8a359cbe137ad068dd0754a28bda0105c087629f6001acbffc5f4b` |
| SHA3-384 | `328b46a774461d436a2b3de87afedb86b61edb44b68ccb4e439eb34e8fcdd188b51b91ec93d97f4a5329ba0cc6da8ec4` |
| TLSH | `T12842298CE99521E0E28343DD77BFB95A126954F32408CC40F84DADE47F1A28C8267F79` |
| SSDEEP | `192:sesLNsGeTHQpD+da6+888+UV7tDoj/pxz7GCGqA+5xjjGKjxp3fHlH:slb+/DV7k/3qCGqA+3jHxpvH5` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_04489d13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04489d138a8a359cbe137ad068dd0754a28bda0105c087629f6001acbffc5f4b"
    family = "unknown"
    file_name = "fuck_niggers_25.hta"
    file_type = "hta"
    first_seen = "2026-12-23 02:21:04"
  condition:
    hash.sha256(0, filesize) == "04489d138a8a359cbe137ad068dd0754a28bda0105c087629f6001acbffc5f4b"
}
```

### Sample 88: `0b05e856051da716`

| Field | Value |
|---|---|
| SHA-256 | `0b05e856051da7165404f53d64be8123c61d7e5fd86c0c3a5d0576ea5b026fcc` |
| Family label | `unknown` |
| File name | `e03352257e1a.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:20:48` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87e11b3ef097ed4d7c7dfef6c7612067` |
| SHA-1 | `c3d312b79be4e963ad536ab37f0a1893a881a283` |
| SHA-256 | `0b05e856051da7165404f53d64be8123c61d7e5fd86c0c3a5d0576ea5b026fcc` |
| SHA3-384 | `8beb227642aa5bb061dae09c21532a92719106bec4a7f4cf90bd7a7dbd16670380e01c461a6bffdd4b80f25dfe3f9055` |
| TLSH | `T116D1A65351E1A4FDE810E4F09B7F758832B3F1CD00A67A76BD8C1E62182EB295936B01` |
| SSDEEP | `96:G3MOSYxcp2DOKjGNz+FAxZNRpfDpgiY96U:GM2CriFAxLRxFgi4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_088_0b05e856
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b05e856051da7165404f53d64be8123c61d7e5fd86c0c3a5d0576ea5b026fcc"
    family = "unknown"
    file_name = "e03352257e1a.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:20:48"
  condition:
    hash.sha256(0, filesize) == "0b05e856051da7165404f53d64be8123c61d7e5fd86c0c3a5d0576ea5b026fcc"
}
```

### Sample 89: `00c23b59156f1a25`

| Field | Value |
|---|---|
| SHA-256 | `00c23b59156f1a25a9887f314f2c97737309af0041a9bdf4d8ae2f46afcf915d` |
| Family label | `unknown` |
| File name | `00c23b59156f.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:20:39` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c8714e6890128af881921fe5cdbcf85` |
| SHA-1 | `787f0e88e425f4c9f1d75dd3cffc856cd40358f8` |
| SHA-256 | `00c23b59156f1a25a9887f314f2c97737309af0041a9bdf4d8ae2f46afcf915d` |
| SHA3-384 | `d75b59cab88b5ea3c62c98dde1105de81bf08601e4f9c1eaaaeea25eb884bc4857b24523a47844b9a03989704f3fb23a` |
| TLSH | `T15C418C03D3800EFAC00C2030903B06A083D3F1BE87D207231DB488002CA202B0D33C80` |
| SSDEEP | `3:Bnks//xlElf9X/lXllEAOYlhtll3llvlZE6vllhlll9tllFXHo1lwl1llgltFllB:BnX//IVJRtq1mAITzqA6s` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_089_00c23b59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00c23b59156f1a25a9887f314f2c97737309af0041a9bdf4d8ae2f46afcf915d"
    family = "unknown"
    file_name = "00c23b59156f.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:20:39"
  condition:
    hash.sha256(0, filesize) == "00c23b59156f1a25a9887f314f2c97737309af0041a9bdf4d8ae2f46afcf915d"
}
```

### Sample 90: `2c862279cc9a3e9e`

| Field | Value |
|---|---|
| SHA-256 | `2c862279cc9a3e9ea98740911a5a19158cbaefc85451cf28e05dcc1e293092db` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-23 02:19:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8c6337fe8a0dc8db7fdfaad140c2512a` |
| SHA-1 | `7d426711d87fcced00c57354c7603de5d5c69d2d` |
| SHA-256 | `2c862279cc9a3e9ea98740911a5a19158cbaefc85451cf28e05dcc1e293092db` |
| SHA3-384 | `e39500014e4c1eed80724b1814b8f53de23cd66ee72dc0ef66e24b4802a6d11247fcfc4821c7ca380b40f52c61dd4aa0` |
| TLSH | `T1ACD33A5ABD819B11E5D626BAFE5E118D33231BBCE3FA71029D246B2523CB91B0F77401` |
| TELFHASH | `t1ae314115ed5c09dcb7d4c34cc0de552aafa836e8263624e81f5faf0b4463cd6702492a` |
| SSDEEP | `3072:kqTXm9Q1+T60ce6ihFaq3zvtXbUVG6h03cTlq:kqTXLYT6NBEFaq3zvtoVZ0sTlq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_2c862279
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c862279cc9a3e9ea98740911a5a19158cbaefc85451cf28e05dcc1e293092db"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-23 02:19:06"
  condition:
    hash.sha256(0, filesize) == "2c862279cc9a3e9ea98740911a5a19158cbaefc85451cf28e05dcc1e293092db"
}
```

### Sample 91: `1cb59af0f7ffa02d`

| Field | Value |
|---|---|
| SHA-256 | `1cb59af0f7ffa02dc62517a115ecb1b6dfa9f03bb4b4c225940a697519ed1df3` |
| Family label | `unknown` |
| File name | `fuck_niggers_39.hta` |
| File type | `hta` |
| First seen | `2026-12-23 02:18:11` |
| Reporter | `abuse_ch` |
| Tags | `hta` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `91fe6061dc9596b54851201c45b0a2a5` |
| SHA-1 | `38ead79c3e9ae4baa086f390db5986916d0695b7` |
| SHA-256 | `1cb59af0f7ffa02dc62517a115ecb1b6dfa9f03bb4b4c225940a697519ed1df3` |
| SHA3-384 | `6b5cab06859babbd78be0c54bb40cecec2775439149e67e1543ebfc5a3c267e4c1df31e049a9f9f885f7e92bad8d0799` |
| TLSH | `T14142F94CAE92A2B4F32603DD37EB2CA9237475C33409C494F54DAEA4BF4A38D4547B1A` |
| SSDEEP | `192:symNsGeTHQpD+da6+888+UV7tDoj/pxzB4/Riqp/UVu4FMcd6p:syC+/DV7k/3C/RiacA4F4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `hta`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_091_1cb59af0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1cb59af0f7ffa02dc62517a115ecb1b6dfa9f03bb4b4c225940a697519ed1df3"
    family = "unknown"
    file_name = "fuck_niggers_39.hta"
    file_type = "hta"
    first_seen = "2026-12-23 02:18:11"
  condition:
    hash.sha256(0, filesize) == "1cb59af0f7ffa02dc62517a115ecb1b6dfa9f03bb4b4c225940a697519ed1df3"
}
```

### Sample 92: `afbfbcd5c7d59929`

| Field | Value |
|---|---|
| SHA-256 | `afbfbcd5c7d59929d0d54c8861039f42e275eb6465eadca3e5b3f59f9cfa6578` |
| Family label | `Mirai` |
| File name | `splmips` |
| File type | `elf` |
| First seen | `2026-12-23 02:18:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1ae20d20c2081dc11103f11df1985430` |
| SHA-1 | `623acb5470dec283d10707122af632d9d12178b9` |
| SHA-256 | `afbfbcd5c7d59929d0d54c8861039f42e275eb6465eadca3e5b3f59f9cfa6578` |
| SHA3-384 | `b8057625cd3665727125eab3faaaf0c141d8d993e7267b94726d2b4f0fc36230e98ab71ce34a2c074518376571569097` |
| TLSH | `T140E3C80E7E218FBDF668873147B39E35975923D623E1D685E26CD5001E6034E286FFA8` |
| TELFHASH | `t1d921301c497423f097755d9e6bedeb77e59070df4a222d338d00a96daa6dd825d00c1c` |
| SSDEEP | `3072:U/zlyfMI5JPvzZ3CziF90hlLvCJkZW+n+5L3eI44:U/pyfMI5JPr8690jLvCJkZ+gI44` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_afbfbcd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afbfbcd5c7d59929d0d54c8861039f42e275eb6465eadca3e5b3f59f9cfa6578"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-23 02:18:09"
  condition:
    hash.sha256(0, filesize) == "afbfbcd5c7d59929d0d54c8861039f42e275eb6465eadca3e5b3f59f9cfa6578"
}
```

### Sample 93: `94e4e60b2e45c761`

| Field | Value |
|---|---|
| SHA-256 | `94e4e60b2e45c761558b2233c89007c9f009da3ea4f5705fb3ddf92ae85c543c` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-23 02:18:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8a17642550d3ae08f956dc5aaafd750` |
| SHA-1 | `728c6b607480cbaa2eb048a5db670b97ec6ab10b` |
| SHA-256 | `94e4e60b2e45c761558b2233c89007c9f009da3ea4f5705fb3ddf92ae85c543c` |
| SHA3-384 | `746a427ebbd16b0498e4781b2d36ee0c13a4a5fd9b1b4840d91bf1144b0f5d9967b91c13145c4542f4580d625e7d2128` |
| TLSH | `T136B37D05B71C0987E1675EF03A3F37D1D3EDD9A021F4A685691EAB899272E330186ECD` |
| SSDEEP | `1536:9CuZK7sRMTvMcvdaPc52duVPYpGjz81d9Ez35pxd8PqlJqUuhyTtmVSlCpE3Ec:8ucpGPc52OPDodeXyU/TRjEc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_94e4e60b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94e4e60b2e45c761558b2233c89007c9f009da3ea4f5705fb3ddf92ae85c543c"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-23 02:18:06"
  condition:
    hash.sha256(0, filesize) == "94e4e60b2e45c761558b2233c89007c9f009da3ea4f5705fb3ddf92ae85c543c"
}
```

### Sample 94: `0dfe42a08535a49e`

| Field | Value |
|---|---|
| SHA-256 | `0dfe42a08535a49e045edf2845e3585d476ab4db7516b364d46cb695bd96cc7d` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-23 02:18:03` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dace3099b9f8be45c6b035d6cf14c34b` |
| SHA-1 | `d993b34c3b9d6e1ce3e53b07db829e22d34a377b` |
| SHA-256 | `0dfe42a08535a49e045edf2845e3585d476ab4db7516b364d46cb695bd96cc7d` |
| SHA3-384 | `8e78867977ea2e7caeb7b2a2ecf64ffa55a95e6559f680d612ed88551dc2939cedfc1cefd2fef1f79212f8189329210d` |
| TLSH | `T184B35C5ABD819B12D5C116BAFE1E52CE331317BCE3EE72125D246B20638786B0F7B506` |
| TELFHASH | `t1493115868b6819cd9fc54218c2dd7208add931f9271220a59fad97cf56436d1f034d3b` |
| SSDEEP | `3072:vt0QoEl7qAnlHhUs4i3mafdE37ljoWCW0w:F0QoCvnvUsPmaK5jo+0w` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_0dfe42a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0dfe42a08535a49e045edf2845e3585d476ab4db7516b364d46cb695bd96cc7d"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-23 02:18:03"
  condition:
    hash.sha256(0, filesize) == "0dfe42a08535a49e045edf2845e3585d476ab4db7516b364d46cb695bd96cc7d"
}
```

### Sample 95: `ff9c23708cc9b5e1`

| Field | Value |
|---|---|
| SHA-256 | `ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615` |
| Family label | `Snowlight` |
| File name | `ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615.elf` |
| File type | `elf` |
| First seen | `2026-12-23 02:17:58` |
| Reporter | `Tuxxin` |
| Tags | `elf, Snowlight` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6f02e77fd77e2d005ab2eeda2e58e4ec` |
| SHA-1 | `fec6c4f513f34d27a2f5ed3802672b730539ef06` |
| SHA-256 | `ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615` |
| SHA3-384 | `56d950d8b80950b220ca79e63cad8c0e2d87ac35f0677a32fcc37756ef10bfa24fe7b65344bb32756aad24d91287e7a4` |
| TLSH | `T116E17217E2E2CD32D8D4137E45930A1A223DC8659E83DF132E0C896D2E537DCBA72B56` |
| TELFHASH | `t112b09b025470515d9bf561781c2588971245c1a3c5415f505d51f7549a3f48d905cb55` |
| SSDEEP | `96:f6u6TiUBOUw3xJheuhik5Zz/cq/BK+M3mh/W785/f7kbalBgBi5pzBIQ:fEcbBJhAKZz/cl+M2x/fLbpziQ` |

#### Technical Assessment

- The sample is tracked as `Snowlight` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Snowlight_095_ff9c2370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615"
    family = "Snowlight"
    file_name = "ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:17:58"
  condition:
    hash.sha256(0, filesize) == "ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615"
}
```

### Sample 96: `0fd81e248beac7a2`

| Field | Value |
|---|---|
| SHA-256 | `0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e` |
| Family label | `unknown` |
| File name | `0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e.exe` |
| File type | `exe` |
| First seen | `2026-12-23 02:17:48` |
| Reporter | `Tuxxin` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `791c404407e9625cdb0e9a35a66e8a25` |
| SHA-1 | `a085b370f856cdb74add27822cafac6e69bbaba7` |
| SHA-256 | `0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e` |
| SHA3-384 | `1ec033b78896d70388360524bf23237e25a70221f4125a9c164d5920b5d80b6d6fa7d347394748d8aba456c99b9f67f5` |
| IMPHASH | `ed8b780a3ce7ca4aba78a21f6bc3d4e0` |
| TLSH | `T1C6863907FCA515E9C1ADD2348A76A123BBB17C494B3127D72B90F6242F36BD0ADB9350` |
| SSDEEP | `49152:wEUrEFHmZlo/hYUqS77U8pPpceJm1Jd55I4iWlnSa+UBR8hbAH0/sn/pvhV2yFr1:wEjFG/mdilSKnZ9QCnpKGK2E` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_096_0fd81e24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e"
    family = "unknown"
    file_name = "0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:17:48"
  condition:
    hash.sha256(0, filesize) == "0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e"
}
```

### Sample 97: `deecd1abc4e1bdf8`

| Field | Value |
|---|---|
| SHA-256 | `deecd1abc4e1bdf872e663261d51d29b68b590f69858aee6eebd4fddd85a3a36` |
| Family label | `Mirai` |
| File name | `.Sx86_64` |
| File type | `elf` |
| First seen | `2026-12-23 02:16:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6720453fbfd0dec03deeb5537ff11521` |
| SHA-1 | `2cd4082468d2ea3737161756a4e7670d9c23941b` |
| SHA-256 | `deecd1abc4e1bdf872e663261d51d29b68b590f69858aee6eebd4fddd85a3a36` |
| SHA3-384 | `54b6851ea4180de88954e552dc2e624621d08d346ca77c3be9faa0a3955cdc30b2c1cc3b69638ddc4ecf071f2ed5eead` |
| TLSH | `T162A34C42BA82A4FDC247C07087AFA526E9353C9512313E3F7B84FE342E75E611769B61` |
| TELFHASH | `t178314b7248ea35e492ebef22b312a0a59836296121f137f5e57b5cf3df51b821d71023` |
| SSDEEP | `1536:IghFb6RmSrWw403hGfCbgRAEETnTfFU83c+3XxfO4xy6JHmP6GUr/Xn:vrSJUCbEAEyTNU8Pxys/X` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_deecd1ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "deecd1abc4e1bdf872e663261d51d29b68b590f69858aee6eebd4fddd85a3a36"
    family = "Mirai"
    file_name = ".Sx86_64"
    file_type = "elf"
    first_seen = "2026-12-23 02:16:04"
  condition:
    hash.sha256(0, filesize) == "deecd1abc4e1bdf872e663261d51d29b68b590f69858aee6eebd4fddd85a3a36"
}
```

### Sample 98: `2a72b6662af11c49`

| Field | Value |
|---|---|
| SHA-256 | `2a72b6662af11c49a50b493c06aff083286e9a6c51cf786815fce6db5fb8638b` |
| Family label | `unknown` |
| File name | `xid` |
| File type | `sh` |
| First seen | `2026-12-23 02:14:09` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `873bdf9261df8c1917ac021356ec1711` |
| SHA-1 | `ab6abcbff84e1aa48924343521e32bc6671d8e95` |
| SHA-256 | `2a72b6662af11c49a50b493c06aff083286e9a6c51cf786815fce6db5fb8638b` |
| SHA3-384 | `da3b48157aaa087ac96f460f4e3c22172d055a031da6c1de6a4586c604af13e76e8fb84d794952b901f82954ee56da64` |
| TLSH | `T1D39164A6FDB48DB674CC403C268F619669420D3B48187D69708FF4A47F7C1A8B869BB1` |
| SSDEEP | `96:EGXl7rgxeVTqliXAeWaGGBZ8RnfNR75sy/WcifLOUZSM8:X7cxeVTqliXAeWn+yW1LP8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_2a72b666
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a72b6662af11c49a50b493c06aff083286e9a6c51cf786815fce6db5fb8638b"
    family = "unknown"
    file_name = "xid"
    file_type = "sh"
    first_seen = "2026-12-23 02:14:09"
  condition:
    hash.sha256(0, filesize) == "2a72b6662af11c49a50b493c06aff083286e9a6c51cf786815fce6db5fb8638b"
}
```

### Sample 99: `c647ce2b621d5caa`

| Field | Value |
|---|---|
| SHA-256 | `c647ce2b621d5caac211daf934a8081269323fbdbfb9d68fda37656ae4909520` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-23 02:14:06` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f5d058d2461da4c15ba3eed462e45653` |
| SHA-1 | `66e182035ef911ace0dc30d0e1a42c3eb71a1232` |
| SHA-256 | `c647ce2b621d5caac211daf934a8081269323fbdbfb9d68fda37656ae4909520` |
| SHA3-384 | `4447ddd3b59fb283759bcc4d8e076942313dc9e7d3a6498d1c5f46b14dcbed691137fc78de848d69fe508b9bfd1dfb3c` |
| TLSH | `T1E7A33A94FC919612CAC52677FF1E428D372717B8D3EA72039D296F20278B86B0E37552` |
| TELFHASH | `t1fbf05902ef70486967c6915945ddb012abe8b2ce312030aac8ec9b8bca417e5f27c709` |
| SSDEEP | `3072:BSx3uLCmE/3sP3ZvhyST68LYucEhsmEfwXOJ:BS6m/3sP3ZvkS4ucG7E4XOJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_c647ce2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c647ce2b621d5caac211daf934a8081269323fbdbfb9d68fda37656ae4909520"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-23 02:14:06"
  condition:
    hash.sha256(0, filesize) == "c647ce2b621d5caac211daf934a8081269323fbdbfb9d68fda37656ae4909520"
}
```

### Sample 100: `0963f6575fd6a9cb`

| Field | Value |
|---|---|
| SHA-256 | `0963f6575fd6a9cbed8500e550fa17ea32b2362b0063d45e5219c16ea08bd045` |
| Family label | `Mirai` |
| File name | `nklx86` |
| File type | `elf` |
| First seen | `2026-12-23 02:14:04` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `33e7066d4f244de78b85abb506ed791b` |
| SHA-1 | `3d265ed939897723bf3943bf15816a801a99e183` |
| SHA-256 | `0963f6575fd6a9cbed8500e550fa17ea32b2362b0063d45e5219c16ea08bd045` |
| SHA3-384 | `cb7538cf22cf3f36ce99b50bebd5b00eb7cc83af9bd4300f6c3acd8804694cef42eea502c130102eeffd22beb0be05de` |
| TLSH | `T17E938DC9E787D0F5E85609B0007BF7374B31E53D0054DA87D369ED36EC62902AA5ABAC` |
| TELFHASH | `t1c841c3f42e7648d4b7d0a802f60ea724ae29a73b282036d345b3553436dec53437bd38` |
| SSDEEP | `1536:GUCbrmmy6Le9xzSfBHFmkvU560h8SYdCX6iEvx5oY1LkeSe:GU4yrzSfBHFE5n8a67p5oYJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_100_0963f657
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0963f6575fd6a9cbed8500e550fa17ea32b2362b0063d45e5219c16ea08bd045"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-23 02:14:04"
  condition:
    hash.sha256(0, filesize) == "0963f6575fd6a9cbed8500e550fa17ea32b2362b0063d45e5219c16ea08bd045"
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
 * Generated: 2026-12-23T06:14:18.733697+00:00
 */

rule MalwareBazaar_unknown_001_40a5ca8a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86"
    family = "unknown"
    file_name = "40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86"
    file_type = "sh"
    first_seen = "2026-12-23 06:12:39"
  condition:
    hash.sha256(0, filesize) == "40a5ca8a8fd5319a3ee2eff2ecdef6b844195f62124ceac8a7a25f13bc817b86"
}

rule MalwareBazaar_unknown_002_a8551ee3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb"
    family = "unknown"
    file_name = "a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb"
    file_type = "sh"
    first_seen = "2026-12-23 06:11:39"
  condition:
    hash.sha256(0, filesize) == "a8551ee346c60ad383bb41d26ee4c910444ec6b5afb63b20d890b030fcbb82fb"
}

rule MalwareBazaar_unknown_003_e9db29d1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27"
    family = "unknown"
    file_name = "e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27"
    file_type = "sh"
    first_seen = "2026-12-23 06:07:39"
  condition:
    hash.sha256(0, filesize) == "e9db29d1ee8d6e8a2b42828f7f5860aa7ba0790d0e8d90e49b9d28e326177d27"
}

rule MalwareBazaar_unknown_004_916b7ba1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "916b7ba1e0425bf496ed5ea8a79e96dc18375cd7b806a306b8bfbc33b35f3954"
    family = "unknown"
    file_name = "44682ba2a22b545642ac66421d7638f9496d9fc2e9215198d78f10b2f552cd27.zip"
    file_type = "zip"
    first_seen = "2026-12-23 06:04:25"
  condition:
    hash.sha256(0, filesize) == "916b7ba1e0425bf496ed5ea8a79e96dc18375cd7b806a306b8bfbc33b35f3954"
}

rule MalwareBazaar_Mirai_005_3b8bf2b0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b8bf2b0fa8f62f4918ced470a39ec981c728d57cab120f8959cd7584f1091a4"
    family = "Mirai"
    file_name = "boatnet.ppc"
    file_type = "elf"
    first_seen = "2026-12-23 05:58:10"
  condition:
    hash.sha256(0, filesize) == "3b8bf2b0fa8f62f4918ced470a39ec981c728d57cab120f8959cd7584f1091a4"
}

rule MalwareBazaar_Mirai_006_9e74d3f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e74d3f91ff9317c3c36de53ee735b43aa3a428d65a43c0bf53a89a447dd2f26"
    family = "Mirai"
    file_name = "boatnet.mips"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:27"
  condition:
    hash.sha256(0, filesize) == "9e74d3f91ff9317c3c36de53ee735b43aa3a428d65a43c0bf53a89a447dd2f26"
}

rule MalwareBazaar_Mirai_007_5bff4ccd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bff4ccdf95c6e53ab23e6d81d236b05253e38c5bb352018356fd31a9039dea1"
    family = "Mirai"
    file_name = "boatnet.arm7"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:24"
  condition:
    hash.sha256(0, filesize) == "5bff4ccdf95c6e53ab23e6d81d236b05253e38c5bb352018356fd31a9039dea1"
}

rule MalwareBazaar_Mirai_008_c8153451
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8153451588d38c0d3e40883de3db9664f03835f2934d9c5f0c0657ea42ad41c"
    family = "Mirai"
    file_name = "boatnet.x86"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:22"
  condition:
    hash.sha256(0, filesize) == "c8153451588d38c0d3e40883de3db9664f03835f2934d9c5f0c0657ea42ad41c"
}

rule MalwareBazaar_Mirai_009_44ca11f2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44ca11f23d128fbb456b2747ada8acf6c3303ea36a087afbebbd67679eb6a1a2"
    family = "Mirai"
    file_name = "boatnet.x86_64"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:19"
  condition:
    hash.sha256(0, filesize) == "44ca11f23d128fbb456b2747ada8acf6c3303ea36a087afbebbd67679eb6a1a2"
}

rule MalwareBazaar_Mirai_010_5bb3bdb5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5bb3bdb5a0e672b58e5818bd49d49844acaab1e1dbe3312593dec5355b7ad1b3"
    family = "Mirai"
    file_name = "boatnet.mpsl"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:17"
  condition:
    hash.sha256(0, filesize) == "5bb3bdb5a0e672b58e5818bd49d49844acaab1e1dbe3312593dec5355b7ad1b3"
}

rule MalwareBazaar_Mirai_011_07856d5f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "07856d5f4e2fb78b2ba07ae5d10b3bb07674acfb3c9577f938a4244b0d71d7ef"
    family = "Mirai"
    file_name = "boatnet.arm"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:14"
  condition:
    hash.sha256(0, filesize) == "07856d5f4e2fb78b2ba07ae5d10b3bb07674acfb3c9577f938a4244b0d71d7ef"
}

rule MalwareBazaar_Mirai_012_71bbce08
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "71bbce08abbafdd03674a6b943ed59741c7b24d82ffe04d00de69a836425f2a8"
    family = "Mirai"
    file_name = "boatnet.arm6"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:11"
  condition:
    hash.sha256(0, filesize) == "71bbce08abbafdd03674a6b943ed59741c7b24d82ffe04d00de69a836425f2a8"
}

rule MalwareBazaar_Mirai_013_c5156dfe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c5156dfe72d5fe7e477c34d5bc405f18d1dd6619feb29a3e09b66221eeef7770"
    family = "Mirai"
    file_name = "boatnet.sh4"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:09"
  condition:
    hash.sha256(0, filesize) == "c5156dfe72d5fe7e477c34d5bc405f18d1dd6619feb29a3e09b66221eeef7770"
}

rule MalwareBazaar_Mirai_014_315beb37
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "315beb37cf11bbdf47fbe8984df813594b081cc2d5535ba7151f8a90806bd742"
    family = "Mirai"
    file_name = "boatnet.m68k"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:06"
  condition:
    hash.sha256(0, filesize) == "315beb37cf11bbdf47fbe8984df813594b081cc2d5535ba7151f8a90806bd742"
}

rule MalwareBazaar_Mirai_015_5e4d4b7c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e4d4b7c71fe02998303d48e7b4ec97d92213352e8c2878f88a06172a43de3af"
    family = "Mirai"
    file_name = "boatnet.arm5"
    file_type = "elf"
    first_seen = "2026-12-23 05:57:04"
  condition:
    hash.sha256(0, filesize) == "5e4d4b7c71fe02998303d48e7b4ec97d92213352e8c2878f88a06172a43de3af"
}

rule MalwareBazaar_WARDENStealer_016_a018b131
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a018b131145ea9bee9c3ed7055909c8fa7ea1f0691f4594cb46aa47aff5969cc"
    family = "WARDENStealer"
    file_name = "MpClient.dll"
    file_type = "exe"
    first_seen = "2026-12-23 05:42:20"
  condition:
    hash.sha256(0, filesize) == "a018b131145ea9bee9c3ed7055909c8fa7ea1f0691f4594cb46aa47aff5969cc"
}

rule MalwareBazaar_unknown_017_2bf452e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2bf452e908e159375e86beac7217cc9f3c4ebe31b56ddef74c6f4ed3582255d0"
    family = "unknown"
    file_name = "macho_2bf452e908e1.bin"
    file_type = "macho"
    first_seen = "2026-12-23 05:41:39"
  condition:
    hash.sha256(0, filesize) == "2bf452e908e159375e86beac7217cc9f3c4ebe31b56ddef74c6f4ed3582255d0"
}

rule MalwareBazaar_unknown_018_3a88d307
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3a88d307c5a6c9999c01387098b77f9224458e75bd1dddf02b939e72df8b3b72"
    family = "unknown"
    file_name = "md5001000050696.tmp"
    file_type = "exe"
    first_seen = "2026-12-23 05:30:47"
  condition:
    hash.sha256(0, filesize) == "3a88d307c5a6c9999c01387098b77f9224458e75bd1dddf02b939e72df8b3b72"
}

rule MalwareBazaar_unknown_019_98e02b0e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98e02b0ed5b9c6cd7c96a833019d7ed6770f17d1b1c4073b162102bdddd52555"
    family = "unknown"
    file_name = "stage1_98e02b0ed5b9.zsh"
    file_type = "zsh"
    first_seen = "2026-12-23 05:29:28"
  condition:
    hash.sha256(0, filesize) == "98e02b0ed5b9c6cd7c96a833019d7ed6770f17d1b1c4073b162102bdddd52555"
}

rule MalwareBazaar_unknown_020_495a6cd4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "495a6cd4e425c34a3286f50e3d06246cd5f5fe6ec81be1085aebf7ee5a4a4f2c"
    family = "unknown"
    file_name = "fuck_niggers_29.hta"
    file_type = "hta"
    first_seen = "2026-12-23 05:15:04"
  condition:
    hash.sha256(0, filesize) == "495a6cd4e425c34a3286f50e3d06246cd5f5fe6ec81be1085aebf7ee5a4a4f2c"
}

rule MalwareBazaar_unknown_021_b0f613fc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d"
    family = "unknown"
    file_name = "b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d"
    file_type = "gz"
    first_seen = "2026-12-23 05:05:46"
  condition:
    hash.sha256(0, filesize) == "b0f613fc8bbc2d284eaa32b418c48fa3b120b32421a7f5cb0aa69fb0aaa8c36d"
}

rule MalwareBazaar_unknown_022_ef6c5a51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef6c5a51d07b6e6bfe33a26be209ebe6a43ba8f4e087bbb5a53ee91051615284"
    family = "unknown"
    file_name = "mips"
    file_type = "elf"
    first_seen = "2026-12-23 04:56:03"
  condition:
    hash.sha256(0, filesize) == "ef6c5a51d07b6e6bfe33a26be209ebe6a43ba8f4e087bbb5a53ee91051615284"
}

rule MalwareBazaar_unknown_023_b94b195f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd"
    family = "unknown"
    file_name = "b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd"
    file_type = "elf"
    first_seen = "2026-12-23 04:27:06"
  condition:
    hash.sha256(0, filesize) == "b94b195f5c0e9290b3cd411965caddb9566b06047262a98d2d636309cc28f7bd"
}

rule MalwareBazaar_CoinMiner_024_b81764a3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f"
    family = "CoinMiner"
    file_name = "b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f"
    file_type = "exe"
    first_seen = "2026-12-23 04:27:02"
  condition:
    hash.sha256(0, filesize) == "b81764a312c50c87c7e65391037eaa76ce111a358c6c6db22d653dfbe6564d6f"
}

rule MalwareBazaar_unknown_025_f5aedaef
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f5aedaef22db7f4737dab0773feafc63469bdaf2115c3c67eda6cc006eb41230"
    family = "unknown"
    file_name = "7-Eleven.apk"
    file_type = "apk"
    first_seen = "2026-12-23 04:26:43"
  condition:
    hash.sha256(0, filesize) == "f5aedaef22db7f4737dab0773feafc63469bdaf2115c3c67eda6cc006eb41230"
}

rule MalwareBazaar_njrat_026_a958157f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a958157f567d3ae6b41475dd3778334720ef477d48d0f390eda488eec0789ec5"
    family = "njrat"
    file_name = "01cdf9fbc0f0af9e73a93241b6b9d4ca.exe"
    file_type = "exe"
    first_seen = "2026-12-23 04:05:08"
  condition:
    hash.sha256(0, filesize) == "a958157f567d3ae6b41475dd3778334720ef477d48d0f390eda488eec0789ec5"
}

rule MalwareBazaar_unknown_027_94811220
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151"
    family = "unknown"
    file_name = "94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151"
    file_type = "elf"
    first_seen = "2026-12-23 04:03:29"
  condition:
    hash.sha256(0, filesize) == "94811220cec04fd904236ccb893066bb151514a889ae3008e48d9a36ca45c151"
}

rule MalwareBazaar_unknown_028_d522bd93
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d522bd93b4e5bbecbedde2a5f36cad96c9dc90167d8b6be2a3ebe0dedde51b80"
    family = "unknown"
    file_name = "macho_d522bd93b4e5.bin"
    file_type = "macho"
    first_seen = "2026-12-23 03:56:21"
  condition:
    hash.sha256(0, filesize) == "d522bd93b4e5bbecbedde2a5f36cad96c9dc90167d8b6be2a3ebe0dedde51b80"
}

rule MalwareBazaar_unknown_029_658afc31
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "658afc31a20c4aae8423e1298c8bfdcf3112d2c1d4fd0725ad9c0728edb59ae7"
    family = "unknown"
    file_name = "macho_658afc31a20c.bin"
    file_type = "macho"
    first_seen = "2026-12-23 03:54:59"
  condition:
    hash.sha256(0, filesize) == "658afc31a20c4aae8423e1298c8bfdcf3112d2c1d4fd0725ad9c0728edb59ae7"
}

rule MalwareBazaar_WannaCry_030_eb7ce3e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7"
    family = "WannaCry"
    file_name = "eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7"
    file_type = "dll"
    first_seen = "2026-12-23 03:48:05"
  condition:
    hash.sha256(0, filesize) == "eb7ce3e1f68bf17919318821554aa16e1a26d3982e0136c15e17d26eb9443ea7"
}

rule MalwareBazaar_CoinMiner_031_f1eaca96
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1eaca9652cc9707113245eadd675aae105b27ae4e04c2df16dc8e47815c3c6e"
    family = "CoinMiner"
    file_name = "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
    file_type = "exe"
    first_seen = "2026-12-23 03:27:17"
  condition:
    hash.sha256(0, filesize) == "f1eaca9652cc9707113245eadd675aae105b27ae4e04c2df16dc8e47815c3c6e"
}

rule MalwareBazaar_CoinMiner_032_91f5a1cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
    family = "CoinMiner"
    file_name = "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
    file_type = "exe"
    first_seen = "2026-12-23 03:26:53"
  condition:
    hash.sha256(0, filesize) == "91f5a1cbccb2e094527ca6c79a680ffc0ed249878c016977e402ad04339e8e52"
}

rule MalwareBazaar_Mirai_033_98e45a94
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543"
    family = "Mirai"
    file_name = "98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543"
    file_type = "elf"
    first_seen = "2026-12-23 03:26:48"
  condition:
    hash.sha256(0, filesize) == "98e45a94a02ee68846fb694294fe1cb65e838e57f67e740eb69734549c8e1543"
}

rule MalwareBazaar_Prometei_034_f4b0ca0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f4b0ca0cba93d75e65aeb64668cb3fb1a6ee875d05abcc6e6917d7979168f85a"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 03:14:03"
  condition:
    hash.sha256(0, filesize) == "f4b0ca0cba93d75e65aeb64668cb3fb1a6ee875d05abcc6e6917d7979168f85a"
}

rule MalwareBazaar_RemusStealer_035_527d4e14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "527d4e14d4693e141bb9434b7ba8240d109f69b4533fb7e140d90669cbb9ed55"
    family = "RemusStealer"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:13:51"
  condition:
    hash.sha256(0, filesize) == "527d4e14d4693e141bb9434b7ba8240d109f69b4533fb7e140d90669cbb9ed55"
}

rule MalwareBazaar_unknown_036_316be10e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a"
    family = "unknown"
    file_name = "316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a.bin"
    file_type = "macho"
    first_seen = "2026-12-23 03:06:30"
  condition:
    hash.sha256(0, filesize) == "316be10e1150a624614cdbf5523b080638b3d8204ed7435931127e1879db3d4a"
}

rule MalwareBazaar_unknown_037_6b092418
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9"
    family = "unknown"
    file_name = "6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:04:07"
  condition:
    hash.sha256(0, filesize) == "6b092418151ebe29d28c1330054db2ed3db5ed8061d8d0a0723362693a4090f9"
}

rule MalwareBazaar_unknown_038_d812284a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e"
    family = "unknown"
    file_name = "d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:27"
  condition:
    hash.sha256(0, filesize) == "d812284a73bf4c6d2a51c87b192e6dea5181ebf40458ff53391026826c90714e"
}

rule MalwareBazaar_unknown_039_6ca88b01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee"
    family = "unknown"
    file_name = "6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:23"
  condition:
    hash.sha256(0, filesize) == "6ca88b01d345464c7991ec3541add896a87e1791bbdb4704dc07ab5ade0f7dee"
}

rule MalwareBazaar_unknown_040_2d96a019
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d"
    family = "unknown"
    file_name = "2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:18"
  condition:
    hash.sha256(0, filesize) == "2d96a019c3fa7be55268a90fc004aa5121fe39fb7c430c386b39efc6be17115d"
}

rule MalwareBazaar_VShell_041_515ab9ad
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80"
    family = "VShell"
    file_name = "515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:13"
  condition:
    hash.sha256(0, filesize) == "515ab9adf26122daef7e455f29dbe3ac30c08a8ab4d1f7588c09f3c38400de80"
}

rule MalwareBazaar_QuasarRAT_042_3711b5a7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9"
    family = "QuasarRAT"
    file_name = "3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:03:08"
  condition:
    hash.sha256(0, filesize) == "3711b5a7aa15b4f0a1f7f8d919905384b77ced9112a548fffdae6c5a6222f6b9"
}

rule MalwareBazaar_QuasarRAT_043_628722b2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927"
    family = "QuasarRAT"
    file_name = "628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927.exe"
    file_type = "exe"
    first_seen = "2026-12-23 03:02:14"
  condition:
    hash.sha256(0, filesize) == "628722b21442e5fb57ada52adfd22ac50b19d2ca1424ebcf677014998882f927"
}

rule MalwareBazaar_unknown_044_303aec4a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6"
    family = "unknown"
    file_name = "303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:59:13"
  condition:
    hash.sha256(0, filesize) == "303aec4ab66f1b5fb0ff7cf0ece6dd8fa6d320ed7687c052b4604a373743d3d6"
}

rule MalwareBazaar_CobaltStrike_045_7a62cf47
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee"
    family = "CobaltStrike"
    file_name = "7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:58:11"
  condition:
    hash.sha256(0, filesize) == "7a62cf47d03d5e3955de9539ef693995c58b5a7da82f62bb3b80936bab0959ee"
}

rule MalwareBazaar_Mirai_046_04e13b0d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9"
    family = "Mirai"
    file_name = "04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:58:05"
  condition:
    hash.sha256(0, filesize) == "04e13b0d3fbb46694650de7eb782723a7cae5581fdbca36c9f64d604889e0ad9"
}

rule MalwareBazaar_unknown_047_671d8c70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371"
    family = "unknown"
    file_name = "671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:53:57"
  condition:
    hash.sha256(0, filesize) == "671d8c70f9ecdc6f87dd80a526bff7cc7a0d17ed31f164cf5fe4c52764c1d371"
}

rule MalwareBazaar_Meterpreter_048_76c04a0a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a"
    family = "Meterpreter"
    file_name = "76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:49:09"
  condition:
    hash.sha256(0, filesize) == "76c04a0a85e9c8c14bf5d0ee4022e95a7b3cfa9a21782087d4b0194ca265765a"
}

rule MalwareBazaar_unknown_049_4e910308
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb"
    family = "unknown"
    file_name = "4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:49:00"
  condition:
    hash.sha256(0, filesize) == "4e910308cede954d9981552a919951529b0d5a5415cc6c212cad67ede40e58fb"
}

rule MalwareBazaar_unknown_050_5abaed14
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5abaed14164005d872896de534a03d18aaae46445c932d657a4cda26da113150"
    family = "unknown"
    file_name = "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:48:21"
  condition:
    hash.sha256(0, filesize) == "5abaed14164005d872896de534a03d18aaae46445c932d657a4cda26da113150"
}

rule MalwareBazaar_unknown_051_5122c014
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c"
    family = "unknown"
    file_name = "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:48:02"
  condition:
    hash.sha256(0, filesize) == "5122c01460348998afd64f3db5d840d454c28513b9147d392414c6d8462db38c"
}

rule MalwareBazaar_unknown_052_7ffe8632
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ffe8632209bf591451916f7ef8c5e20b92e7fd55a6e70887ccafed9cd1fa217"
    family = "unknown"
    file_name = "radC75D9.tmp.ps1"
    file_type = "ps1"
    first_seen = "2026-12-23 02:46:57"
  condition:
    hash.sha256(0, filesize) == "7ffe8632209bf591451916f7ef8c5e20b92e7fd55a6e70887ccafed9cd1fa217"
}

rule MalwareBazaar_unknown_053_5c4378e3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1"
    family = "unknown"
    file_name = "5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:46:25"
  condition:
    hash.sha256(0, filesize) == "5c4378e39e4a01031560e3af04c444405f3fffc843bfb66467a629a9d4c16ae1"
}

rule MalwareBazaar_Snowlight_054_d906f868
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165"
    family = "Snowlight"
    file_name = "d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:46:20"
  condition:
    hash.sha256(0, filesize) == "d906f868d92cdc2d050c615644191cc3bfc2c9311a94043ecdc9f721e8e3e165"
}

rule MalwareBazaar_unknown_055_9e996722
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f"
    family = "unknown"
    file_name = "9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f.msi"
    file_type = "msi"
    first_seen = "2026-12-23 02:46:12"
  condition:
    hash.sha256(0, filesize) == "9e9967223a6daa2bd93aa58326deae5b59670da4ad3ccb074143404f0606ee2f"
}

rule MalwareBazaar_Amadey_056_d87fd40a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d"
    family = "Amadey"
    file_name = "d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:43:03"
  condition:
    hash.sha256(0, filesize) == "d87fd40aa71d4f7ecc0a56a90c3050f34b9b895ad0885009a76398aab3a46b0d"
}

rule MalwareBazaar_unknown_057_a2f2a254
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8"
    family = "unknown"
    file_name = "a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:42:57"
  condition:
    hash.sha256(0, filesize) == "a2f2a2549f8460d42a86615c19906f2c53407612f926a6475fa9ce52f36cc8b8"
}

rule MalwareBazaar_unknown_058_463f6d0b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109"
    family = "unknown"
    file_name = "463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:41:44"
  condition:
    hash.sha256(0, filesize) == "463f6d0bae38e03e6bcfd0b482f695be0d356f9a7ce20c6c1eac96e3b0ccd109"
}

rule MalwareBazaar_Snowlight_059_58d5d51f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86"
    family = "Snowlight"
    file_name = "58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:41:39"
  condition:
    hash.sha256(0, filesize) == "58d5d51f36168676cce68874d6aa1dfe96956eac66c3b01fd1c0661abeb85f86"
}

rule MalwareBazaar_Prometei_060_776d97a6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "776d97a611b8560be8acfee3a830aabd8beffa67523c7e38a221e50dcbac9b5c"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:40:04"
  condition:
    hash.sha256(0, filesize) == "776d97a611b8560be8acfee3a830aabd8beffa67523c7e38a221e50dcbac9b5c"
}

rule MalwareBazaar_unknown_061_e86e78f6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3"
    family = "unknown"
    file_name = "e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3.bin"
    file_type = "gz"
    first_seen = "2026-12-23 02:37:37"
  condition:
    hash.sha256(0, filesize) == "e86e78f63d013a521dfa71b51a1f677df9d94a2846c2c72a916f5180e2c6d2c3"
}

rule MalwareBazaar_unknown_062_3548922c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3548922c0e0efe8a933529b5b951981315be508483509d3507ace7d9949b6917"
    family = "unknown"
    file_name = "Setup.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:36:57"
  condition:
    hash.sha256(0, filesize) == "3548922c0e0efe8a933529b5b951981315be508483509d3507ace7d9949b6917"
}

rule MalwareBazaar_unknown_063_c0e148cf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c0e148cff173ae30579858adf123fd0d8a102b60dc3130c304d4df1fc0708a0f"
    family = "unknown"
    file_name = "macho_c0e148cff173.bin"
    file_type = "macho"
    first_seen = "2026-12-23 02:36:50"
  condition:
    hash.sha256(0, filesize) == "c0e148cff173ae30579858adf123fd0d8a102b60dc3130c304d4df1fc0708a0f"
}

rule MalwareBazaar_unknown_064_0efb8679
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d"
    family = "unknown"
    file_name = "0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:36:43"
  condition:
    hash.sha256(0, filesize) == "0efb86796548ab1466634b4bcf7550c16d827ecd383ded8acb36ee913c162e2d"
}

rule MalwareBazaar_unknown_065_6c21019c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917"
    family = "unknown"
    file_name = "6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:36:37"
  condition:
    hash.sha256(0, filesize) == "6c21019cb3bc82476bf79a54113019adddcd71292fb586ecfcfe740cdf8ff917"
}

rule MalwareBazaar_unknown_066_02a4281e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "02a4281e384f432f7fd33758edd40479de14a0ae75cb28c713fe64d76954cf02"
    family = "unknown"
    file_name = "macho_02a4281e384f.bin"
    file_type = "macho"
    first_seen = "2026-12-23 02:35:25"
  condition:
    hash.sha256(0, filesize) == "02a4281e384f432f7fd33758edd40479de14a0ae75cb28c713fe64d76954cf02"
}

rule MalwareBazaar_Prometei_067_4ba87ed5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4ba87ed55c74e64c0ed882eae5c6a424c25e242230c11abfca268fe4dfa4126e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:35:04"
  condition:
    hash.sha256(0, filesize) == "4ba87ed55c74e64c0ed882eae5c6a424c25e242230c11abfca268fe4dfa4126e"
}

rule MalwareBazaar_unknown_068_592b2cf3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c"
    family = "unknown"
    file_name = "592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:33:58"
  condition:
    hash.sha256(0, filesize) == "592b2cf3d8b075eee851e904a5b9af968a9880e8e1d1597faa0f42aa6851722c"
}

rule MalwareBazaar_unknown_069_ba8e6656
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ba8e6656db3e10d9d248d162e6f8dff01d430ecc8a84bb837f2734188cc39147"
    family = "unknown"
    file_name = "agent"
    file_type = "elf"
    first_seen = "2026-12-23 02:33:05"
  condition:
    hash.sha256(0, filesize) == "ba8e6656db3e10d9d248d162e6f8dff01d430ecc8a84bb837f2734188cc39147"
}

rule MalwareBazaar_unknown_070_dc74e4dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc74e4dd3ffc330dbb9a47cd8f64f4c23baab733fe54fa802c3f3535f3619ba7"
    family = "unknown"
    file_name = "xid"
    file_type = "sh"
    first_seen = "2026-12-23 02:32:07"
  condition:
    hash.sha256(0, filesize) == "dc74e4dd3ffc330dbb9a47cd8f64f4c23baab733fe54fa802c3f3535f3619ba7"
}

rule MalwareBazaar_Prometei_071_57189f23
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "57189f231eea400144354ac33ae1a771bd95fc539ad5649bf2795654f7f50f34"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:32:04"
  condition:
    hash.sha256(0, filesize) == "57189f231eea400144354ac33ae1a771bd95fc539ad5649bf2795654f7f50f34"
}

rule MalwareBazaar_unknown_072_d667caa1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510"
    family = "unknown"
    file_name = "d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510.bin"
    file_type = "elf"
    first_seen = "2026-12-23 02:29:31"
  condition:
    hash.sha256(0, filesize) == "d667caa137ffe5dbe9329d41eef84d21033730ebba6b854e8a9ac6abecc69510"
}

rule MalwareBazaar_unknown_073_612fb1f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878"
    family = "unknown"
    file_name = "612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:28:55"
  condition:
    hash.sha256(0, filesize) == "612fb1f57975e589123badc8255e7c7634ce66b8dabc3ae52495d39a25373878"
}

rule MalwareBazaar_ConnectWise_074_92b422fb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5"
    family = "ConnectWise"
    file_name = "92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5.msi"
    file_type = "msi"
    first_seen = "2026-12-23 02:27:53"
  condition:
    hash.sha256(0, filesize) == "92b422fb61ae6998c3ba6fcea3d148f58fa33f5f4752a016ac43e795eec77dc5"
}

rule MalwareBazaar_unknown_075_a2061c34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd"
    family = "unknown"
    file_name = "a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:26:42"
  condition:
    hash.sha256(0, filesize) == "a2061c349aab6cc6d48f11548ec78621772420d64959f06040634ff46e2152bd"
}

rule MalwareBazaar_unknown_076_ebe75f15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557"
    family = "unknown"
    file_name = "ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:26:36"
  condition:
    hash.sha256(0, filesize) == "ebe75f15fbb25a235968fb546d520b17e2f8f04a403117716dfb98b5bcc8e557"
}

rule MalwareBazaar_ConnectWise_077_1c1e51cb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1"
    family = "ConnectWise"
    file_name = "1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:26:29"
  condition:
    hash.sha256(0, filesize) == "1c1e51cb6b89c621af91c7f4fa7cda311b2dc3252c30ee18156f2f49b911d5e1"
}

rule MalwareBazaar_unknown_078_d3f0abc0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3f0abc0c574935e8eefbaea49a93c1cebf4c155d8cf9a0f1d2af2d320f21a67"
    family = "unknown"
    file_name = "su9wyp.sh"
    file_type = "sh"
    first_seen = "2026-12-23 02:26:08"
  condition:
    hash.sha256(0, filesize) == "d3f0abc0c574935e8eefbaea49a93c1cebf4c155d8cf9a0f1d2af2d320f21a67"
}

rule MalwareBazaar_unknown_079_0c2182f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0c2182f7920f8621ac0b496126132395d03e05d552fff924386478109c4ff0af"
    family = "unknown"
    file_name = "don12089.hta"
    file_type = "hta"
    first_seen = "2026-12-23 02:26:06"
  condition:
    hash.sha256(0, filesize) == "0c2182f7920f8621ac0b496126132395d03e05d552fff924386478109c4ff0af"
}

rule MalwareBazaar_Prometei_080_6bcc8ec4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6bcc8ec457416aa2feceb2cd8a792087141d068f637e62ed14fcca182ea95fae"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-23 02:26:03"
  condition:
    hash.sha256(0, filesize) == "6bcc8ec457416aa2feceb2cd8a792087141d068f637e62ed14fcca182ea95fae"
}

rule MalwareBazaar_unknown_081_63f6603a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba"
    family = "unknown"
    file_name = "63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:24:00"
  condition:
    hash.sha256(0, filesize) == "63f6603a27e5ca7b0fa4c344833271f0e01e1835ee712ce2e9d31f80dd4bc4ba"
}

rule MalwareBazaar_ConnectWise_082_296bf7cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6"
    family = "ConnectWise"
    file_name = "296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6.msi"
    file_type = "msi"
    first_seen = "2026-12-23 02:23:52"
  condition:
    hash.sha256(0, filesize) == "296bf7cda61d5062749af43929921b051525299e7dcdd32a1f437f4d26b5d7b6"
}

rule MalwareBazaar_unknown_083_3010ec70
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3010ec70db5e36919bfc28e7bf21dc59f36da73357de3149f7fc8db2cb434dce"
    family = "unknown"
    file_name = "nomp"
    file_type = "sh"
    first_seen = "2026-12-23 02:23:03"
  condition:
    hash.sha256(0, filesize) == "3010ec70db5e36919bfc28e7bf21dc59f36da73357de3149f7fc8db2cb434dce"
}

rule MalwareBazaar_unknown_084_9fd8c903
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e"
    family = "unknown"
    file_name = "9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:22:57"
  condition:
    hash.sha256(0, filesize) == "9fd8c903f419948dbb2836d32e61668fecfed11395be0845c36ff3d31c14426e"
}

rule MalwareBazaar_QuasarRAT_085_69868a3c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc"
    family = "QuasarRAT"
    file_name = "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:22:49"
  condition:
    hash.sha256(0, filesize) == "69868a3cdcd0f602767342252347f54ff9372bba9a67e4b01d09be785d5048dc"
}

rule MalwareBazaar_unknown_086_18abc06e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac"
    family = "unknown"
    file_name = "18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac.bin"
    file_type = "elf"
    first_seen = "2026-12-23 02:22:25"
  condition:
    hash.sha256(0, filesize) == "18abc06e33338abbf9b9543c1abca5679735c108d1bad330c940470077868dac"
}

rule MalwareBazaar_unknown_087_04489d13
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04489d138a8a359cbe137ad068dd0754a28bda0105c087629f6001acbffc5f4b"
    family = "unknown"
    file_name = "fuck_niggers_25.hta"
    file_type = "hta"
    first_seen = "2026-12-23 02:21:04"
  condition:
    hash.sha256(0, filesize) == "04489d138a8a359cbe137ad068dd0754a28bda0105c087629f6001acbffc5f4b"
}

rule MalwareBazaar_unknown_088_0b05e856
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0b05e856051da7165404f53d64be8123c61d7e5fd86c0c3a5d0576ea5b026fcc"
    family = "unknown"
    file_name = "e03352257e1a.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:20:48"
  condition:
    hash.sha256(0, filesize) == "0b05e856051da7165404f53d64be8123c61d7e5fd86c0c3a5d0576ea5b026fcc"
}

rule MalwareBazaar_unknown_089_00c23b59
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "00c23b59156f1a25a9887f314f2c97737309af0041a9bdf4d8ae2f46afcf915d"
    family = "unknown"
    file_name = "00c23b59156f.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:20:39"
  condition:
    hash.sha256(0, filesize) == "00c23b59156f1a25a9887f314f2c97737309af0041a9bdf4d8ae2f46afcf915d"
}

rule MalwareBazaar_Mirai_090_2c862279
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2c862279cc9a3e9ea98740911a5a19158cbaefc85451cf28e05dcc1e293092db"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-23 02:19:06"
  condition:
    hash.sha256(0, filesize) == "2c862279cc9a3e9ea98740911a5a19158cbaefc85451cf28e05dcc1e293092db"
}

rule MalwareBazaar_unknown_091_1cb59af0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1cb59af0f7ffa02dc62517a115ecb1b6dfa9f03bb4b4c225940a697519ed1df3"
    family = "unknown"
    file_name = "fuck_niggers_39.hta"
    file_type = "hta"
    first_seen = "2026-12-23 02:18:11"
  condition:
    hash.sha256(0, filesize) == "1cb59af0f7ffa02dc62517a115ecb1b6dfa9f03bb4b4c225940a697519ed1df3"
}

rule MalwareBazaar_Mirai_092_afbfbcd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "afbfbcd5c7d59929d0d54c8861039f42e275eb6465eadca3e5b3f59f9cfa6578"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-23 02:18:09"
  condition:
    hash.sha256(0, filesize) == "afbfbcd5c7d59929d0d54c8861039f42e275eb6465eadca3e5b3f59f9cfa6578"
}

rule MalwareBazaar_Mirai_093_94e4e60b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "94e4e60b2e45c761558b2233c89007c9f009da3ea4f5705fb3ddf92ae85c543c"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-23 02:18:06"
  condition:
    hash.sha256(0, filesize) == "94e4e60b2e45c761558b2233c89007c9f009da3ea4f5705fb3ddf92ae85c543c"
}

rule MalwareBazaar_Mirai_094_0dfe42a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0dfe42a08535a49e045edf2845e3585d476ab4db7516b364d46cb695bd96cc7d"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-23 02:18:03"
  condition:
    hash.sha256(0, filesize) == "0dfe42a08535a49e045edf2845e3585d476ab4db7516b364d46cb695bd96cc7d"
}

rule MalwareBazaar_Snowlight_095_ff9c2370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615"
    family = "Snowlight"
    file_name = "ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615.elf"
    file_type = "elf"
    first_seen = "2026-12-23 02:17:58"
  condition:
    hash.sha256(0, filesize) == "ff9c23708cc9b5e17bd5cf9fe07d8a5244631d6ae13ce8cf2f81497a4b003615"
}

rule MalwareBazaar_unknown_096_0fd81e24
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e"
    family = "unknown"
    file_name = "0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e.exe"
    file_type = "exe"
    first_seen = "2026-12-23 02:17:48"
  condition:
    hash.sha256(0, filesize) == "0fd81e248beac7a2218835f1416b2fabd6f5cdbd2cece584ab76a4dd913e333e"
}

rule MalwareBazaar_Mirai_097_deecd1ab
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "deecd1abc4e1bdf872e663261d51d29b68b590f69858aee6eebd4fddd85a3a36"
    family = "Mirai"
    file_name = ".Sx86_64"
    file_type = "elf"
    first_seen = "2026-12-23 02:16:04"
  condition:
    hash.sha256(0, filesize) == "deecd1abc4e1bdf872e663261d51d29b68b590f69858aee6eebd4fddd85a3a36"
}

rule MalwareBazaar_unknown_098_2a72b666
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a72b6662af11c49a50b493c06aff083286e9a6c51cf786815fce6db5fb8638b"
    family = "unknown"
    file_name = "xid"
    file_type = "sh"
    first_seen = "2026-12-23 02:14:09"
  condition:
    hash.sha256(0, filesize) == "2a72b6662af11c49a50b493c06aff083286e9a6c51cf786815fce6db5fb8638b"
}

rule MalwareBazaar_Mirai_099_c647ce2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c647ce2b621d5caac211daf934a8081269323fbdbfb9d68fda37656ae4909520"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-23 02:14:06"
  condition:
    hash.sha256(0, filesize) == "c647ce2b621d5caac211daf934a8081269323fbdbfb9d68fda37656ae4909520"
}

rule MalwareBazaar_Mirai_100_0963f657
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0963f6575fd6a9cbed8500e550fa17ea32b2362b0063d45e5219c16ea08bd045"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-23 02:14:04"
  condition:
    hash.sha256(0, filesize) == "0963f6575fd6a9cbed8500e550fa17ea32b2362b0063d45e5219c16ea08bd045"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
