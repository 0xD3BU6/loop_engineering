# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-12

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 638 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 638 |
| Unique family labels | 6 |
| Unique file types | 7 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 45 |
| unknown | 38 |
| CoinMiner | 8 |
| Prometei | 7 |
| WannaCry | 1 |
| Hajime | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 52 |
| sh | 38 |
| exe | 6 |
| bat | 1 |
| ps1 | 1 |
| py | 1 |
| dll | 1 |

## Per-Sample Analysis

### Sample 1: `d5d4c8ffd3f33f49`

| Field | Value |
|---|---|
| SHA-256 | `d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde` |
| Family label | `unknown` |
| File name | `Zbjvkc_sGYLItQu.exe` |
| File type | `exe` |
| First seen | `2026-12-12 14:50:38` |
| Reporter | `SquiblydooBlog` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b093879d6550db01db3e57bcd44ab5a5` |
| SHA-1 | `161380e624429ef5b634bfdbe1b23637ff9e8768` |
| SHA-256 | `d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde` |
| SHA3-384 | `fd9eeba1ee4e815079b0786b1b8eba5d51ee9f126ac4e354629720e8a382fd7011add4a400d871791ed9ae4427e4a2fb` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1C224289C7654759FC82BCD72DEA81C64EAA0747B530BD243A45712ED9A0DA8BCF081F3` |
| SSDEEP | `6144:S6tdY6EzN5AWe8UKU0ZU4Z8eMzwWb1sKzwEmBou:TdY6EHAWe8pU0kjsKzwEmBou` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_d5d4c8ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde"
    family = "unknown"
    file_name = "Zbjvkc_sGYLItQu.exe"
    file_type = "exe"
    first_seen = "2026-12-12 14:50:38"
  condition:
    hash.sha256(0, filesize) == "d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde"
}
```

### Sample 2: `4b6f47ecf14dc38b`

| Field | Value |
|---|---|
| SHA-256 | `4b6f47ecf14dc38bee6ad138d5e453f389df4a52381d39f42df8a99327cd3c48` |
| Family label | `unknown` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 14:15:12` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74d901bb5429cea9f47e634946c8f7d4` |
| SHA-1 | `5b01e4b906867065d87f6f9253528bb243bce08f` |
| SHA-256 | `4b6f47ecf14dc38bee6ad138d5e453f389df4a52381d39f42df8a99327cd3c48` |
| SHA3-384 | `a8f82352f23b1ecbe7133d590dfb20c97fc028469108ec407821ae8fbecb286e968e4143c7d4ff1c61be7733dd1d7a31` |
| TLSH | `T1C1B59E0BF66144ACD9AEC834874FD5B3DB18B899811635273FC45B502FAAE709F0DB62` |
| SSDEEP | `24576:88S8B3occEMAxcWuRTi1CsVIhEm4tG8zyO+PFMnVIH06iyfXVUZ:88SFxi0Ti1CsyhEm4tGN9wIU6i/Z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_4b6f47ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b6f47ecf14dc38bee6ad138d5e453f389df4a52381d39f42df8a99327cd3c48"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 14:15:12"
  condition:
    hash.sha256(0, filesize) == "4b6f47ecf14dc38bee6ad138d5e453f389df4a52381d39f42df8a99327cd3c48"
}
```

### Sample 3: `403eb10b2c5d294c`

| Field | Value |
|---|---|
| SHA-256 | `403eb10b2c5d294ce1ca51d21f89abf16631577aa7bbe5180a045e3d1911ff8f` |
| Family label | `unknown` |
| File name | `Lightcordinstaller.exe` |
| File type | `exe` |
| First seen | `2026-12-12 13:57:56` |
| Reporter | `burger403` |
| Tags | `stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1eb070231f533236f34a5b39957315e9` |
| SHA-1 | `a7cd72f870454aa2833788be2e4126721f1eebec` |
| SHA-256 | `403eb10b2c5d294ce1ca51d21f89abf16631577aa7bbe5180a045e3d1911ff8f` |
| SHA3-384 | `4298da4bcab9d29ec7e35d2f6b3f8828895771d1e5e2bc268e2e6f3f81cb056015e172873436467be5a331862b399ec1` |
| IMPHASH | `b34f154ec913d2d2c435cbd644e91687` |
| TLSH | `T1572833A6AF9A9CB4F2FE9C347B6267B2513BFEF291C400A05A6D509244B60C514FC53F` |
| SSDEEP | `1572864:Kd/xrTDmsyuZLOv30/N38UbtXToIuP4MWNevkmmgfmGwms8yKtE4gw4NdqtNz7Iy:KXHHIv30/p8zTgpevkuf1hQKtE4gwSds` |
| ICON-DHASH | `2896969696969668` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_403eb10b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "403eb10b2c5d294ce1ca51d21f89abf16631577aa7bbe5180a045e3d1911ff8f"
    family = "unknown"
    file_name = "Lightcordinstaller.exe"
    file_type = "exe"
    first_seen = "2026-12-12 13:57:56"
  condition:
    hash.sha256(0, filesize) == "403eb10b2c5d294ce1ca51d21f89abf16631577aa7bbe5180a045e3d1911ff8f"
}
```

### Sample 4: `4f9d993b6e943dab`

| Field | Value |
|---|---|
| SHA-256 | `4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b` |
| Family label | `Mirai` |
| File name | `4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b` |
| File type | `elf` |
| First seen | `2026-12-12 13:55:38` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dd48f9f5114f5c553f40afb0c160e67f` |
| SHA-1 | `b37f3b367d3fe62dd0d16f33d40a1d34f8f31cee` |
| SHA-256 | `4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b` |
| SHA3-384 | `2f23e55d1ba939d9873fb97e9cc8272cf430fa6186f6b2d192cbcdac41312ad8e46085375ba10dba17bfb613cbccf299` |
| TLSH | `T10024198AFC81AF6595C526BBFE2E418A331317B8D2EA71129D145F2473CA94F0F3A542` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqx:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_004_4f9d993b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b"
    family = "Mirai"
    file_name = "4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b"
    file_type = "elf"
    first_seen = "2026-12-12 13:55:38"
  condition:
    hash.sha256(0, filesize) == "4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b"
}
```

### Sample 5: `65fd3e98119cdbbc`

| Field | Value |
|---|---|
| SHA-256 | `65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a` |
| Family label | `unknown` |
| File name | `65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a` |
| File type | `exe` |
| First seen | `2026-12-12 13:48:42` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6dc26b2446862817da16019bc92f3f30` |
| SHA-1 | `8470a0718cf726ecf394a4cd1975934c27177d86` |
| SHA-256 | `65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a` |
| SHA3-384 | `f520e8897f99149308708dd04dc4bdd07749d0cebacad55fe9f5354c8bd9af7b51d56cf4f87caef16a819744ec4b3609` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T19113B40877F85224E2FF8F79A87952204A36B9174933E65D0D9E19DD0E33B81C912BB7` |
| SSDEEP | `768:TXtVuL+CvPhgtSW+VlJJSxnntk8m4f913iJdAqwfkulX8:TXvuL/vZgcXlPSxt191SAkqs` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_005_65fd3e98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
    family = "unknown"
    file_name = "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:42"
  condition:
    hash.sha256(0, filesize) == "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
}
```

### Sample 6: `e996fd5dac9ffc85`

| Field | Value |
|---|---|
| SHA-256 | `e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea` |
| Family label | `unknown` |
| File name | `e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea` |
| File type | `bat` |
| First seen | `2026-12-12 13:48:29` |
| Reporter | `anonymous` |
| Tags | `bat` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f4f02fedbdd31b774b779adb6471450e` |
| SHA-1 | `adbb0749fc89acb5935aaf51820780f41f15dc53` |
| SHA-256 | `e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea` |
| SHA3-384 | `88432a8fc2376a17cd8b695ba0682c0b44d3c0776070581bdef7203ca9f38b3e7bdb3830d4238f40b4a62379bb1eaa89` |
| TLSH | `TNULL` |
| SSDEEP | `3:NCE/VW5fn:tK/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `bat`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_e996fd5d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea"
    family = "unknown"
    file_name = "e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea"
    file_type = "bat"
    first_seen = "2026-12-12 13:48:29"
  condition:
    hash.sha256(0, filesize) == "e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea"
}
```

### Sample 7: `b4997b6a00218a82`

| Field | Value |
|---|---|
| SHA-256 | `b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe` |
| Family label | `unknown` |
| File name | `b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe` |
| File type | `ps1` |
| First seen | `2026-12-12 13:48:29` |
| Reporter | `anonymous` |
| Tags | `ps1` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e4b982fcd8eabae5e6b6827f3f4dd0c1` |
| SHA-1 | `5dd9be779633dc6cd0eaa2696fb5ae8bc5d05192` |
| SHA-256 | `b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe` |
| SHA3-384 | `3d5ba2d48ce02fa574a2ceb7322dcd51e3c28065ca7c7a792c33182429feb0f4853772bfd2741dc757b1320ad4b1d2e0` |
| TLSH | `T119F0996DB392A9EA04525681C8EF6A80C10A0FD301AB38D2B34F4114CF948326185637` |
| SSDEEP | `12:R6QMDm3be393u2qK7Nf2ylnOGxK+0+j0f25dY2ezl8NYp:R6QKse3lv7N+ANKwI+5ZCl8N8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `ps1`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_b4997b6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe"
    family = "unknown"
    file_name = "b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe"
    file_type = "ps1"
    first_seen = "2026-12-12 13:48:29"
  condition:
    hash.sha256(0, filesize) == "b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe"
}
```

### Sample 8: `2b7b145985ecffb2`

| Field | Value |
|---|---|
| SHA-256 | `2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117` |
| Family label | `unknown` |
| File name | `2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117` |
| File type | `py` |
| First seen | `2026-12-12 13:48:07` |
| Reporter | `anonymous` |
| Tags | `py` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `74f6233286a489b6f373e5a08c6431e3` |
| SHA-1 | `49240409a127e6169e2dd588a8864191ebcfaf5d` |
| SHA-256 | `2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117` |
| SHA3-384 | `71a755dfd53ab4e356b52eb643234f8219c3f26b098baafc988a735269d1ea4ca3b0260503068e1e2cf56e5adb829fda` |
| TLSH | `T1BBF2B7058D629EF6A323D57809979521F315291B2C857CBCB6CCC1887F887B582BCF7A` |
| SSDEEP | `768:Np9FuiegAVCZXOeK1rnaYizXaNmXspG4p0wQdIciE0svDjh8Jz:NtuYiKtvqE4p/Davp8Jz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `py`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_2b7b1459
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
    family = "unknown"
    file_name = "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
    file_type = "py"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
}
```

### Sample 9: `32265dba6092b3a0`

| Field | Value |
|---|---|
| SHA-256 | `32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067` |
| Family label | `unknown` |
| File name | `32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067` |
| File type | `exe` |
| First seen | `2026-12-12 13:48:07` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9cf572272cb82d1aa36a27ea35c0c480` |
| SHA-1 | `13ed24df88cf2076f012f0f5ee8c2a410cdc011a` |
| SHA-256 | `32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067` |
| SHA3-384 | `5f2f1748eb2cc922582aeccd8a25cc8c34a235a39c41b64a9318b7ccf3b00303ad985d4f80c4bf4580064db25c9d1a44` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T153F293877BD9462CF1BE863881B3453047B7B916E962D79F08E8101C1D22648BF76FA6` |
| SSDEEP | `768:zPJj/btLKUFGhkjat4+aQs1QVRQ0fakV:9rbZ1MkQ40s1QvTas` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_32265dba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
    family = "unknown"
    file_name = "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
}
```

### Sample 10: `5291c6505d50e3d5`

| Field | Value |
|---|---|
| SHA-256 | `5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c` |
| Family label | `unknown` |
| File name | `5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c` |
| File type | `exe` |
| First seen | `2026-12-12 13:48:07` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b60db48e15b3dccf8bdcb4fefcca5b4d` |
| SHA-1 | `0c2a28866a15365bc35d09c37b9b50b558f45bf8` |
| SHA-256 | `5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c` |
| SHA3-384 | `b84dfaf1e2421e276f56663e9c917c056e0c320a93b4e9e615682cb18716aded395141af5e4e43371277b8a957dfd262` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T1BBE2C58B7BD9512DE6BE863891B3403007B7B992B963D75F0DE810181D216447F36FEA` |
| SSDEEP | `768:C4WSrXqlrZIvX6Ghkith4+ads1QVRZPF:mSGldZMkm4Zs1Qvz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_5291c650
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
    family = "unknown"
    file_name = "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
}
```

### Sample 11: `86c594cadd28bae0`

| Field | Value |
|---|---|
| SHA-256 | `86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b` |
| Family label | `unknown` |
| File name | `86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b` |
| File type | `exe` |
| First seen | `2026-12-12 13:48:07` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d1876c041aa6391a59ea175d4bc17c7a` |
| SHA-1 | `09ce158d18f5f586ddfa61f1c1469d8f91c8fe39` |
| SHA-256 | `86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b` |
| SHA3-384 | `fe5097a2f11822ca32a3088fa259229744d8fc6f1df980872729a381d99cd4761ed37029b902f91a4cc9786e6678383d` |
| IMPHASH | `f34d5f2d4577ed6d9ceec516c1f5a744` |
| TLSH | `T14C82F812B7DE4622D1FE0B7CDCF255111BB4A2660F36DBAF06CC008914B36585A767AE` |
| SSDEEP | `384:bByihbZCAOSAGe4TP2rIEkj2gtiD95AkNykLVy:JDCAOc5EkjSdLVy` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_86c594ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
    family = "unknown"
    file_name = "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
}
```

### Sample 12: `d4e54dbfc0a06bc4`

| Field | Value |
|---|---|
| SHA-256 | `d4e54dbfc0a06bc443f3a0b8757e619e49e6311947e8c14e91856b533d06596c` |
| Family label | `Mirai` |
| File name | `tadashi.test` |
| File type | `elf` |
| First seen | `2026-12-12 13:47:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cb5e517ae3c2173a4a805a58f65ee518` |
| SHA-1 | `4568900e6ac215644b98e0d387064d6bc4b02650` |
| SHA-256 | `d4e54dbfc0a06bc443f3a0b8757e619e49e6311947e8c14e91856b533d06596c` |
| SHA3-384 | `f1bb20285f3f9dfc6972076ddae30b57a1cc0c119c0d67cae0323ea28ee237d4cc2aa92d9961880f52add98f2543491a` |
| TLSH | `T1CD246C13BD9560BCC689C6319BAFD133EB71F48E6130B54A37D61E263D27A60AB1E341` |
| TELFHASH | `t1f7518d0ca38c3d1956b65643aa886d7f2cc710e251da7c8993d9db8718befc63a90037` |
| SSDEEP | `6144:GG1w0SsDdwjCTUNp/z9pHnnASbZXV/pBqXS:G10pmjFpbOXS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_012_d4e54dbf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4e54dbfc0a06bc443f3a0b8757e619e49e6311947e8c14e91856b533d06596c"
    family = "Mirai"
    file_name = "tadashi.test"
    file_type = "elf"
    first_seen = "2026-12-12 13:47:17"
  condition:
    hash.sha256(0, filesize) == "d4e54dbfc0a06bc443f3a0b8757e619e49e6311947e8c14e91856b533d06596c"
}
```

### Sample 13: `5decce681d2625fa`

| Field | Value |
|---|---|
| SHA-256 | `5decce681d2625fafe4e0a04c546fe581d184fc47d86e35f9c0d8135d0784ee1` |
| Family label | `WannaCry` |
| File name | `2178bd43ffa9dc3708702c9c6867f023` |
| File type | `dll` |
| First seen | `2026-12-12 13:46:07` |
| Reporter | `malwareontap` |
| Tags | `dionaea, dll, honeypot, pe, WannaCry, x86` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2178bd43ffa9dc3708702c9c6867f023` |
| SHA-1 | `b374e39e9128ee2339bc2d60ed65bba3cff783fc` |
| SHA-256 | `5decce681d2625fafe4e0a04c546fe581d184fc47d86e35f9c0d8135d0784ee1` |
| SHA3-384 | `18aa408918d1464ef5097017ed1ee628674c26b95f2e3d89de270bc63a6289d20658486344b4c2dd33134a7c413dc944` |
| IMPHASH | `2e5708ae5fed0403e8117c645fb23e5b` |
| TLSH | `T1D136E001D2E51BA4E6F25FB6227B8710537A3E45C95BA25E1661A04F0C77F0CDEE2F28` |
| SSDEEP | `98304:+DqPoBhz1aRxcSUDk36SA/593R8yAVp2H:+DqPe1Cxcxk3ZA/zR8yc4H` |

#### Technical Assessment

- The sample is tracked as `WannaCry` by MalwareBazaar metadata.
- The observed artifact type is `dll`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_WannaCry_013_5decce68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5decce681d2625fafe4e0a04c546fe581d184fc47d86e35f9c0d8135d0784ee1"
    family = "WannaCry"
    file_name = "2178bd43ffa9dc3708702c9c6867f023"
    file_type = "dll"
    first_seen = "2026-12-12 13:46:07"
  condition:
    hash.sha256(0, filesize) == "5decce681d2625fafe4e0a04c546fe581d184fc47d86e35f9c0d8135d0784ee1"
}
```

### Sample 14: `5e42e09694ba3e6a`

| Field | Value |
|---|---|
| SHA-256 | `5e42e09694ba3e6abf86590658c7f84f93cb21fd547a911094b17685fb47beae` |
| Family label | `unknown` |
| File name | `b.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:44:10` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4352068b6fb2be22774701d1cadb2209` |
| SHA-1 | `0d5e07678af3c2e82b4ca8b5cb565a2bbd6e5ac7` |
| SHA-256 | `5e42e09694ba3e6abf86590658c7f84f93cb21fd547a911094b17685fb47beae` |
| SHA3-384 | `f15b79d9dff042beade797d5926a36e52cf681b198a4952410d49e72605285c07cae7edcd543230f7b4fe4527b77664b` |
| TLSH | `T10D915204BC7C64B3B27EACF6861780AA75D709170035EF20798FA6346F26461E3F67A4` |
| SSDEEP | `96:NHk2SPcvaYArT/hEl/CdJreKzehnsuMNV/nl1x:RkRpYAfhEl/CdpnzeOuMNVfx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_5e42e096
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e42e09694ba3e6abf86590658c7f84f93cb21fd547a911094b17685fb47beae"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:44:10"
  condition:
    hash.sha256(0, filesize) == "5e42e09694ba3e6abf86590658c7f84f93cb21fd547a911094b17685fb47beae"
}
```

### Sample 15: `1b6834e4d66c96a4`

| Field | Value |
|---|---|
| SHA-256 | `1b6834e4d66c96a4bdf02b6bdf479508d883604da0f2d7efb1ada9c6c9523ab3` |
| Family label | `Mirai` |
| File name | `tadashi.x86` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:40` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6c00b3e936ed99b4c13366fd1e058336` |
| SHA-1 | `0c2663fc2156d12b1ddcb777df65c87d2eb821b4` |
| SHA-256 | `1b6834e4d66c96a4bdf02b6bdf479508d883604da0f2d7efb1ada9c6c9523ab3` |
| SHA3-384 | `2408eab25d2f66f4c933ea99a8eac44e93293cd84b31afff813a7a3b4d2d429ac75a77cb360038ed5451a417eaf29c5c` |
| TLSH | `T14C546C01E9A6D1F4F35602B452AAEB3ECE355805E073D60BEBC41D16E433664A32F7B9` |
| TELFHASH | `t1efb1f93c0b257491e7b31cf6e387e0652c370e1e9fe52ac05a40a976acd1dca449ed4b` |
| SSDEEP | `6144:Ix4ZfWlO8K26CNQHX1U6VFqFHz+bQw02GcnpQ45:Ix4Y88K26/xF4z+PNpB` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_015_1b6834e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b6834e4d66c96a4bdf02b6bdf479508d883604da0f2d7efb1ada9c6c9523ab3"
    family = "Mirai"
    file_name = "tadashi.x86"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:40"
  condition:
    hash.sha256(0, filesize) == "1b6834e4d66c96a4bdf02b6bdf479508d883604da0f2d7efb1ada9c6c9523ab3"
}
```

### Sample 16: `087d9dc797254809`

| Field | Value |
|---|---|
| SHA-256 | `087d9dc79725480959ee5d92f2d55a1a5dd1984da6088784b9b1e32a0ce76d90` |
| Family label | `Mirai` |
| File name | `tadashi.x64` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:36` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c091a50b9e1ea4b7b966a3001c141be` |
| SHA-1 | `bc3efdd00e03b597ce8693234ee36707bc8eb29b` |
| SHA-256 | `087d9dc79725480959ee5d92f2d55a1a5dd1984da6088784b9b1e32a0ce76d90` |
| SHA3-384 | `a03d2b741b42fa6fbd52b4aabd14b783b04a9de60310e23cafad3bb7c965d08522111cad33a69dadba9e1896f2d1d83e` |
| TLSH | `T1C1545B13BD9564BCC289C23087AFD133EB75F04E6130B94A37D61E263E26A54BB1E395` |
| SSDEEP | `6144:FD4rs7Psufwpm/kyyLURGER8rm2QEhoE9xHnyuz54e6RO3:FD4Q7P3wV7YfzmHn3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_087d9dc7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "087d9dc79725480959ee5d92f2d55a1a5dd1984da6088784b9b1e32a0ce76d90"
    family = "Mirai"
    file_name = "tadashi.x64"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:36"
  condition:
    hash.sha256(0, filesize) == "087d9dc79725480959ee5d92f2d55a1a5dd1984da6088784b9b1e32a0ce76d90"
}
```

### Sample 17: `f3a19b747d9c20a2`

| Field | Value |
|---|---|
| SHA-256 | `f3a19b747d9c20a29022e2bd3a93cf061c88e6450f13f5b863c97bf99c04bd0d` |
| Family label | `Mirai` |
| File name | `tadashi.ppc` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:32` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `1dbee146eb73fe85257946722bb1453d` |
| SHA-1 | `71e71dd6bfd82e27e4691029fe9b4b98bcb7489e` |
| SHA-256 | `f3a19b747d9c20a29022e2bd3a93cf061c88e6450f13f5b863c97bf99c04bd0d` |
| SHA3-384 | `c168f849fac3e64239e230364d063efbb17712b23e6a41e40c126119df278223e8ec15e796f61a598a584d86380d3c28` |
| TLSH | `T141644B41BB984E27C0B72CB1113F0375B7A54A4792A8E017152ED61F51B0AB367CBAEF` |
| SSDEEP | `6144:74R058ErZkRxuq9F9kX5dzrL6h29U8Y/KC4gVFnf:74R058E9k7d/9kX5dzz91C4Wnf` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_017_f3a19b74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3a19b747d9c20a29022e2bd3a93cf061c88e6450f13f5b863c97bf99c04bd0d"
    family = "Mirai"
    file_name = "tadashi.ppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:32"
  condition:
    hash.sha256(0, filesize) == "f3a19b747d9c20a29022e2bd3a93cf061c88e6450f13f5b863c97bf99c04bd0d"
}
```

### Sample 18: `1939c86f65e229bc`

| Field | Value |
|---|---|
| SHA-256 | `1939c86f65e229bc589a620571216cff91e47e5b07a4992cfa9c9c3aa147c4a0` |
| Family label | `Mirai` |
| File name | `tadashi.mpsl` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:29` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5a6040b4561c5a1ba02402c822acd7b1` |
| SHA-1 | `bbb23e59058334cf4ada5f57548c2001f3491881` |
| SHA-256 | `1939c86f65e229bc589a620571216cff91e47e5b07a4992cfa9c9c3aa147c4a0` |
| SHA3-384 | `291ac531f85319a110f4edf3c84c797df327a16f832c2af03bd9a0dcdc40aa8be6fc80e0c52123cc264f5a4729fe284d` |
| TLSH | `T11E940806BF046FBFC54CCE709ABAC316846C9982E1F0653AB678878DED551425B13BF8` |
| SSDEEP | `6144:cB4ZLxcgOHOGi1ISK6wVmXoOII7wBmMnZgA8ChkL1A27XQS3AZ:cB4FxcduGieRFvzBpnZgA86WAl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_018_1939c86f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1939c86f65e229bc589a620571216cff91e47e5b07a4992cfa9c9c3aa147c4a0"
    family = "Mirai"
    file_name = "tadashi.mpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:29"
  condition:
    hash.sha256(0, filesize) == "1939c86f65e229bc589a620571216cff91e47e5b07a4992cfa9c9c3aa147c4a0"
}
```

### Sample 19: `c170ae07c7bea31e`

| Field | Value |
|---|---|
| SHA-256 | `c170ae07c7bea31e7aea70adf5aeb787be8b6993966837145f983d418f8c9f77` |
| Family label | `Mirai` |
| File name | `tadashi.mips` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:25` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0a8cf2bb36d20f65341169cc90d1031a` |
| SHA-1 | `1e076ff02ab8cfaccc56cdb0aa8400c3e6eb8d97` |
| SHA-256 | `c170ae07c7bea31e7aea70adf5aeb787be8b6993966837145f983d418f8c9f77` |
| SHA3-384 | `0ebe9469e030aed0dc562bd484d9eac0a85c490f1e21fc9de01c1171e11ad86a0e0e101c07228a1ff1c8560e41da1aee` |
| TLSH | `T1D9944903F9D0EFFDF005D13015F2CAA019D1A9A328D506AEA768EF2D7D7885A8D672C5` |
| TELFHASH | `t1e331b3180a3822e0a3715c9d26ddff77a5a031db6b221d378e10986d776dc825e10c1c` |
| SSDEEP | `6144:Mq4lc4iAwd4tCv1P+brzxBgQcTJXrcg2vBQH0CXP4kbW0qDzyQsG:Mq4lDiu9DITyfSdxy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_019_c170ae07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c170ae07c7bea31e7aea70adf5aeb787be8b6993966837145f983d418f8c9f77"
    family = "Mirai"
    file_name = "tadashi.mips"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:25"
  condition:
    hash.sha256(0, filesize) == "c170ae07c7bea31e7aea70adf5aeb787be8b6993966837145f983d418f8c9f77"
}
```

### Sample 20: `79d695a9eed13919`

| Field | Value |
|---|---|
| SHA-256 | `79d695a9eed13919815ab2529347c9273708b3ff648f275af8f315ff1fbbb458` |
| Family label | `Mirai` |
| File name | `tadashi.arm8` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:21` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4e7b06176af84965a4be2536b498eb98` |
| SHA-1 | `785e880f7f8d8aae54f493183015dd3121a0f1e8` |
| SHA-256 | `79d695a9eed13919815ab2529347c9273708b3ff648f275af8f315ff1fbbb458` |
| SHA3-384 | `955b4ba965ce995a3e1c016e1b9c0e0fdc0bd3caff08805c5d762574967359423f9e51a2d29d5078b5cb1fd4a41e189c` |
| TLSH | `T1D0448D84AC2EDA21CBC1F0BD8C5D1FA0B22738BC463CD1666E17966DEA4166463F7F11` |
| SSDEEP | `6144:e/4TzcHtRihSz6qSDbVN8LV7dDTUlE/5klUVcKB:e/43Q8hSzCncJsE/5kOV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_020_79d695a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79d695a9eed13919815ab2529347c9273708b3ff648f275af8f315ff1fbbb458"
    family = "Mirai"
    file_name = "tadashi.arm8"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:21"
  condition:
    hash.sha256(0, filesize) == "79d695a9eed13919815ab2529347c9273708b3ff648f275af8f315ff1fbbb458"
}
```

### Sample 21: `d722f2a1284319ad`

| Field | Value |
|---|---|
| SHA-256 | `d722f2a1284319ad43a917788ab1f5dc34f3cb73a985c38211846b93dab09232` |
| Family label | `Mirai` |
| File name | `tadashi.arm7` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:17` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ccd6c07959c00cf9488d2b478bdcfbaf` |
| SHA-1 | `db2b828b2e1d19d12245ba71d85bdcc2b4e7d846` |
| SHA-256 | `d722f2a1284319ad43a917788ab1f5dc34f3cb73a985c38211846b93dab09232` |
| SHA3-384 | `c9fd0129f497527f7e31dfe9d94d34e67763d7ca3644c6c5f5cf1f4e22f2bd38f8eeed7b348513291ac08d2dd170e88c` |
| TLSH | `T14D5429AABC92E546C5D427B6FB5DC3D4330723B8D3D93102E906832465DF58A0F3EA99` |
| TELFHASH | `t1c8c02b904ccc1360a297fc456f38f8100039031dff3632180331ea98ce139c00160047` |
| SSDEEP | `6144:Yi4TBDAezywKEHsSOYij2cdzHjSHI6pq28f8errySd:Yi4NKEHwdnV6pqiUrH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_021_d722f2a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d722f2a1284319ad43a917788ab1f5dc34f3cb73a985c38211846b93dab09232"
    family = "Mirai"
    file_name = "tadashi.arm7"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:17"
  condition:
    hash.sha256(0, filesize) == "d722f2a1284319ad43a917788ab1f5dc34f3cb73a985c38211846b93dab09232"
}
```

### Sample 22: `d921cbd9ddb715f9`

| Field | Value |
|---|---|
| SHA-256 | `d921cbd9ddb715f9e99f8707a953a14d24a1c41e0ccb12c4ff47f3efc2c0d70c` |
| Family label | `CoinMiner` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:43:14` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ffc0cc579b269633461d68cc8189c8dd` |
| SHA-1 | `031117e7ef5524548797fce00177355e91057c8a` |
| SHA-256 | `d921cbd9ddb715f9e99f8707a953a14d24a1c41e0ccb12c4ff47f3efc2c0d70c` |
| SHA3-384 | `e2cb26a48216ad85205e8e5158b58427d19d04517fa1474ae09023cd9e76ae11a2ea267d5353235179df70a38e2c4bc6` |
| TLSH | `T14F0289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jVjZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jhCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_022_d921cbd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d921cbd9ddb715f9e99f8707a953a14d24a1c41e0ccb12c4ff47f3efc2c0d70c"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:43:14"
  condition:
    hash.sha256(0, filesize) == "d921cbd9ddb715f9e99f8707a953a14d24a1c41e0ccb12c4ff47f3efc2c0d70c"
}
```

### Sample 23: `361661de3d9e1436`

| Field | Value |
|---|---|
| SHA-256 | `361661de3d9e1436f83737397a1366f866b12a4ee2fcfec277c12487019204f7` |
| Family label | `Mirai` |
| File name | `tadashi.arm64` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:13` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `18e0bb5297b1bfbe5363d9d0b4110b87` |
| SHA-1 | `b9c456945fc5e57fee012936371bd6d762d28635` |
| SHA-256 | `361661de3d9e1436f83737397a1366f866b12a4ee2fcfec277c12487019204f7` |
| SHA3-384 | `a4c1a4ace970adaff33081601c973eea4b602967c8064301b551d0fd4732dfd1b5c9b64ab0cd1704711272719279ffb2` |
| TLSH | `T1B1448D84AC2EDA21CBC1F0BD4C5D0E94B61734FC463CD16B6E17966EAA4066863F7F21` |
| SSDEEP | `6144:W/4ToJQYUi9pmAdkXwxFSS0hcD+A4X9Pvd+0L4gy3:W/4sKji2AHwSX54NPvdTE3` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_023_361661de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "361661de3d9e1436f83737397a1366f866b12a4ee2fcfec277c12487019204f7"
    family = "Mirai"
    file_name = "tadashi.arm64"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:13"
  condition:
    hash.sha256(0, filesize) == "361661de3d9e1436f83737397a1366f866b12a4ee2fcfec277c12487019204f7"
}
```

### Sample 24: `964e0c092ed0997f`

| Field | Value |
|---|---|
| SHA-256 | `964e0c092ed0997f39b378d627bff7fd3d5b5e669ac36c1ea77f89bd46d4d233` |
| Family label | `unknown` |
| File name | `1.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:43:12` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b8b5d249887487300da7bb6935f200a9` |
| SHA-1 | `6eeea1eb9a64b2fe0c0af513db942dcb4820e473` |
| SHA-256 | `964e0c092ed0997f39b378d627bff7fd3d5b5e669ac36c1ea77f89bd46d4d233` |
| SHA3-384 | `34308c640a524444f859e0f09d0b8eaef8a5352d1c20cc7351fc2b242e423726854bac50b43a621c0418d7825ecc63b2` |
| TLSH | `T16222A483FE0153715682C0355FDAA5C6E3068A670679A929B41EB15C3F2CD38F0BD6DD` |
| SSDEEP | `192:rj1Pu3gc97Aa9jkdWuVcy8qR6ts3L441sVi18JyrXf+VXc+Tt1cpdAK8m0MaLP:hE4Wyl6t6r1e7Xcs7mf8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_024_964e0c09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "964e0c092ed0997f39b378d627bff7fd3d5b5e669ac36c1ea77f89bd46d4d233"
    family = "unknown"
    file_name = "1.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:43:12"
  condition:
    hash.sha256(0, filesize) == "964e0c092ed0997f39b378d627bff7fd3d5b5e669ac36c1ea77f89bd46d4d233"
}
```

### Sample 25: `16b52818a8244c98`

| Field | Value |
|---|---|
| SHA-256 | `16b52818a8244c985dc6bb3dbbd31701f076e00abdf6067efee7d7ec0459c1a7` |
| Family label | `Mirai` |
| File name | `tadashi.arm6` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:10` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0769bf9810642c7900a3b3e30851fcff` |
| SHA-1 | `ab5086ac2891d6fd9e64f343fb83cd7c679c9634` |
| SHA-256 | `16b52818a8244c985dc6bb3dbbd31701f076e00abdf6067efee7d7ec0459c1a7` |
| SHA3-384 | `629309e03217a89338e6110bec680e2d4b2cd0129ceb4616929d4c24c06435f47bc0529de8ce8a32ed2600499978759d` |
| TLSH | `T114542AAABC82E586C5D027B5FB5EC3D4330723F8D3DA7112ED06872465CE58A0F3A695` |
| TELFHASH | `t14cc02b3049cc6004320fb4309523f03001aa401cbb74309503059b0c2d23ec30324413` |
| SSDEEP | `6144:pp4TQjNl8TNevzVpnaCCkI5z1+8FJ6hRi:pp4miTgznn3CHH+p` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_025_16b52818
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16b52818a8244c985dc6bb3dbbd31701f076e00abdf6067efee7d7ec0459c1a7"
    family = "Mirai"
    file_name = "tadashi.arm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:10"
  condition:
    hash.sha256(0, filesize) == "16b52818a8244c985dc6bb3dbbd31701f076e00abdf6067efee7d7ec0459c1a7"
}
```

### Sample 26: `d43c2628d48061b3`

| Field | Value |
|---|---|
| SHA-256 | `d43c2628d48061b371b686799ecc74386743803b6fd5d327e337097bf3438443` |
| Family label | `Mirai` |
| File name | `tadashi.arm5` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:06` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9775c4e4c675bede9e490cb708dabc22` |
| SHA-1 | `4282230408c9f177e9d4df060ccf02ca718f2089` |
| SHA-256 | `d43c2628d48061b371b686799ecc74386743803b6fd5d327e337097bf3438443` |
| SHA3-384 | `75e0ca5752cc33902207d724785bcfdeaf619d8cd35620b5b93f899e26682938a0734092c01c2f8a881186e010b720d5` |
| TLSH | `T11D5429AABC92E546C5D027BAFB1EC3D4330723B8D3DA3112DD06832565DE5890F3A799` |
| TELFHASH | `t1b7c08cb0480e30003283c2c2268ac41020236290ceb5312ad538c0588d02dc10850c87` |
| SSDEEP | `6144:q54TR2TCmFCMgelXzD1XiwDSSsmFWXpr8w8GhSVACmmIsO9b258ni:q54moelDRoSDwpAw7mBU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_026_d43c2628
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d43c2628d48061b371b686799ecc74386743803b6fd5d327e337097bf3438443"
    family = "Mirai"
    file_name = "tadashi.arm5"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:06"
  condition:
    hash.sha256(0, filesize) == "d43c2628d48061b371b686799ecc74386743803b6fd5d327e337097bf3438443"
}
```

### Sample 27: `a0543bdc4d62d190`

| Field | Value |
|---|---|
| SHA-256 | `a0543bdc4d62d19003d0b6f28d1e8bf36a283e56eaa7abe5a535dfdd72a6fb61` |
| Family label | `Mirai` |
| File name | `tadashi.android.arm64` |
| File type | `elf` |
| First seen | `2026-12-12 13:43:01` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5108994bb6df85a07b0340b833f60809` |
| SHA-1 | `57698c89fa0e6de8690e2e2268b65baa75823170` |
| SHA-256 | `a0543bdc4d62d19003d0b6f28d1e8bf36a283e56eaa7abe5a535dfdd72a6fb61` |
| SHA3-384 | `2753ea71d9a9e98a585b9bd83b237bccfd33f46c6ccd9c3299157eccdb95f3a8d125c5cbda565785bf2b8811f8981a2a` |
| TLSH | `T103447D84AC2EDA21CBC1F0BD4C5D0E94B21734BC463CD16B6E17966DE6416A863FBF21` |
| SSDEEP | `6144:v/4TRMk/rER2Ahrxk4O15tomPPqkL5E9nvdBANPbv:v/4lfzPArOLt51L5Cnvder` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_027_a0543bdc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0543bdc4d62d19003d0b6f28d1e8bf36a283e56eaa7abe5a535dfdd72a6fb61"
    family = "Mirai"
    file_name = "tadashi.android.arm64"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:01"
  condition:
    hash.sha256(0, filesize) == "a0543bdc4d62d19003d0b6f28d1e8bf36a283e56eaa7abe5a535dfdd72a6fb61"
}
```

### Sample 28: `d0f631900bdc5e28`

| Field | Value |
|---|---|
| SHA-256 | `d0f631900bdc5e28541a74388b104ac4f4d34adc635f41def622887aa1ae348a` |
| Family label | `Mirai` |
| File name | `tadashi.android.arm` |
| File type | `elf` |
| First seen | `2026-12-12 13:42:56` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4df5b0d1726e32b64b136831aff1baed` |
| SHA-1 | `4467da176b23d7e513c243105486fccac376de78` |
| SHA-256 | `d0f631900bdc5e28541a74388b104ac4f4d34adc635f41def622887aa1ae348a` |
| SHA3-384 | `5d3ee45acfc11765b2c21272008af9ba3e0b57b4508f1145c05459dcaf8a7502d56eb285b62f1c8f701256cf23240e74` |
| TLSH | `T12D5419AABC82E545C5D027BAFB1EC3D8330723B4D3DA7112DD06C32565DE58A0F3A699` |
| SSDEEP | `6144:R54TH2TCvUCNOdgX5zQxgvMLqLAAHQdhOjc88pJit6R1JEOwTIjnF/22hPH:R548bmXhbvdrO6opotzTXW` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_d0f63190
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0f631900bdc5e28541a74388b104ac4f4d34adc635f41def622887aa1ae348a"
    family = "Mirai"
    file_name = "tadashi.android.arm"
    file_type = "elf"
    first_seen = "2026-12-12 13:42:56"
  condition:
    hash.sha256(0, filesize) == "d0f631900bdc5e28541a74388b104ac4f4d34adc635f41def622887aa1ae348a"
}
```

### Sample 29: `ce6a9ef1b810f1d4`

| Field | Value |
|---|---|
| SHA-256 | `ce6a9ef1b810f1d450e8ffa60116ddddb354642e6256079a85e8f87ca95531be` |
| Family label | `Mirai` |
| File name | `arm4` |
| File type | `elf` |
| First seen | `2026-12-12 13:42:52` |
| Reporter | `burger403` |
| Tags | `elf, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ca12fd0adf9a46c29eae1edf17d61cec` |
| SHA-1 | `87f76e0ee7f3d76a099c55a7606935b00ebf7f85` |
| SHA-256 | `ce6a9ef1b810f1d450e8ffa60116ddddb354642e6256079a85e8f87ca95531be` |
| SHA3-384 | `31b5495255b8922fe00def55cf30aa0e6d414f6473526c4f34a53af9703f40431c4ada9085ce1f998fe8236e0813e837` |
| TLSH | `T1AB5419AABC92E641C4D013BAFB5ED3D4330333B8D3DA7212DD06872466DE59A0F3A655` |
| TELFHASH | `t1ddc09b289d48106431c385b4770df55894720a85fff59d648595d4ed5cd13d02507cdf` |
| SSDEEP | `6144:854T6/bKMSuZ1UGcq9FAB+abPk4Ejg0rJEh8e6k3zcbWGY6HxAw5Jd:854uSuz9GPxmhkAM6R` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_029_ce6a9ef1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce6a9ef1b810f1d450e8ffa60116ddddb354642e6256079a85e8f87ca95531be"
    family = "Mirai"
    file_name = "arm4"
    file_type = "elf"
    first_seen = "2026-12-12 13:42:52"
  condition:
    hash.sha256(0, filesize) == "ce6a9ef1b810f1d450e8ffa60116ddddb354642e6256079a85e8f87ca95531be"
}
```

### Sample 30: `56d83de668160b7e`

| Field | Value |
|---|---|
| SHA-256 | `56d83de668160b7e079ce11ec8ed4aabdf7347be9c073441675352f25ff002ae` |
| Family label | `unknown` |
| File name | `wd.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:42:12` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `12422abdef16fb2b82b0dc7e224042ac` |
| SHA-1 | `a3c50a299ff3d16be59f348452afcfd604dac16d` |
| SHA-256 | `56d83de668160b7e079ce11ec8ed4aabdf7347be9c073441675352f25ff002ae` |
| SHA3-384 | `affd7e3bd5de26345822bece64611e7018c090a41295923eb49d04569001a85995a814f035b36894a7bcff4845ff1df7` |
| TLSH | `T1B5012BE6B2A00DB07D494C21194BA8AE431E17974F7B15D534CE31907F7C26DF160B58` |
| SSDEEP | `12:vODiFtA2h0fiF8IM+g/JIWRF4DYdyZuJGOl:vODiA2h0fig/SEdPG0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_56d83de6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56d83de668160b7e079ce11ec8ed4aabdf7347be9c073441675352f25ff002ae"
    family = "unknown"
    file_name = "wd.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:42:12"
  condition:
    hash.sha256(0, filesize) == "56d83de668160b7e079ce11ec8ed4aabdf7347be9c073441675352f25ff002ae"
}
```

### Sample 31: `78b4d0c7f688170e`

| Field | Value |
|---|---|
| SHA-256 | `78b4d0c7f688170e6e474fc9acb426dcf7f12a264a4b50f5f94b7eb7a6d3533d` |
| Family label | `unknown` |
| File name | `wget.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:42:10` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c40585fa3a7ab8fc47bf3e27ee01be20` |
| SHA-1 | `082000b7e01c129094026db0b3da944a61c71e23` |
| SHA-256 | `78b4d0c7f688170e6e474fc9acb426dcf7f12a264a4b50f5f94b7eb7a6d3533d` |
| SHA3-384 | `df80e912388ac59befe8b870fc0120c1a8dbf708d5fc8fe55f7367c9a1170c833c0bcc809ff4e8a117d3d2c8db18dac0` |
| TLSH | `T1F84122E0B8E5D071720C0878B68F829A7A97CD1B5A6E7E11D082BCBC752F12CF079624` |
| SSDEEP | `24:LetkUV2ivbOP1wJ78SLxrt+YF087r0TFnOIX/Y6g1Idu4eVkDqxNbmIWQNkCq5gI:LeZYX9MXxrt+u08eOIvPBeV0wsAQaDJc` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_031_78b4d0c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78b4d0c7f688170e6e474fc9acb426dcf7f12a264a4b50f5f94b7eb7a6d3533d"
    family = "unknown"
    file_name = "wget.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:42:10"
  condition:
    hash.sha256(0, filesize) == "78b4d0c7f688170e6e474fc9acb426dcf7f12a264a4b50f5f94b7eb7a6d3533d"
}
```

### Sample 32: `301a7d75dd97c4e2`

| Field | Value |
|---|---|
| SHA-256 | `301a7d75dd97c4e25a84fdad114059e14ede13fd20aa0666f0f2b5f56141ffd3` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:41:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `970f7bc6a04094d891767b746dad9c97` |
| SHA-1 | `13dc68ca3c391b419757a19ae845b2c6dc35f6f6` |
| SHA-256 | `301a7d75dd97c4e25a84fdad114059e14ede13fd20aa0666f0f2b5f56141ffd3` |
| SHA3-384 | `00fb341e5ed231bee6941e75d50d581ce60c07abed0d0c8f49cbfac488c50a7d3126bb2e1518fc824d675c1894e4b9fe` |
| TLSH | `T18F556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSl:SDjxB4m5n8XlaPWi+d+a4TjxQP4f` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_032_301a7d75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "301a7d75dd97c4e25a84fdad114059e14ede13fd20aa0666f0f2b5f56141ffd3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:41:10"
  condition:
    hash.sha256(0, filesize) == "301a7d75dd97c4e25a84fdad114059e14ede13fd20aa0666f0f2b5f56141ffd3"
}
```

### Sample 33: `684c25f5984fb954`

| Field | Value |
|---|---|
| SHA-256 | `684c25f5984fb95428580afaf0c28c701cbf47924b5975e849cdeac4aafd02cb` |
| Family label | `unknown` |
| File name | `atterna.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:40:13` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `09353a321fb402fae828534f02fbeb21` |
| SHA-1 | `1c135d60ca3407ba9c466349a760b9063d92a13f` |
| SHA-256 | `684c25f5984fb95428580afaf0c28c701cbf47924b5975e849cdeac4aafd02cb` |
| SHA3-384 | `21dfb2a4b0be4cde1f7a919269f2816d9a81436926f587c44211fb2f0d81dd404094ad45fc60c636521f0c749af43f3e` |
| TLSH | `T1D20128F1E470C931780D892EB14C53515A83AC7B835A3AA4B0D3AA316A9CA15F264F7B` |
| SSDEEP | `24:ZU79FMM9Qvgz2UuplKVTlKQuplKIjK/bxHT:ZU79i2u3qBvu38/Z` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_033_684c25f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "684c25f5984fb95428580afaf0c28c701cbf47924b5975e849cdeac4aafd02cb"
    family = "unknown"
    file_name = "atterna.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:40:13"
  condition:
    hash.sha256(0, filesize) == "684c25f5984fb95428580afaf0c28c701cbf47924b5975e849cdeac4aafd02cb"
}
```

### Sample 34: `746067201f45c178`

| Field | Value |
|---|---|
| SHA-256 | `746067201f45c178b852558075f8410ede4e801305082386a16c602a26b6f6b1` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-12 13:40:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d593894edac113a86b66c826583b3c50` |
| SHA-1 | `78bf111d7f755f272575fd353ed045244eed958c` |
| SHA-256 | `746067201f45c178b852558075f8410ede4e801305082386a16c602a26b6f6b1` |
| SHA3-384 | `3844e138ffc015d40a0ae874ce6d98858f0f403b9668f8f8ea95dfcb6dfe09e82012887873b93bd77447c8d14f37f6f9` |
| TLSH | `T1C0E35C45FD419A22C6C615B7FB1E42CD372713B8D3EA32079D296F24638B86A0F3B546` |
| TELFHASH | `t1e3714455cf040f7cb7e540e9c27a923ad6f5329a271534a1866cb79f6e92dd2b027c03` |
| SSDEEP | `3072:NlRy0VVMix1lIRR3I4LSrZVZHBFKIZDTwYnv+MYc4iffc:nRxIMMW44rKIBbnv+S4ifE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_74606720
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "746067201f45c178b852558075f8410ede4e801305082386a16c602a26b6f6b1"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:40:11"
  condition:
    hash.sha256(0, filesize) == "746067201f45c178b852558075f8410ede4e801305082386a16c602a26b6f6b1"
}
```

### Sample 35: `75c21efc91f3f7b5`

| Field | Value |
|---|---|
| SHA-256 | `75c21efc91f3f7b5e05ba327a9cb71ef073df23cce7b2117f24bbc349302d05d` |
| Family label | `unknown` |
| File name | `kla.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:38:14` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `694e15c900f640e96ed7d039bab6985b` |
| SHA-1 | `b8c17fc350293eae9e758c4f8b5ab5787ba2ded8` |
| SHA-256 | `75c21efc91f3f7b5e05ba327a9cb71ef073df23cce7b2117f24bbc349302d05d` |
| SHA3-384 | `6eca39b9e203a6de3014df9902b4d51586a728329a6ee4e9e7029ce691967909f7adc818352968a819f7c228deafc53b` |
| TLSH | `T16051DDF3FCA1DC32F5A8483A7AC87697F84B5526447C7C01F081B920993B0C6F4A4664` |
| SSDEEP | `48:Y4enV871XXRpWPVgDIgXsi756T2WPsFs8jly3KY21yD5eJQ7JlaEJehWomi9NuXV:reGamwRkpxYTAJQVtJ/obOXu5YHqJaqU` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_035_75c21efc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75c21efc91f3f7b5e05ba327a9cb71ef073df23cce7b2117f24bbc349302d05d"
    family = "unknown"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:38:14"
  condition:
    hash.sha256(0, filesize) == "75c21efc91f3f7b5e05ba327a9cb71ef073df23cce7b2117f24bbc349302d05d"
}
```

### Sample 36: `08a73a297d77fae2`

| Field | Value |
|---|---|
| SHA-256 | `08a73a297d77fae2504ed24f186c9588fa881ac50731dc3f283d48485f72b591` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:38:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `64f3c18a12dabfd33512ae2f704813bd` |
| SHA-1 | `2b6c5353d7075cdb0db48a692fa232e21d770476` |
| SHA-256 | `08a73a297d77fae2504ed24f186c9588fa881ac50731dc3f283d48485f72b591` |
| SHA3-384 | `cde30bc9169d6d4335e5b4cdad341c9c2d44f4019c849bb5ab41b1b7793af92540332c2bc08f3bcac477ab9ceb4d658f` |
| TLSH | `T173556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSK:SDjxB4m5n8XlaPWi+d+a4TjxQP40` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_036_08a73a29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08a73a297d77fae2504ed24f186c9588fa881ac50731dc3f283d48485f72b591"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:38:11"
  condition:
    hash.sha256(0, filesize) == "08a73a297d77fae2504ed24f186c9588fa881ac50731dc3f283d48485f72b591"
}
```

### Sample 37: `6ffa689275881620`

| Field | Value |
|---|---|
| SHA-256 | `6ffa689275881620e6c1b2b2876bdb8823a0c7ac1680feb2ac3081bd8f2b73f1` |
| Family label | `unknown` |
| File name | `install.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:37:16` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b46f0e85dad81616abf5cec038a9bf3` |
| SHA-1 | `7851c6e7826538fba9c648956ae69d817decb019` |
| SHA-256 | `6ffa689275881620e6c1b2b2876bdb8823a0c7ac1680feb2ac3081bd8f2b73f1` |
| SHA3-384 | `75930962c713cdfcb28109a2baf7458c65d099408f81195fd3092be743e57aefb9506b10bee3f81e3e70ed2bc4faa590` |
| TLSH | `T19461ABB0F9E613F0658EA2792BEDE1A864400CDFA020A5B4F0ADD1791F3C56CB1BD5D5` |
| SSDEEP | `48:lLO0G/kjJFy30EzwF6GQLeLn9bACFvJxFF6B8Zg3oZEHao8gFacZahnSFHbbbgSD:lV36GeUn98GvJDe9ah27bbRMG` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_6ffa6892
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ffa689275881620e6c1b2b2876bdb8823a0c7ac1680feb2ac3081bd8f2b73f1"
    family = "unknown"
    file_name = "install.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:37:16"
  condition:
    hash.sha256(0, filesize) == "6ffa689275881620e6c1b2b2876bdb8823a0c7ac1680feb2ac3081bd8f2b73f1"
}
```

### Sample 38: `7d7a966521f45e5d`

| Field | Value |
|---|---|
| SHA-256 | `7d7a966521f45e5def58e2867fecc5a98744f24f61c46c38617ee3d7c72059c0` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-12 13:37:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `356ac64384a9ea47e271d823d05002cc` |
| SHA-1 | `af9b54e9027ddf9b3cc5f5e76e415c6ac9f81e29` |
| SHA-256 | `7d7a966521f45e5def58e2867fecc5a98744f24f61c46c38617ee3d7c72059c0` |
| SHA3-384 | `ff98a8dc79b838885243ce012a756350853c33b8961adf35df40cdc1463c81a3f9d29f36959861478a0b64850effda3e` |
| TLSH | `T1D9E37D05B7184D47E1671EB03A3F27E1E3EE99E011F4A685251EFB4E8276E721089ECD` |
| SSDEEP | `3072:IaqsgMYTZc0cFs06t8irNxyyUcrkAao8H6auNH5q:Irv9c/P6tvUcrkAz8aaSZq` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_038_7d7a9665
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d7a966521f45e5def58e2867fecc5a98744f24f61c46c38617ee3d7c72059c0"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:37:13"
  condition:
    hash.sha256(0, filesize) == "7d7a966521f45e5def58e2867fecc5a98744f24f61c46c38617ee3d7c72059c0"
}
```

### Sample 39: `74d0b39979b130d6`

| Field | Value |
|---|---|
| SHA-256 | `74d0b39979b130d6a51bd9bfb7432f435240defd0a805d159187b3a007982bb0` |
| Family label | `Hajime` |
| File name | `.i` |
| File type | `elf` |
| First seen | `2026-12-12 13:37:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Hajime` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d65c5709b32f4eda001c8c4bbb6bbb06` |
| SHA-1 | `2ff029d2146a6bd21e1c5ee776dfea663925bd55` |
| SHA-256 | `74d0b39979b130d6a51bd9bfb7432f435240defd0a805d159187b3a007982bb0` |
| SHA3-384 | `74b5dd597597b92f83677c417b42d052714331bb9d10c827ebfb7fb2eb5833af6fd235ceb129c104b8214da2765b73e3` |
| TLSH | `T19803024632943F73D51248F4E3FCAFC6614ABC54EFDA142BA4013A25B07235D28CD81A` |
| SSDEEP | `768:YTYIDfYG6ZmewZ59+Nw1qsREH20j7UNqVwi7M8ghFM04Z3:yYI0ARqw1qAEW67UIWi7M8ga` |

#### Technical Assessment

- The sample is tracked as `Hajime` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Hajime_039_74d0b399
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74d0b39979b130d6a51bd9bfb7432f435240defd0a805d159187b3a007982bb0"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-12 13:37:10"
  condition:
    hash.sha256(0, filesize) == "74d0b39979b130d6a51bd9bfb7432f435240defd0a805d159187b3a007982bb0"
}
```

### Sample 40: `da4c270bd803bcc6`

| Field | Value |
|---|---|
| SHA-256 | `da4c270bd803bcc6e69e4335f3ee74a45a4885b5496496f1ba9fbb679ecd1c7f` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-12 13:33:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5432dcdf9aa360a8813b2deeae102cc5` |
| SHA-1 | `c6a8465c638e1ead8af5dbc5f53d7b32f3140f0a` |
| SHA-256 | `da4c270bd803bcc6e69e4335f3ee74a45a4885b5496496f1ba9fbb679ecd1c7f` |
| SHA3-384 | `a508f0ecf7b6724b7fba8fc059ca3e5f2b9dcf345522afd53a9f3a2de6746c44052c5ddbd3fb43aa13df2392bb8aaa69` |
| TLSH | `T1F1E35C45FD819923C6C625B7FF1E428C372717B8C3DA32039D292F24678A86A0F7B546` |
| TELFHASH | `t169d0221ee40889ec47000c2400f672886e90f4e6503612e49f882c809ea0e22b000902` |
| SSDEEP | `3072:tpiiNNWml9lUzr3oNy/ivwSNuyU46aMIfsY9pV+xYKMSWXkEuP:tpxNXneE7uyUVqD9pV1PXkEo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_da4c270b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da4c270bd803bcc6e69e4335f3ee74a45a4885b5496496f1ba9fbb679ecd1c7f"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:33:12"
  condition:
    hash.sha256(0, filesize) == "da4c270bd803bcc6e69e4335f3ee74a45a4885b5496496f1ba9fbb679ecd1c7f"
}
```

### Sample 41: `24eb10dd5fc7afd3`

| Field | Value |
|---|---|
| SHA-256 | `24eb10dd5fc7afd37ad8c953ff2e360122d3ec0980badac662987ee74304e553` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-12 13:33:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `6daa0c250fd39954fb0bf907c8a4154d` |
| SHA-1 | `5f51d8567adaba53441ae8170e9b1e08b18b1844` |
| SHA-256 | `24eb10dd5fc7afd37ad8c953ff2e360122d3ec0980badac662987ee74304e553` |
| SHA3-384 | `e50cf76aae0084b0fbf319d4aa13940dcc3f3457eceeb3b928c4dc9e6cf13588935582a28f9781358a381a911b47f763` |
| TLSH | `T1AAE34C5ABD919B22D5C125BBFE1E528D33131BB8D3DF72129D246B24638B8270F3B911` |
| TELFHASH | `t1fdc02200d81808c83b01088cabf04a18e300baef130430c21ec94b283193862f012701` |
| SSDEEP | `3072:U87/9RIo1u5DSVoCU4y+StE2djr5n++/yal3M9zy3kHuAuuHn:U8D9RB1u5DSVox3djr5++aaJF3kOA5H` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_24eb10dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24eb10dd5fc7afd37ad8c953ff2e360122d3ec0980badac662987ee74304e553"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:33:09"
  condition:
    hash.sha256(0, filesize) == "24eb10dd5fc7afd37ad8c953ff2e360122d3ec0980badac662987ee74304e553"
}
```

### Sample 42: `511e73204cfee4b9`

| Field | Value |
|---|---|
| SHA-256 | `511e73204cfee4b92a8447fac1ce6a50e15c65194b4baf11dfc331d7f423e8fc` |
| Family label | `unknown` |
| File name | `i.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:32:11` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4b2c4870beb4efe477dfeb51438658c2` |
| SHA-1 | `9f8e10764a7ca86fdc880c7e989a33cdf83c5820` |
| SHA-256 | `511e73204cfee4b92a8447fac1ce6a50e15c65194b4baf11dfc331d7f423e8fc` |
| SHA3-384 | `7b16ba96e4707c267476cf1a2398735d63667234f12caa0809803aeb743f52ccfcb0b58864ccfdee42a214dd9cd8d421` |
| TLSH | `T10B215AF0F5644A367C280E4F7549568CB4D3452E0FA2BC94A0E58C24F41C69B92D5F1A` |
| SSDEEP | `24:TIL0FaybRd4KDKXGMMSIMhulWAG55LaAJ4LCf7zACbAIYYFGQ9o6w:E4FaM4g4GMMSIMhMuzLV4LCflbAIYYQ7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_042_511e7320
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "511e73204cfee4b92a8447fac1ce6a50e15c65194b4baf11dfc331d7f423e8fc"
    family = "unknown"
    file_name = "i.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:32:11"
  condition:
    hash.sha256(0, filesize) == "511e73204cfee4b92a8447fac1ce6a50e15c65194b4baf11dfc331d7f423e8fc"
}
```

### Sample 43: `a516398d09ad1e99`

| Field | Value |
|---|---|
| SHA-256 | `a516398d09ad1e99c923494328b73110ac071c869c9e1590f0a9251e06cd04e9` |
| Family label | `Mirai` |
| File name | `nklspc` |
| File type | `elf` |
| First seen | `2026-12-12 13:31:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e708a97f349eab1f2abe7c08003a6190` |
| SHA-1 | `e5fa5a5dc34c1156aa208dbd8525425ae749bba5` |
| SHA-256 | `a516398d09ad1e99c923494328b73110ac071c869c9e1590f0a9251e06cd04e9` |
| SHA3-384 | `b297aa78e374573e600881c55fd5a7e6f252bd3225407bb7f7f72dc2d876b744c85b0329179aed62a53a45b15f61ccd9` |
| TLSH | `T18FF36D22797A1D1BC8C464BB22F78331F2F6538A14BCDA1E7DE20D4DEF546103257AA9` |
| SSDEEP | `1536:JeLHDBPMbxDrTY7GVRdJqGc2S44xFsUzZYqPpXXXmf09RlL87t4Ipqt3NWj5lhN0:Waxf1Os49GSIpSN+lhH13uyHcH` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_a516398d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a516398d09ad1e99c923494328b73110ac071c869c9e1590f0a9251e06cd04e9"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-12 13:31:11"
  condition:
    hash.sha256(0, filesize) == "a516398d09ad1e99c923494328b73110ac071c869c9e1590f0a9251e06cd04e9"
}
```

### Sample 44: `33d4383c15fada07`

| Field | Value |
|---|---|
| SHA-256 | `33d4383c15fada07f6dfb87bcb4aa99071398db250ed8adee6a6030a05dfb986` |
| Family label | `unknown` |
| File name | `k7i.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:30:16` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3feb82e75983e0805e3afc4cc89a5cea` |
| SHA-1 | `5b117cd242e41af0ebe16b57746da398aa81e66c` |
| SHA-256 | `33d4383c15fada07f6dfb87bcb4aa99071398db250ed8adee6a6030a05dfb986` |
| SHA3-384 | `ae2df08bd68255502b5693a2123257551f6cc7a1ab3b5181e755caca389b5e67404cdabf050915da519e15747e8dc841` |
| TLSH | `T1E0219BF0F574DA30794C146EBE4915353FD7293E22BE7A2162938C00263E85D265CA3C` |
| SSDEEP | `24:+3bRb7OJXe+YHopnljWbHL2voyysnsA1ZbaYfWi/ncHV2//z/e:+31oXe+YI7jAHL2QAswTWi/nOV2//z/e` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_044_33d4383c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33d4383c15fada07f6dfb87bcb4aa99071398db250ed8adee6a6030a05dfb986"
    family = "unknown"
    file_name = "k7i.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:30:16"
  condition:
    hash.sha256(0, filesize) == "33d4383c15fada07f6dfb87bcb4aa99071398db250ed8adee6a6030a05dfb986"
}
```

### Sample 45: `24c65c396762bdc6`

| Field | Value |
|---|---|
| SHA-256 | `24c65c396762bdc69c73658a0761472121bdb4b831a0a95be61a91f99b34e127` |
| Family label | `CoinMiner` |
| File name | `x.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:30:13` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `51d528a6a7cf22b87f507b56f5efcce1` |
| SHA-1 | `67fa8da058a467f6a607a7fb5b2856c06180caea` |
| SHA-256 | `24c65c396762bdc69c73658a0761472121bdb4b831a0a95be61a91f99b34e127` |
| SHA3-384 | `96e42f47c9107894d141c50f1e988ae96ae42c7cc3cb84e7a4e7328a609ca29dc8aa257977cdfe6ce0ba52f9b1f9f9ac` |
| TLSH | `T1BC0148B6BD389A71BE8CC828F9DD653F5C839D7742F278C5C49AB8145A1D80A3085D60` |
| SSDEEP | `12:7WiyRIpANZXIxEgpZbFFFnwGZNermQFH4GxIpL63U0tGB/4/RZPPX/2nIUeLLwwI:7WBRFNpGHTFFwGCrjSB/4/vtB3Chz` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_045_24c65c39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24c65c396762bdc69c73658a0761472121bdb4b831a0a95be61a91f99b34e127"
    family = "CoinMiner"
    file_name = "x.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:30:13"
  condition:
    hash.sha256(0, filesize) == "24c65c396762bdc69c73658a0761472121bdb4b831a0a95be61a91f99b34e127"
}
```

### Sample 46: `51553cdec3e91c4a`

| Field | Value |
|---|---|
| SHA-256 | `51553cdec3e91c4af1c3031595c7dede636bfa16067ca35554a13e14ff5b134e` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-12 13:30:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0f65bf2de011f6390d7511301e2de0dc` |
| SHA-1 | `897ab780bf94740704e67a0315491ec3b5ceb0ba` |
| SHA-256 | `51553cdec3e91c4af1c3031595c7dede636bfa16067ca35554a13e14ff5b134e` |
| SHA3-384 | `4bf67c173657ea6d1d06b6922fe3820ed9f050970cd6368144a21cba165f48eb72050571060eaed97978c530c79c1db4` |
| TLSH | `T12BE39CD2F001CD3EFC4BD77789674A09F221A3A112831E32616BF863AA361954D7FE85` |
| SSDEEP | `3072:Xp6l+zLaRiLZlfHjCaYixENdts6GVim4EeRbnYvt27zHvrGH3X:Z669lfHjTYixEjtsom5eRbnq2nPrGXX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_51553cde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51553cdec3e91c4af1c3031595c7dede636bfa16067ca35554a13e14ff5b134e"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-12 13:30:11"
  condition:
    hash.sha256(0, filesize) == "51553cdec3e91c4af1c3031595c7dede636bfa16067ca35554a13e14ff5b134e"
}
```

### Sample 47: `3746ef0cb04494c5`

| Field | Value |
|---|---|
| SHA-256 | `3746ef0cb04494c5427982927994d616c8a71b464c6578b479c5f4fc4bf742cc` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-12 13:28:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `85e56b77d11332985b948a0d44be5673` |
| SHA-1 | `f2dfb6d7b86466502c3dd97152f958a42e3951f3` |
| SHA-256 | `3746ef0cb04494c5427982927994d616c8a71b464c6578b479c5f4fc4bf742cc` |
| SHA3-384 | `ded6e38e6b24768f38cc266a874d17d9764b0c11af31626c4df69c5e10110b4fa31762b9d6c297ee32f8c30fa7515ed6` |
| TLSH | `T152F36C22797B5D1BC4C4A4BB21F78332F2F6538910BCDA1D7DE20D8DEB646403257AA9` |
| SSDEEP | `1536:y1xiUuaVP+Z3YaDRGFI0aKCTTTAKUwNyWAx+I9xKg/A5m2/Hkwf38sBt9mpBt3Nb:ymmVm3YkGD4Ao7dLrk/NwoTH50fUH/J` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_047_3746ef0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3746ef0cb04494c5427982927994d616c8a71b464c6578b479c5f4fc4bf742cc"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-12 13:28:13"
  condition:
    hash.sha256(0, filesize) == "3746ef0cb04494c5427982927994d616c8a71b464c6578b479c5f4fc4bf742cc"
}
```

### Sample 48: `5b3d59de51ba9721`

| Field | Value |
|---|---|
| SHA-256 | `5b3d59de51ba97218fa35da8dfe540cbf1500d05d1e0c3c58baa829e1dce327f` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-12 13:28:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dc5622a55f4c4677ba0b1ea6c71ff849` |
| SHA-1 | `f3933747a497424378915e5495e4a67fab5c3504` |
| SHA-256 | `5b3d59de51ba97218fa35da8dfe540cbf1500d05d1e0c3c58baa829e1dce327f` |
| SHA3-384 | `340f977db026cfd1dac5cc581de42953e2317ab426bbf2b71839208bbca085ae9c91e92a4a982fdf650de51875c11191` |
| TLSH | `T1E1D38DC6D787D1BBE81905752067F3339330A97A0031DA87DBA8ED36EC26B03951A76D` |
| TELFHASH | `t16b412df9bea20cd877d09c03c2cea712ea3a957f242436fa05b516e435f2411507ad39` |
| SSDEEP | `3072:a6/RlWE9Ll218EjdJP7FGLmmNuH0D1Hd:a6vWE98pdFSKUD19` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_5b3d59de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b3d59de51ba97218fa35da8dfe540cbf1500d05d1e0c3c58baa829e1dce327f"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-12 13:28:11"
  condition:
    hash.sha256(0, filesize) == "5b3d59de51ba97218fa35da8dfe540cbf1500d05d1e0c3c58baa829e1dce327f"
}
```

### Sample 49: `2a2db89250582c58`

| Field | Value |
|---|---|
| SHA-256 | `2a2db89250582c5821ee546bcfacfad2616a2425575e3e1af255991ca71d8884` |
| Family label | `unknown` |
| File name | `femboy.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:27:14` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `eb56d63e0eef1c7e5901365b0e2903b3` |
| SHA-1 | `07edb5eb8d434245cda09a6d894403d8ec92cbce` |
| SHA-256 | `2a2db89250582c5821ee546bcfacfad2616a2425575e3e1af255991ca71d8884` |
| SHA3-384 | `3ef5df47c69c6eae3dd806b0a57bb9fc354175e930a6231aadf9a6be099d83927a5ac2123b341a9b5a6b51b6d85d2ec8` |
| TLSH | `T1F9119BBAF8A8947035450C3C16DA69805453175B037A3D28F05FDAA93FED195732C776` |
| SSDEEP | `24:8ALRX2Yvy8KtKaKf3GLp3SZqqPUxH8sd2fH:vLx2Yvy8KtKaKf3GFMZUxH8sd2fH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_049_2a2db892
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a2db89250582c5821ee546bcfacfad2616a2425575e3e1af255991ca71d8884"
    family = "unknown"
    file_name = "femboy.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:27:14"
  condition:
    hash.sha256(0, filesize) == "2a2db89250582c5821ee546bcfacfad2616a2425575e3e1af255991ca71d8884"
}
```

### Sample 50: `957e20e9220bc6d8`

| Field | Value |
|---|---|
| SHA-256 | `957e20e9220bc6d81f4b045af159b0ccac44bb1a8a8492d8382bed387f56a0d5` |
| Family label | `unknown` |
| File name | `wd_dvr.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:27:11` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `932296b93e89c3332f9edee88344c3fb` |
| SHA-1 | `16cfa1accd3975264ac5e077a92e24e71bc1f9f0` |
| SHA-256 | `957e20e9220bc6d81f4b045af159b0ccac44bb1a8a8492d8382bed387f56a0d5` |
| SHA3-384 | `9e46fa1182646c9bdb80069faccadc9109c30b7196d38e88dfa410425f8ff1a84061bacf77aa52eb8190a9c34a8280c9` |
| TLSH | `T150F0059972802872E733DA60CF056619928A759D8B54724DB14350D21D6D11D8875ED3` |
| SSDEEP | `12:8z1S4RWBCJQRQ2WDgGvYI7ULCLKyuWb2OzOI09K4iF280v:8zY4ABCG22WDg4YkUOLf0SOIMZd` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_050_957e20e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "957e20e9220bc6d81f4b045af159b0ccac44bb1a8a8492d8382bed387f56a0d5"
    family = "unknown"
    file_name = "wd_dvr.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:27:11"
  condition:
    hash.sha256(0, filesize) == "957e20e9220bc6d81f4b045af159b0ccac44bb1a8a8492d8382bed387f56a0d5"
}
```

### Sample 51: `9b91639fdd73ed1f`

| Field | Value |
|---|---|
| SHA-256 | `9b91639fdd73ed1f0d465cc2297287c0b72ef83c01a135ad52577226336320de` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-12 13:27:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a304cadf657c5ffb8d4a7f9dceb23436` |
| SHA-1 | `72b04dc5febb94723cb61322c9fdf48e67ee1f9e` |
| SHA-256 | `9b91639fdd73ed1f0d465cc2297287c0b72ef83c01a135ad52577226336320de` |
| SHA3-384 | `dc1d82bb5c055ffa209b9a0b8d8a9d1a41aa9b0f2e12a40b732fe17113180c6b7a363e3efad7fd3eb9c84b423df80bea` |
| TLSH | `T17FF34C4AFD809B25D9C625BBFE5E528D33131BB8D3EE71129D245B25238B91B0F3B501` |
| TELFHASH | `t127c08011c984849cf2968cc48cf37755e1c0f6574b4828e53348be9e74f3cc6a001d13` |
| SSDEEP | `3072:c//IhuPkB8t9xWxS8TfxrOk8vlV8OgZG/95SKK7aXdwL0ePfuRHc73ZHuvuGHh:c/yuPkqwTTfxrO3uG/3Sn7aXdwL0guy8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_9b91639f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b91639fdd73ed1f0d465cc2297287c0b72ef83c01a135ad52577226336320de"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-12 13:27:09"
  condition:
    hash.sha256(0, filesize) == "9b91639fdd73ed1f0d465cc2297287c0b72ef83c01a135ad52577226336320de"
}
```

### Sample 52: `11417315867b739d`

| Field | Value |
|---|---|
| SHA-256 | `11417315867b739d7653542d4a6bd04592f1f9a3a299a71aa4bf312af721940e` |
| Family label | `unknown` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:25:15` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `00eab85b33a7a90aca5fdda10f1f3175` |
| SHA-1 | `4d992744c3e68f7119f44f259a3fb18f9014c28c` |
| SHA-256 | `11417315867b739d7653542d4a6bd04592f1f9a3a299a71aa4bf312af721940e` |
| SHA3-384 | `0a529f59cf27b70a56efcfd2f67cde144a412bdce90e6f6a79c0a0ddac7a362d27eaed8bf253d3c495565ef1dfd62dbe` |
| TLSH | `T1520289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jV7ZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jBCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_052_11417315
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11417315867b739d7653542d4a6bd04592f1f9a3a299a71aa4bf312af721940e"
    family = "unknown"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:25:15"
  condition:
    hash.sha256(0, filesize) == "11417315867b739d7653542d4a6bd04592f1f9a3a299a71aa4bf312af721940e"
}
```

### Sample 53: `ab3de3c53efe272a`

| Field | Value |
|---|---|
| SHA-256 | `ab3de3c53efe272a82c41bc51e00803519962cde0037f6ccb305ad42959ca162` |
| Family label | `Mirai` |
| File name | `nabmips` |
| File type | `elf` |
| First seen | `2026-12-12 13:25:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `06d30ae673dece733ed1412296f18f6b` |
| SHA-1 | `5373fb8aefc879b2d7644205bd39cc9e393c9f02` |
| SHA-256 | `ab3de3c53efe272a82c41bc51e00803519962cde0037f6ccb305ad42959ca162` |
| SHA3-384 | `dfa04ad2c8e22d223212067619548a9a7dd624d9eeac9462d5d514b08554817d450d70659243ceb2dc46ec645a61091f` |
| TLSH | `T14814E80E7E218F7DF76987354BB78B25A75933D626E1C681D1ACE9001E2034D642FFA8` |
| TELFHASH | `t1b331bf1c497423e097710c9a1aedff73d56030df4b222d3b8e11a8ad6abc8825e00c1c` |
| SSDEEP | `3072:rWUqC3iKvOLfQPoLOZGuTh0nAN4agb7OCOWZOSL7/mH3AfiH0F:rWBOBkfQACZGuFN4agb7O9rWTmXA6UF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_053_ab3de3c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab3de3c53efe272a82c41bc51e00803519962cde0037f6ccb305ad42959ca162"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-12 13:25:13"
  condition:
    hash.sha256(0, filesize) == "ab3de3c53efe272a82c41bc51e00803519962cde0037f6ccb305ad42959ca162"
}
```

### Sample 54: `b13224e1db350559`

| Field | Value |
|---|---|
| SHA-256 | `b13224e1db35055940186c239aedd8d6c0ca7180f2c8329f972551b4baaf0474` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:24:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42306974e04ca9099487ab8f0a3fcb05` |
| SHA-1 | `0d6a9d59ef8d250d71454cbe8834554ffab902d0` |
| SHA-256 | `b13224e1db35055940186c239aedd8d6c0ca7180f2c8329f972551b4baaf0474` |
| SHA3-384 | `b742b22225bb1c1dfc5fea2de3ce0ff71942ea657d984171cfd12719da7836dc7945ba3f7b876df3cad7ff9a51266081` |
| TLSH | `T1C4556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSr:SDjxB4m5n8XlaPWi+d+a4TjxQP4N` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_054_b13224e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b13224e1db35055940186c239aedd8d6c0ca7180f2c8329f972551b4baaf0474"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:24:12"
  condition:
    hash.sha256(0, filesize) == "b13224e1db35055940186c239aedd8d6c0ca7180f2c8329f972551b4baaf0474"
}
```

### Sample 55: `3bd8fc71012b474d`

| Field | Value |
|---|---|
| SHA-256 | `3bd8fc71012b474d7372674d5390b01132791405555c9fed80f3251b876180eb` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:23:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `145e9cb2630556541d6a0c0b5db7cffe` |
| SHA-1 | `97f0132af7c0126cd98c259c66fb0c168bd870f6` |
| SHA-256 | `3bd8fc71012b474d7372674d5390b01132791405555c9fed80f3251b876180eb` |
| SHA3-384 | `865eb61c3bb1f3e08bf1581e07b551dba5bcd21c03d7aede1a89f85afd8d21e092d15dbcc64fed790591f8c51fdca7b0` |
| TLSH | `T112556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcS9:SDjxB4m5n8XlaPWi+d+a4TjxQP4/` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_055_3bd8fc71
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bd8fc71012b474d7372674d5390b01132791405555c9fed80f3251b876180eb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:23:11"
  condition:
    hash.sha256(0, filesize) == "3bd8fc71012b474d7372674d5390b01132791405555c9fed80f3251b876180eb"
}
```

### Sample 56: `9d9d074ff660d61f`

| Field | Value |
|---|---|
| SHA-256 | `9d9d074ff660d61f3ef03f06a374d0fefe0188fd395fa3df7df4913d4002bc5f` |
| Family label | `Mirai` |
| File name | `zermpsl` |
| File type | `elf` |
| First seen | `2026-12-12 13:22:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a19e41184ddc6f5d7e385c8c39e43fa9` |
| SHA-1 | `1600ae6b730fd81c134dc21894a1366519c467e0` |
| SHA-256 | `9d9d074ff660d61f3ef03f06a374d0fefe0188fd395fa3df7df4913d4002bc5f` |
| SHA3-384 | `0a05bf1156e2c2d72b6adc681781bcead985d06a4f47f75cc811de6cda5cfaab5e0e47d227b2bb5a3d217980d623de74` |
| TLSH | `T125041906BF210FFBD86FCD3746B90B06258D655322A83BB53674C928F64B24F59E3864` |
| SSDEEP | `3072:oa1nNwIlZbc4hVPtnEL+yvkzBdaBZ++/4DuImHe7uzHS:rm6Zw4hVivvSY++AaIm+7ky` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_9d9d074f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d9d074ff660d61f3ef03f06a374d0fefe0188fd395fa3df7df4913d4002bc5f"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:22:09"
  condition:
    hash.sha256(0, filesize) == "9d9d074ff660d61f3ef03f06a374d0fefe0188fd395fa3df7df4913d4002bc5f"
}
```

### Sample 57: `dc6f37608b110ff3`

| Field | Value |
|---|---|
| SHA-256 | `dc6f37608b110ff3799304e6190b30963491e1d5deb7558ce5c4448044007eff` |
| Family label | `unknown` |
| File name | `wd_f660.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:21:10` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c064d565eb15afeb116584c03ad30111` |
| SHA-1 | `ef8f537362ce8dece8636d9de7f9b5a3ec46672a` |
| SHA-256 | `dc6f37608b110ff3799304e6190b30963491e1d5deb7558ce5c4448044007eff` |
| SHA3-384 | `827c237607e1c5113a264774bc10f99a00819116c9ab49c031d2856122f579d517135f6141655895f46eab302b83d195` |
| TLSH | `T102E0C0A7F92C7C236A073D41D90F298C58EF36794C75349430C62AA110AD12C4551A28` |
| SSDEEP | `6:hoTIP3baDbSfMYWw1O+Irx2IrOHAMUQk22IfKSPAiFZqDFrKwc2cD080v:vraDefSwxI7MUCf4iF280v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_057_dc6f3760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc6f37608b110ff3799304e6190b30963491e1d5deb7558ce5c4448044007eff"
    family = "unknown"
    file_name = "wd_f660.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:21:10"
  condition:
    hash.sha256(0, filesize) == "dc6f37608b110ff3799304e6190b30963491e1d5deb7558ce5c4448044007eff"
}
```

### Sample 58: `050883ec24ec31a5`

| Field | Value |
|---|---|
| SHA-256 | `050883ec24ec31a5053e7e31e4e86c9f64c95be744382c7db474c1fab71d5170` |
| Family label | `Mirai` |
| File name | `nklarm6` |
| File type | `elf` |
| First seen | `2026-12-12 13:19:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0cfa80f37bcd6215c3101b48ac2014db` |
| SHA-1 | `2a09b4b2fc12651a99b2cd0ae3dab2b67ef2d27d` |
| SHA-256 | `050883ec24ec31a5053e7e31e4e86c9f64c95be744382c7db474c1fab71d5170` |
| SHA3-384 | `b450406a235a2bbf636c054edcb8feb250b9ca8a9a66ae17d2ceb50c7eae245c6c7bd1e8087a128f0d2a3414a62c929c` |
| TLSH | `T1DEE34C56BD919B22D5C126BBFE5E528D33131BB8D3DE72139D246B20638B8270F3B911` |
| TELFHASH | `t158412354dfac2eae7be0818ce26e5005dfe531dd3b262452de89a71f6d920d27039852` |
| SSDEEP | `3072:CwLuBpKy4GPPzGZo4U4y+StE2dTrHqS/KaT0N9j336HuguuHw:CwCBpCGPPzGZonPdTrKSCaQD36OgJQ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_058_050883ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "050883ec24ec31a5053e7e31e4e86c9f64c95be744382c7db474c1fab71d5170"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:19:09"
  condition:
    hash.sha256(0, filesize) == "050883ec24ec31a5053e7e31e4e86c9f64c95be744382c7db474c1fab71d5170"
}
```

### Sample 59: `22e53dc54a39d158`

| Field | Value |
|---|---|
| SHA-256 | `22e53dc54a39d158bd0c6020596ad71bfbdd5b639fd9dda55916cc81e8c5e83a` |
| Family label | `CoinMiner` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:18:10` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa179b9e8b7de8bec198841e25c9f9ae` |
| SHA-1 | `3612b010f340f410564f71527b8b9ce52c3adefb` |
| SHA-256 | `22e53dc54a39d158bd0c6020596ad71bfbdd5b639fd9dda55916cc81e8c5e83a` |
| SHA3-384 | `a018f65c81e575afc025f18136b37dd5da721340581b88ddeb49209fde36abf0e3940a8a6a51a716660817b6c1d2adf3` |
| TLSH | `T1220289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jViZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:j0CqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_059_22e53dc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22e53dc54a39d158bd0c6020596ad71bfbdd5b639fd9dda55916cc81e8c5e83a"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:18:10"
  condition:
    hash.sha256(0, filesize) == "22e53dc54a39d158bd0c6020596ad71bfbdd5b639fd9dda55916cc81e8c5e83a"
}
```

### Sample 60: `5d0adb48b48b7a29`

| Field | Value |
|---|---|
| SHA-256 | `5d0adb48b48b7a293e4ca231f0be091e78704abe60c881fa4d3174742048ceb3` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:17:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c93f35b07648d106ef672954ecd2165d` |
| SHA-1 | `f9ecd0899c5d0c250e1e5472c01bdb2dd52142c0` |
| SHA-256 | `5d0adb48b48b7a293e4ca231f0be091e78704abe60c881fa4d3174742048ceb3` |
| SHA3-384 | `7decda21fe31e6482982dcc1c8f4f8b1a64c0aa66854e664273f3d1066069ad40a873ec3ad88a361852e76fc7b096831` |
| TLSH | `T159556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSd:SDjxB4m5n8XlaPWi+d+a4TjxQP4/` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_060_5d0adb48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d0adb48b48b7a293e4ca231f0be091e78704abe60c881fa4d3174742048ceb3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:17:10"
  condition:
    hash.sha256(0, filesize) == "5d0adb48b48b7a293e4ca231f0be091e78704abe60c881fa4d3174742048ceb3"
}
```

### Sample 61: `e998ce380f678eb3`

| Field | Value |
|---|---|
| SHA-256 | `e998ce380f678eb3705a797b76da322e1ec08ea953513ff6a76834258c9d6025` |
| Family label | `unknown` |
| File name | `sv2` |
| File type | `sh` |
| First seen | `2026-12-12 13:16:12` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9c83bedc84e7f1e901370197afbf061f` |
| SHA-1 | `3cc8430a6ce8041ce5e800368281f77e8d2bcdbe` |
| SHA-256 | `e998ce380f678eb3705a797b76da322e1ec08ea953513ff6a76834258c9d6025` |
| SHA3-384 | `68270a228e7988a608aaec20119c4b54025f212d97f112a24f1a376588979201a914c297861fbbcf675d8201cf08a617` |
| TLSH | `T1D50199B2BB15BEB47D1A5EF511CD0060FDCBC973083D32217083085E20E4E08B523729` |
| SSDEEP | `12:JI5PEFZOUJnXN2LvP7lLNrLRL4oAiOIndMtkJnXN2Ll:/FngLH7l9tMaOIndM6gLl` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_061_e998ce38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e998ce380f678eb3705a797b76da322e1ec08ea953513ff6a76834258c9d6025"
    family = "unknown"
    file_name = "sv2"
    file_type = "sh"
    first_seen = "2026-12-12 13:16:12"
  condition:
    hash.sha256(0, filesize) == "e998ce380f678eb3705a797b76da322e1ec08ea953513ff6a76834258c9d6025"
}
```

### Sample 62: `f2de0bfa2a9bc204`

| Field | Value |
|---|---|
| SHA-256 | `f2de0bfa2a9bc20416dfcb00afc600767bd83eed8c3ac3314b866bafdc538023` |
| Family label | `CoinMiner` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:16:09` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `52e239088cf3b7ebf9dae46a5f5c71f2` |
| SHA-1 | `c9ac15f7188af967fdfce0d11e83af199c6de977` |
| SHA-256 | `f2de0bfa2a9bc20416dfcb00afc600767bd83eed8c3ac3314b866bafdc538023` |
| SHA3-384 | `9596487b76f56ec4ed867e9131dc22162b44867232927a5dcbc56d87c3efb980a574fd007fb1ad566d97e29bbc024062` |
| TLSH | `T1AE0289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jVrZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jZCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_062_f2de0bfa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2de0bfa2a9bc20416dfcb00afc600767bd83eed8c3ac3314b866bafdc538023"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:16:09"
  condition:
    hash.sha256(0, filesize) == "f2de0bfa2a9bc20416dfcb00afc600767bd83eed8c3ac3314b866bafdc538023"
}
```

### Sample 63: `2001dad352616643`

| Field | Value |
|---|---|
| SHA-256 | `2001dad35261664369b47171fd0d94ff323a413e156677638f415194f110ad4e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:15:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `10763b6f8e04a28d5aa952cdcaa5173f` |
| SHA-1 | `884b51293f707f5b0f48e09603e5a1354ea483d5` |
| SHA-256 | `2001dad35261664369b47171fd0d94ff323a413e156677638f415194f110ad4e` |
| SHA3-384 | `7db138b485ed809232c175a3b73008b0413b1b13ff72a3ca8babd5ea0ad89bbad373c46d0ef44b89a98545be0ed70e12` |
| TLSH | `T145556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSz:SDjxB4m5n8XlaPWi+d+a4TjxQP4R` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_063_2001dad3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2001dad35261664369b47171fd0d94ff323a413e156677638f415194f110ad4e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:15:12"
  condition:
    hash.sha256(0, filesize) == "2001dad35261664369b47171fd0d94ff323a413e156677638f415194f110ad4e"
}
```

### Sample 64: `ac385e75d68c784c`

| Field | Value |
|---|---|
| SHA-256 | `ac385e75d68c784cf97a70423ba1b684e3c1872fef489674d9a1641339ee6850` |
| Family label | `unknown` |
| File name | `run.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:14:21` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f75af14c4502007fc28c7ceec61093fc` |
| SHA-1 | `4e266fddd6f33acdfa19ab5936f8387b701919c9` |
| SHA-256 | `ac385e75d68c784cf97a70423ba1b684e3c1872fef489674d9a1641339ee6850` |
| SHA3-384 | `871ab8b5bf189536b68e64e44b7d38649054693f19388a977d45991f2a1663f386e76cb7381dfa7b217735fd731dcdd9` |
| TLSH | `T190E08CE1E5214012F88FA2277B8D05719A8294EF10D420AAF09F48A07E0806892AD2BE` |
| SSDEEP | `6:hos66OXF1z9BDt5K+J7NIK+5qAK+J7NIK+5lBdKK+5yFFI5dBFD5KvcDFz:uXFB9B55II+IHTL65YY` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_064_ac385e75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac385e75d68c784cf97a70423ba1b684e3c1872fef489674d9a1641339ee6850"
    family = "unknown"
    file_name = "run.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:14:21"
  condition:
    hash.sha256(0, filesize) == "ac385e75d68c784cf97a70423ba1b684e3c1872fef489674d9a1641339ee6850"
}
```

### Sample 65: `4aeb9842b01141ad`

| Field | Value |
|---|---|
| SHA-256 | `4aeb9842b01141ad99384cac255ae3f68938938691e61cf008b9af2ddf5fc184` |
| Family label | `unknown` |
| File name | `b` |
| File type | `sh` |
| First seen | `2026-12-12 13:14:18` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `13292a47830ffac2aa27539d5d3535f6` |
| SHA-1 | `6fa2087993ed66802b74ec8d2253a36aa644890d` |
| SHA-256 | `4aeb9842b01141ad99384cac255ae3f68938938691e61cf008b9af2ddf5fc184` |
| SHA3-384 | `dd8a7ee6b8cbf000584b18648c901fd078a570535b982670491686f8d4c4b0a58fbbc8e46e433a4cbc786f4fcbfb09f5` |
| TLSH | `T1EDE1D963FD6451F2923900799C1B80701B473D178A667C28B6DF92A5BF8839671F5FE0` |
| SSDEEP | `192:qfItCfjku93ujAuKrpQ/NA4bcMiEb3b9wtt/Xp/XqXtz:Igcst9iEbZx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_065_4aeb9842
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4aeb9842b01141ad99384cac255ae3f68938938691e61cf008b9af2ddf5fc184"
    family = "unknown"
    file_name = "b"
    file_type = "sh"
    first_seen = "2026-12-12 13:14:18"
  condition:
    hash.sha256(0, filesize) == "4aeb9842b01141ad99384cac255ae3f68938938691e61cf008b9af2ddf5fc184"
}
```

### Sample 66: `a45aa73c722b0c0a`

| Field | Value |
|---|---|
| SHA-256 | `a45aa73c722b0c0a90934c70a2e6e816f943462971eae88b7fe22f4abc97874e` |
| Family label | `CoinMiner` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:14:16` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e8f6e2e01797d15e4c3e80fef0013479` |
| SHA-1 | `21ed828bf2f777eaa0c102e15f6e75aa709e4e38` |
| SHA-256 | `a45aa73c722b0c0a90934c70a2e6e816f943462971eae88b7fe22f4abc97874e` |
| SHA3-384 | `2606aa53e92c7f1fa61d1cf95cf8eee26dbbfa7548a63ef8544763d524ff86e4c3ce045540a6dcd8c4aed9c7214161fc` |
| TLSH | `T15B0289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jVJZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jLCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_066_a45aa73c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a45aa73c722b0c0a90934c70a2e6e816f943462971eae88b7fe22f4abc97874e"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:14:16"
  condition:
    hash.sha256(0, filesize) == "a45aa73c722b0c0a90934c70a2e6e816f943462971eae88b7fe22f4abc97874e"
}
```

### Sample 67: `c8ea3b2bbf31704b`

| Field | Value |
|---|---|
| SHA-256 | `c8ea3b2bbf31704b5407f6b818f5e995ae784ddbd4182a56562235a1e8f79c8a` |
| Family label | `Mirai` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-12 13:14:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `580b8d72b831ba88991acd0c50b2abe2` |
| SHA-1 | `9d5867b3ef554e743b9d4f88831e33a22eff3c04` |
| SHA-256 | `c8ea3b2bbf31704b5407f6b818f5e995ae784ddbd4182a56562235a1e8f79c8a` |
| SHA3-384 | `6cefac3d3c405e63bebbf0e4a85c6e07007fc4fc9e0d52e8f6d0f8884bea95c41d35dfabac622a4b997a0c3d4abd91e3` |
| TLSH | `T18EF33B5AFD819B21D9D125BBFE5E528D33131BB8E3EA31129D245B2463CB91B0F3B901` |
| TELFHASH | `t1b6c01291f9448479b2d148b1c6f36b73b7d4e17a97501c947546be4edaa3d269400602` |
| SSDEEP | `3072:T45If7n3x2zNXLKyq1FsGYiTANStKIimna9LTD4Wn1IxLOn3MH3Ef7HA:T42fb3x2zNXLKyqvANSsIDna9LTD4A1I` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_067_c8ea3b2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8ea3b2bbf31704b5407f6b818f5e995ae784ddbd4182a56562235a1e8f79c8a"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-12 13:14:13"
  condition:
    hash.sha256(0, filesize) == "c8ea3b2bbf31704b5407f6b818f5e995ae784ddbd4182a56562235a1e8f79c8a"
}
```

### Sample 68: `22616714f515a941`

| Field | Value |
|---|---|
| SHA-256 | `22616714f515a941e35b7393e8488fc49bc242f65accb9d7c6b0ddae100cfa04` |
| Family label | `Mirai` |
| File name | `nabarm` |
| File type | `elf` |
| First seen | `2026-12-12 13:14:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fa4e6c173013a037219b12606c69d4ca` |
| SHA-1 | `f6f15e6002e509bd56a89d061158bf4bc3fae736` |
| SHA-256 | `22616714f515a941e35b7393e8488fc49bc242f65accb9d7c6b0ddae100cfa04` |
| SHA3-384 | `e25ef0af9342ee57c17944e6d6ab0e32916d64eb2768c5a55f99819aa6ee07417a1f2116c87f22c970e07d8036880f24` |
| TLSH | `T110E35C45FD419A22C6C656B7FF1E42CD372713B8C3EA32079D296F24638B8660E3B546` |
| TELFHASH | `t143d0120546458598111504f5c0fb5a79d378f5a6591330e449ac7d468a92e577522e01` |
| SSDEEP | `3072:OVLtrifnPwjaNIQf25SE3tCrr8qgDnl76RpYyUCytsMN0fh:OV5Go4vmzpnlGkyUCTMN05` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_068_22616714
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22616714f515a941e35b7393e8488fc49bc242f65accb9d7c6b0ddae100cfa04"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:14:11"
  condition:
    hash.sha256(0, filesize) == "22616714f515a941e35b7393e8488fc49bc242f65accb9d7c6b0ddae100cfa04"
}
```

### Sample 69: `3b86b9969053f933`

| Field | Value |
|---|---|
| SHA-256 | `3b86b9969053f9339724c2300eaad3be4e49093d99cf31df392ccd9d45e6902e` |
| Family label | `Mirai` |
| File name | `e0639344196c.elf` |
| File type | `elf` |
| First seen | `2026-12-12 13:14:01` |
| Reporter | `Eisberg` |
| Tags | `cowrie, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48620e7e3b2a44bdbd0ca4a8a8956e70` |
| SHA-1 | `959ffac3cacebfc9c47a561f2a1537deff1a1a35` |
| SHA-256 | `3b86b9969053f9339724c2300eaad3be4e49093d99cf31df392ccd9d45e6902e` |
| SHA3-384 | `469c2c08dcdfa35cdc257f4ab5775c49978f7669b12f47037033ab0b6361e1f99c0e7a2df00fed282d44ddb7ee617d3d` |
| TLSH | `T14431DC8E2F314EF8F155D93C87374A3567AE520847D04289E2ACE6406FC430E849E7E9` |
| SSDEEP | `24:3u4dsgph8AmsiRD8AmyT/z2HdllPDMqtWB4u37I8pa8+Ddz3N9l5zBkEp7ilAGnk:exgpEuQ2H7m1ErD/9LuEp8nn2T` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_3b86b996
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b86b9969053f9339724c2300eaad3be4e49093d99cf31df392ccd9d45e6902e"
    family = "Mirai"
    file_name = "e0639344196c.elf"
    file_type = "elf"
    first_seen = "2026-12-12 13:14:01"
  condition:
    hash.sha256(0, filesize) == "3b86b9969053f9339724c2300eaad3be4e49093d99cf31df392ccd9d45e6902e"
}
```

### Sample 70: `6b079559f944916e`

| Field | Value |
|---|---|
| SHA-256 | `6b079559f944916e0555c264f77da92fba717783a34327689cb302ac778a5a98` |
| Family label | `Mirai` |
| File name | `nklmpsl` |
| File type | `elf` |
| First seen | `2026-12-12 13:13:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d76e92a329f285ceb407b787cf9ce73` |
| SHA-1 | `a02535c4d8930779202d83769eefb4b24a30533a` |
| SHA-256 | `6b079559f944916e0555c264f77da92fba717783a34327689cb302ac778a5a98` |
| SHA3-384 | `d4d1e83135816848a771ae6a5b6c7fe1b0bfe5d45ce766313c473dd5b6010b332eef737c9fc19f08a535c575e2fc67ca` |
| TLSH | `T18A040806BF214FFBD86FDD3742B90B46258C555322A83BB53674C928F64B20B5EE3864` |
| SSDEEP | `3072:G5DC30ZtHTiJplcPtkuWoXSCPCgxq0tNbVnvkHe7usHSg:GjHTeplcI3ZB0tV1vk+7byg` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_6b079559
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b079559f944916e0555c264f77da92fba717783a34327689cb302ac778a5a98"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:13:12"
  condition:
    hash.sha256(0, filesize) == "6b079559f944916e0555c264f77da92fba717783a34327689cb302ac778a5a98"
}
```

### Sample 71: `7c5fa7eb850345ff`

| Field | Value |
|---|---|
| SHA-256 | `7c5fa7eb850345ff70846587b3555a03ad60cafe407ea1d39bb556544aa71a63` |
| Family label | `Mirai` |
| File name | `x.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:12:20` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff36feda22c95ea2edcd11ce22edb6bf` |
| SHA-1 | `b75f9abb2734a1d45a579141c09cd0985d8964a6` |
| SHA-256 | `7c5fa7eb850345ff70846587b3555a03ad60cafe407ea1d39bb556544aa71a63` |
| SHA3-384 | `62acd391231820732cfe39328e533cc3f26922f80cc2d383ca2cb30ee4acc23ee6e918b2b5bdaa588f3feb26fe6b2006` |
| TLSH | `T1F0F02DD4F210DC33B1455C58FF0E999866C7891D59687B4850C2ACB8B90E417F652711` |
| SSDEEP | `12:TWjMFeeT91EfdUztlXxwSo9KeguVs+2ukFrFztSfcN:iwHztlXGSo9KjuyuY58UN` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_7c5fa7eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c5fa7eb850345ff70846587b3555a03ad60cafe407ea1d39bb556544aa71a63"
    family = "Mirai"
    file_name = "x.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:12:20"
  condition:
    hash.sha256(0, filesize) == "7c5fa7eb850345ff70846587b3555a03ad60cafe407ea1d39bb556544aa71a63"
}
```

### Sample 72: `a80703926c26a5ad`

| Field | Value |
|---|---|
| SHA-256 | `a80703926c26a5adc8d3938ba13f78370d785e07e29bf7449c9aba51b0fbc2a8` |
| Family label | `unknown` |
| File name | `wd_dvr3.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:12:16` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `32d10de8123ccda6c506e5e9e395e99e` |
| SHA-1 | `804993e5ce0f8d2455bbdb0957fec1aae40f06f8` |
| SHA-256 | `a80703926c26a5adc8d3938ba13f78370d785e07e29bf7449c9aba51b0fbc2a8` |
| SHA3-384 | `fa2980b38c638b54385651338af08138c6f8b989031e8a32cfcba7e8425520a1f047d86caafe392e00d6b9bfbe219dce` |
| TLSH | `T17AE061E4B618A8325D7B4E5087195D4501CF347D675438D05CC61091234C52C6691E53` |
| SSDEEP | `6:hqz1S4REhr4BPICAMUBjKFqFBQ+Ir8OHAgFRZezNBDFXJqDFrKwc2cD080v:8z1S4RwcBPIDdVtFbI0Ie5rm80v` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_a8070392
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a80703926c26a5adc8d3938ba13f78370d785e07e29bf7449c9aba51b0fbc2a8"
    family = "unknown"
    file_name = "wd_dvr3.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:12:16"
  condition:
    hash.sha256(0, filesize) == "a80703926c26a5adc8d3938ba13f78370d785e07e29bf7449c9aba51b0fbc2a8"
}
```

### Sample 73: `1d439d42509dd675`

| Field | Value |
|---|---|
| SHA-256 | `1d439d42509dd6754bdd3ab1f4703bc3e744adf670bf47b65880532e99576aaa` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-12 13:12:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e888e12abee178a98356c46a8d97878d` |
| SHA-1 | `c50c729fdbd7e1cac75084674183750accffad63` |
| SHA-256 | `1d439d42509dd6754bdd3ab1f4703bc3e744adf670bf47b65880532e99576aaa` |
| SHA3-384 | `1f20054b31f42166e0e7f2713b3d07d76b8d29794454406b4a7391da899ac52352453aad5ebb3f10d0315ce3e7a58c29` |
| TLSH | `T135E34C56BD919B21D9C125BBFE1E528E33131BB8E3DE72125D146F60638B86B0F3B901` |
| TELFHASH | `t125c01215da116cd4a782c4d9c7e766184664f2bf020822e229d42ed65573ca3b619314` |
| SSDEEP | `3072:ECG2HO0k/soXOvhKnzOvW9f2eRktJcHlgDWsx48eca8WOaVW3iH3/fFH8:ECGsO0po+vUnzOvW90mFyWM4yaXQ3iXG` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_1d439d42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d439d42509dd6754bdd3ab1f4703bc3e744adf670bf47b65880532e99576aaa"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:12:13"
  condition:
    hash.sha256(0, filesize) == "1d439d42509dd6754bdd3ab1f4703bc3e744adf670bf47b65880532e99576aaa"
}
```

### Sample 74: `3dd153150bd3471d`

| Field | Value |
|---|---|
| SHA-256 | `3dd153150bd3471d5b5b18cfcffce57cc0009cfc33fd6a76e40f3c88834af882` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-12 13:12:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d6b878d0fbeed6d847acd315b7213202` |
| SHA-1 | `3c437d90cc9eb7bc306f22e62e62567490c7a4f9` |
| SHA-256 | `3dd153150bd3471d5b5b18cfcffce57cc0009cfc33fd6a76e40f3c88834af882` |
| SHA3-384 | `49487fd35122ae7a111338f3d9745488a002a6b70e2a9b65a397237ea88a1e546dbb6684e29bb54581a81607158beb34` |
| TLSH | `T106E37D05B7194947E1671EB02A3F27D5D3EE9AE011F0E685391EFB4E8236E360189ECD` |
| SSDEEP | `3072:V7SA2O1kyS9KusgMbC85V11EZ86zvevwidHE9f+HNh:V7FDSQus5C8f+86zvevDdk92th` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_3dd15315
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3dd153150bd3471d5b5b18cfcffce57cc0009cfc33fd6a76e40f3c88834af882"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:12:11"
  condition:
    hash.sha256(0, filesize) == "3dd153150bd3471d5b5b18cfcffce57cc0009cfc33fd6a76e40f3c88834af882"
}
```

### Sample 75: `4cfbf21ba8d970f1`

| Field | Value |
|---|---|
| SHA-256 | `4cfbf21ba8d970f1391dc4803c853d00902f2c37f709d33f9dbd09bc9a8f752d` |
| Family label | `CoinMiner` |
| File name | `mini5.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:11:11` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83b25d14d7c8ea42ef4ed72be564d340` |
| SHA-1 | `5933a2feb1763f6f17e1e094a327658ecc2c0dbf` |
| SHA-256 | `4cfbf21ba8d970f1391dc4803c853d00902f2c37f709d33f9dbd09bc9a8f752d` |
| SHA3-384 | `c8cec997617385ae14f2d48cf6d205a70ece12531f7e5a2a86fb7a9fdd899f77b07189c214a04bb84bb67d82af2454d3` |
| TLSH | `T1B9412DF0F835C876BA8D4C3E754807182CC35A6FDCF9BF91564AAD11451C65DB009A39` |
| SSDEEP | `48:Ez7R9CishWqQ1SreAAS4QV7KVZ7z4aNno6Ng3cP:EnRc8qQ1S+s2fz7` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_075_4cfbf21b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4cfbf21ba8d970f1391dc4803c853d00902f2c37f709d33f9dbd09bc9a8f752d"
    family = "CoinMiner"
    file_name = "mini5.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:11:11"
  condition:
    hash.sha256(0, filesize) == "4cfbf21ba8d970f1391dc4803c853d00902f2c37f709d33f9dbd09bc9a8f752d"
}
```

### Sample 76: `44b42408d952a404`

| Field | Value |
|---|---|
| SHA-256 | `44b42408d952a404e49f8b68659ae02de5e53dcbff6b866609a56191b3c7edd3` |
| Family label | `Mirai` |
| File name | `splsh4` |
| File type | `elf` |
| First seen | `2026-12-12 13:11:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1fb938b196ce0efb0c623751b1ec551` |
| SHA-1 | `be26bed96ddbcbb35b9e0138be26b464d3b90e27` |
| SHA-256 | `44b42408d952a404e49f8b68659ae02de5e53dcbff6b866609a56191b3c7edd3` |
| SHA3-384 | `1387cb3838038c1716072ac1143fed88330c28206972df391c9a287099e4be5e9bfcccea0510e9acfa1537df8e221fc9` |
| TLSH | `T109D3CF33C6A51D18E55D17B1B831DF395B22D4B0424B6FF664A9C6BE6083EC8B04D7B8` |
| SSDEEP | `3072:R0RELbUFRFGzcKH0A7DJMpi5IixrlcvK3k2xHAYuIHL:qcQFUVH3NWi53xKUk2xgYXr` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_44b42408
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44b42408d952a404e49f8b68659ae02de5e53dcbff6b866609a56191b3c7edd3"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-12 13:11:09"
  condition:
    hash.sha256(0, filesize) == "44b42408d952a404e49f8b68659ae02de5e53dcbff6b866609a56191b3c7edd3"
}
```

### Sample 77: `488d65447d06c57c`

| Field | Value |
|---|---|
| SHA-256 | `488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7` |
| Family label | `unknown` |
| File name | `488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:10:16` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f224c3132d5a7d7f045347457e124fae` |
| SHA-1 | `53745175c02ef23ff00143a5c7632d1b3c546336` |
| SHA-256 | `488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7` |
| SHA3-384 | `537d12804cefacbf9aaa096c2300eb220b4e25fe39a8f6c51c03d2eed6d74e2c12221ba8f8d05a0a6f30f77a062fe7a9` |
| TLSH | `T1795294E6F8789A303948903DAD8E6095A78A193B423E3D55B44EFC083F7D219713C77A` |
| SSDEEP | `192:eYxowKwhLxW80ujtcy5XXTwgJWLS5bL5bOhcZ8o5rZM/VF3dYOlXbtN+u:vOwrhVN0RyfHc1lBN+u` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_077_488d6544
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7"
    family = "unknown"
    file_name = "488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:10:16"
  condition:
    hash.sha256(0, filesize) == "488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7"
}
```

### Sample 78: `65dfbca70b42b35b`

| Field | Value |
|---|---|
| SHA-256 | `65dfbca70b42b35b88e0d3044386b7b257d671515c884a514aba22f10a99c20d` |
| Family label | `unknown` |
| File name | `sh-v1.txt` |
| File type | `sh` |
| First seen | `2026-12-12 13:10:12` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `42a8e9ceefe080e0e116ed3cac7db998` |
| SHA-1 | `f3dfb1335546b94d3466d6ecd7c9a4127664e61c` |
| SHA-256 | `65dfbca70b42b35b88e0d3044386b7b257d671515c884a514aba22f10a99c20d` |
| SHA3-384 | `f7248ffeb51de390efee69858342180f401ddda4b427f014ede56c731b169cc8c4b659eef5871f094838cae22ed878af` |
| TLSH | `T1644100E165757C33F2956D2CBC94D220FA87DAB389663CA3E082BB5575AC30A2061F25` |
| SSDEEP | `48:t6Ic14WObBVdKITidPT6AiTqlTzyQeTdTk0hWGeY2FB4I:QIahukFdGAXFGhA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_078_65dfbca7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65dfbca70b42b35b88e0d3044386b7b257d671515c884a514aba22f10a99c20d"
    family = "unknown"
    file_name = "sh-v1.txt"
    file_type = "sh"
    first_seen = "2026-12-12 13:10:12"
  condition:
    hash.sha256(0, filesize) == "65dfbca70b42b35b88e0d3044386b7b257d671515c884a514aba22f10a99c20d"
}
```

### Sample 79: `f1daa5b80e93e3e8`

| Field | Value |
|---|---|
| SHA-256 | `f1daa5b80e93e3e83cff48dab1d1db325499400d6e1092b6a1a06bb23335c01c` |
| Family label | `CoinMiner` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:09:16` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d4eb5637f63b4029ac727baf4a1bb625` |
| SHA-1 | `945e5f15e9fd180a0becc7dc052ed45bb17efa8e` |
| SHA-256 | `f1daa5b80e93e3e83cff48dab1d1db325499400d6e1092b6a1a06bb23335c01c` |
| SHA3-384 | `0c564a9144fd3b81f2ae492729ba5f2d3a76a080ab9bbc16d97ddf9f87db4e0ba062d4b14bce40456f29d44c8ca9f470` |
| TLSH | `T1E30289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CFE8283F3C45CE164B64` |
| SSDEEP | `192:jVsZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jqCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_079_f1daa5b8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1daa5b80e93e3e83cff48dab1d1db325499400d6e1092b6a1a06bb23335c01c"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:09:16"
  condition:
    hash.sha256(0, filesize) == "f1daa5b80e93e3e83cff48dab1d1db325499400d6e1092b6a1a06bb23335c01c"
}
```

### Sample 80: `85529d01dff09928`

| Field | Value |
|---|---|
| SHA-256 | `85529d01dff099286a413ce7093f3c4541cac6245fdee7578d1b4e8e9e69cdd0` |
| Family label | `unknown` |
| File name | `b.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:09:13` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `542fe50d0545141852183defee02c966` |
| SHA-1 | `42b93fffae0c496df055fcec954763e703086815` |
| SHA-256 | `85529d01dff099286a413ce7093f3c4541cac6245fdee7578d1b4e8e9e69cdd0` |
| SHA3-384 | `17069dcd769b528155b920d3b03f4ebffe97d9b0029abf8b4b305f93a6e211d3f3b3f3b7bce4e942155568c2e664ca44` |
| TLSH | `T106113AF1F6349D20F5899EBDE18900E09ED158EF5D933D5490866C78162E91C421576D` |
| SSDEEP | `24:BgK3K+uo9Ruo6uoSrBuoWTYT8KKgQCpnOQxFuS/:b3K+B9RB6BSrBBWTlYAQx4S/` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_080_85529d01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85529d01dff099286a413ce7093f3c4541cac6245fdee7578d1b4e8e9e69cdd0"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:09:13"
  condition:
    hash.sha256(0, filesize) == "85529d01dff099286a413ce7093f3c4541cac6245fdee7578d1b4e8e9e69cdd0"
}
```

### Sample 81: `4fae6669bd03e513`

| Field | Value |
|---|---|
| SHA-256 | `4fae6669bd03e5136f8fc4ea396b0e1efd6cd7deef85bd53dd35ce52b571e244` |
| Family label | `unknown` |
| File name | `tftp.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:08:20` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af92d7c536b8c4587ecb1fa377072433` |
| SHA-1 | `af716a87b4ac195c9beca93a032a1bc92282fefe` |
| SHA-256 | `4fae6669bd03e5136f8fc4ea396b0e1efd6cd7deef85bd53dd35ce52b571e244` |
| SHA3-384 | `5eaaf90290c844060d070a8ed1bb078988b3d92824ff2c526a39e0ec4d7a76843289191fbed005f9bab5ac491b486571` |
| TLSH | `T16431A4C029B16B7D8CD484272653A0BD647E79D55F2B1FC0D8EF38E8AB54682B650C4E` |
| SSDEEP | `24:MMNEBvi1IMaBFBvK9hBMTNTtqBvTm7T+MiJ1BvWP9xBPE8LQEByTvDp8+Q3tqBVK:MMNovi+MaB7v8hBMJcvIaMgLvA9HPr51` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_081_4fae6669
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4fae6669bd03e5136f8fc4ea396b0e1efd6cd7deef85bd53dd35ce52b571e244"
    family = "unknown"
    file_name = "tftp.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:08:20"
  condition:
    hash.sha256(0, filesize) == "4fae6669bd03e5136f8fc4ea396b0e1efd6cd7deef85bd53dd35ce52b571e244"
}
```

### Sample 82: `81e7d002e066335a`

| Field | Value |
|---|---|
| SHA-256 | `81e7d002e066335a4318ce49d93c3118b2778968927a8ce850a26a424ba17cb7` |
| Family label | `unknown` |
| File name | `rp.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:08:17` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ad616c412e593661ce98431275009471` |
| SHA-1 | `990cb3fababb656a653783a3e36b19f2e172a2f8` |
| SHA-256 | `81e7d002e066335a4318ce49d93c3118b2778968927a8ce850a26a424ba17cb7` |
| SHA3-384 | `c1f2a67da4d21b5be9149009a4087c537a7f34671142ae9267f0c3423e62e77f8c244add4220dabd4749e71dda9a18c7` |
| TLSH | `T1A5F08BF471801DF2746B81B69D6A9270B88A971B2C6B6D11C4EBAC7354ADAE4B018E21` |
| SSDEEP | `12:+i+jIyfdx4xpl3sTdG1ZAAS2lUE9Qu0qS4hB:LEjfXq8TEnHqWQuvtX` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_082_81e7d002
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81e7d002e066335a4318ce49d93c3118b2778968927a8ce850a26a424ba17cb7"
    family = "unknown"
    file_name = "rp.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:08:17"
  condition:
    hash.sha256(0, filesize) == "81e7d002e066335a4318ce49d93c3118b2778968927a8ce850a26a424ba17cb7"
}
```

### Sample 83: `78d15a45ebe5f3f1`

| Field | Value |
|---|---|
| SHA-256 | `78d15a45ebe5f3f10805331a51960efb713067d530b0e7331eadd5e5a8d1fd90` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-12 13:08:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e0bef078e5572fa096ba1c869876dd45` |
| SHA-1 | `0ddd8aa7cc05d1b331c713e4947e05249d7d764e` |
| SHA-256 | `78d15a45ebe5f3f10805331a51960efb713067d530b0e7331eadd5e5a8d1fd90` |
| SHA3-384 | `fc4c0353ed58fa6a390e9ded25e0381e5c8b6e7749390716d4c4faef9c4e47f27f837fd05b05706b09873829da02d16b` |
| TLSH | `T1F2E34B45FD419A23C6C616B7FB1E828C372713B8C3EA32039D296F2477868660E7B546` |
| TELFHASH | `t1afd0122a99449a6c1540b96440fa575d6295f0ee7c0335d11edc7d05da61e96b420902` |
| SSDEEP | `3072:AWfQbbl5657s8s8zZyQuyJEvwSNqf6kGeIVYgmRlDGXo6uS:AWYbbl5e3vs/7qfds2gmRgXo6J` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_78d15a45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78d15a45ebe5f3f10805331a51960efb713067d530b0e7331eadd5e5a8d1fd90"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:08:13"
  condition:
    hash.sha256(0, filesize) == "78d15a45ebe5f3f10805331a51960efb713067d530b0e7331eadd5e5a8d1fd90"
}
```

### Sample 84: `4149c1e6b9730117`

| Field | Value |
|---|---|
| SHA-256 | `4149c1e6b9730117b78f080b402a2a13a15d2c5cb39f68df8eb2cd0a45a05a61` |
| Family label | `Mirai` |
| File name | `zerppc` |
| File type | `elf` |
| First seen | `2026-12-12 13:08:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c08beb9e3ed46e4baf064c6978a1b573` |
| SHA-1 | `c8e6969fb9b84f3e7e897f4cfb7ee91fb2357351` |
| SHA-256 | `4149c1e6b9730117b78f080b402a2a13a15d2c5cb39f68df8eb2cd0a45a05a61` |
| SHA3-384 | `467bb63c22def2ccf927994dc7f3350aac9d5e0439595730a88361d5875bb4ced0b1564c208d2f8c35d9743a8209aa62` |
| TLSH | `T168E37D01B7184D47E1671EB03A3F27E1E3EE9AA011F4B685251EFB8E5276E321449ECD` |
| SSDEEP | `3072:iDfLaP17ZdpDfj8E9l64yKCBNGpRMkMaRUH6lu8H85:AaLjDfAs64zpRMkMGUalrc5` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_4149c1e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4149c1e6b9730117b78f080b402a2a13a15d2c5cb39f68df8eb2cd0a45a05a61"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:08:11"
  condition:
    hash.sha256(0, filesize) == "4149c1e6b9730117b78f080b402a2a13a15d2c5cb39f68df8eb2cd0a45a05a61"
}
```

### Sample 85: `c1b94bfebd92183c`

| Field | Value |
|---|---|
| SHA-256 | `c1b94bfebd92183c0754aa7005cdb9bacec78ed2cae1964a804d56bd0a52bf2e` |
| Family label | `unknown` |
| File name | `ftpget.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:07:15` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `425f713fd9e7de57e559c45c48d6e139` |
| SHA-1 | `fba5e2eb6b8483d3ce1b5493b8897e25316ab8b3` |
| SHA-256 | `c1b94bfebd92183c0754aa7005cdb9bacec78ed2cae1964a804d56bd0a52bf2e` |
| SHA3-384 | `f112c53b768893a9241435de8d17b2d62fafd9ec183f2bc729cf6fe78305d90c7b035aebf613098a4c8f69e584848b71` |
| TLSH | `T14E2141C018A26F7E8CA9D4273706E07D252D68C99F2B5BC4D8FB68E8E7846C3B150D4D` |
| SSDEEP | `24:IeEBvi1kTBFBvK9h7TeTtqBvTm7TyV1BvWPHBw1HEByTvDp8yutqBVSjRwBjtppM:IeoviyTB7v8h7ScvIOVLvAh6I07pW6IF` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_c1b94bfe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1b94bfebd92183c0754aa7005cdb9bacec78ed2cae1964a804d56bd0a52bf2e"
    family = "unknown"
    file_name = "ftpget.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:07:15"
  condition:
    hash.sha256(0, filesize) == "c1b94bfebd92183c0754aa7005cdb9bacec78ed2cae1964a804d56bd0a52bf2e"
}
```

### Sample 86: `22ce2eee91144e14`

| Field | Value |
|---|---|
| SHA-256 | `22ce2eee91144e14df9a71c8f0c3ca0cd03660421f111a097126d52c0a78f198` |
| Family label | `CoinMiner` |
| File name | `i` |
| File type | `sh` |
| First seen | `2026-12-12 13:07:13` |
| Reporter | `abuse_ch` |
| Tags | `CoinMiner, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a8619d3787f85359c902d2f99961cae6` |
| SHA-1 | `8b7de5d5990239e97e992f40759ee02ea356a3c1` |
| SHA-256 | `22ce2eee91144e14df9a71c8f0c3ca0cd03660421f111a097126d52c0a78f198` |
| SHA3-384 | `02cf6a902980db35ef964a49443d900f563cea39694c960c9cb83d9e9fcab3581574f60c971f7ae1c6c32744a590600b` |
| TLSH | `T14F0289F3F9B59A35728A443CBA4E63925AC3093B49793855B4CEE8283F3C45CE164B64` |
| SSDEEP | `192:jVuZpSqUvPKkqebyPW+AEUGC/jDrarAVK8YQD/m1nHsZQlRUsI:jcCqaKkqe2u+3Uvo38+HsZQlWH` |

#### Technical Assessment

- The sample is tracked as `CoinMiner` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_CoinMiner_086_22ce2eee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22ce2eee91144e14df9a71c8f0c3ca0cd03660421f111a097126d52c0a78f198"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:07:13"
  condition:
    hash.sha256(0, filesize) == "22ce2eee91144e14df9a71c8f0c3ca0cd03660421f111a097126d52c0a78f198"
}
```

### Sample 87: `ed9556c34bd22519`

| Field | Value |
|---|---|
| SHA-256 | `ed9556c34bd225190c1dc33bb0489077f00a76d386e7f4b43f3a2e346e1c29ec` |
| Family label | `unknown` |
| File name | `stg.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:06:17` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bf9fdb2e381bb3394dcd3b6da7f3e142` |
| SHA-1 | `8dbeb8256d23dbc31b6561c036df3f5fffc67638` |
| SHA-256 | `ed9556c34bd225190c1dc33bb0489077f00a76d386e7f4b43f3a2e346e1c29ec` |
| SHA3-384 | `d23d631e24d7a9a65157a2957da384ab3e66dade62118d58fbd592712cc5f0e91c740f5ede06eefc7eb6b9a66fb3fa7f` |
| TLSH | `T15511BEF1F8386D71B158086CBD4C7ABEA5C7CA3B0AD57952F093EA30226D559A004B38` |
| SSDEEP | `24:rLlDv+OH2DmguerhkixapM4DxsnvTfobq0vLSSmx9B7w7W0:wOHZc+ixUM4+nLobq4LSSZK0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_087_ed9556c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed9556c34bd225190c1dc33bb0489077f00a76d386e7f4b43f3a2e346e1c29ec"
    family = "unknown"
    file_name = "stg.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:06:17"
  condition:
    hash.sha256(0, filesize) == "ed9556c34bd225190c1dc33bb0489077f00a76d386e7f4b43f3a2e346e1c29ec"
}
```

### Sample 88: `8d61397d7c1defdb`

| Field | Value |
|---|---|
| SHA-256 | `8d61397d7c1defdb95f3dd9ccb029d0c8001492e0395b0555d9166c799a442d1` |
| Family label | `Mirai` |
| File name | `splmpsl` |
| File type | `elf` |
| First seen | `2026-12-12 13:06:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7610f513ad59d9d01b4e852a38d932fd` |
| SHA-1 | `4ab6ec98c6ed66e083d68d105c6692cd68dadb8a` |
| SHA-256 | `8d61397d7c1defdb95f3dd9ccb029d0c8001492e0395b0555d9166c799a442d1` |
| SHA3-384 | `11edf4b8334e70067a7525aab2b0446881473f168c2937361f36dc5088f34d8971d7463eb09a5f2d8e2abb7e4b7600f7` |
| TLSH | `T128041809BF210FFBD86FDD3746E90B06248C595222E87B793674C928B64B64F19E3874` |
| SSDEEP | `3072:NAYfRJU7xd915kdyzPtgbcnf2ultM2EtrS/mnYwRyHTkftH4:D3SdLvzHY9lS/mYCyzklY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_8d61397d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d61397d7c1defdb95f3dd9ccb029d0c8001492e0395b0555d9166c799a442d1"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:06:14"
  condition:
    hash.sha256(0, filesize) == "8d61397d7c1defdb95f3dd9ccb029d0c8001492e0395b0555d9166c799a442d1"
}
```

### Sample 89: `85af1d4e2ea0f953`

| Field | Value |
|---|---|
| SHA-256 | `85af1d4e2ea0f953a516d6369c47a87a7e43cdc2ed65ef43f492830d49cd42b2` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-12 13:06:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `931460dcc5bbe604b423fb8f40051f3e` |
| SHA-1 | `9efbcf4d2f455362d6a5c9e344d8fc646d8b6226` |
| SHA-256 | `85af1d4e2ea0f953a516d6369c47a87a7e43cdc2ed65ef43f492830d49cd42b2` |
| SHA3-384 | `d59fe257ce4273a5fa3119fa357627396f775f13807b4239a00d54818b709f50354788fe129d5fee7e6909c69b44c719` |
| TLSH | `T1B9E34B45FD419A22C6C615B7FF1E42CD372713B8C3EA32079D296F24678B86A0E3B546` |
| TELFHASH | `t13dd01212ca00cdec3557449181f69714d374f4396215d0955decad859b92e576131a0a` |
| SSDEEP | `3072:kAO2YElxoB20Kmb3BfQjwdf9rgutuWhYJRFPLNt49IfK:kAiEIEpmbxtuuANJRFb49IS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_85af1d4e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85af1d4e2ea0f953a516d6369c47a87a7e43cdc2ed65ef43f492830d49cd42b2"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-12 13:06:12"
  condition:
    hash.sha256(0, filesize) == "85af1d4e2ea0f953a516d6369c47a87a7e43cdc2ed65ef43f492830d49cd42b2"
}
```

### Sample 90: `3fcf11024b3e9605`

| Field | Value |
|---|---|
| SHA-256 | `3fcf11024b3e96051f9b6eaf3b384201d9a1bc96b1c9e87ede3cf42ee7f61514` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-12 13:06:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0a2523b1bd0dc0e4fb60db3a3844604e` |
| SHA-1 | `ab75c842a795cd76d822c02a7e4447f005f09f00` |
| SHA-256 | `3fcf11024b3e96051f9b6eaf3b384201d9a1bc96b1c9e87ede3cf42ee7f61514` |
| SHA3-384 | `f543ebe54c704c6d642022ea52262c0c0ff9b53359a6b94691a5ecab264a901d11386b37f01c704043c615fe34584911` |
| TLSH | `T1A2E35D45FD419A22C5C615B7FF1E82CD372717B8D3DA32079D292F14678B86A0E3B542` |
| TELFHASH | `t1eb714315df502eac67e980d5829a903aebf5305e6b1434924a79a75f6f93cc2702ac03` |
| SSDEEP | `3072:NMLBbz4xBTbC8YwDc8Uxd+khpXkpaYOwOpgLUmRfi:NMN4fK850LpUzOwO8UmRa` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_3fcf1102
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fcf11024b3e96051f9b6eaf3b384201d9a1bc96b1c9e87ede3cf42ee7f61514"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-12 13:06:09"
  condition:
    hash.sha256(0, filesize) == "3fcf11024b3e96051f9b6eaf3b384201d9a1bc96b1c9e87ede3cf42ee7f61514"
}
```

### Sample 91: `3df9f07113aaace8`

| Field | Value |
|---|---|
| SHA-256 | `3df9f07113aaace89a6eb2c95cc197efcbb4bea99135afbea81d6a994b776742` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-12 13:04:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49010ed4fcb5f56608b4d2c9d9398576` |
| SHA-1 | `0a30a4ce247bf7f2bcf9f3c2dd82b75730ed497c` |
| SHA-256 | `3df9f07113aaace89a6eb2c95cc197efcbb4bea99135afbea81d6a994b776742` |
| SHA3-384 | `f86ac34815cad94f4f8727c1f0ce17a48b1454a478d6d256fcf2b1573f736e2fff238e47c0cdeb515b4596e9c2cbf096` |
| TLSH | `T1A1D38E86E783D1FAE81516722527F3339731A57A0022EE57D7B4EE33EC31A02950A76D` |
| TELFHASH | `t1644134b6fea20cacb7c09801c34b5b21dd2ee27b351039be09f2675036f54116579c39` |
| SSDEEP | `3072:0jhb+t3JUePAKQ3nkspNW3uFr8SRHB/DHS:0jYt3JUo5spK27h/Dy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_3df9f071
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3df9f07113aaace89a6eb2c95cc197efcbb4bea99135afbea81d6a994b776742"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-12 13:04:12"
  condition:
    hash.sha256(0, filesize) == "3df9f07113aaace89a6eb2c95cc197efcbb4bea99135afbea81d6a994b776742"
}
```

### Sample 92: `234cb6a0f945fadc`

| Field | Value |
|---|---|
| SHA-256 | `234cb6a0f945fadcdab1e6f2c68d720ddeceda4578db16e7b3035aa71566ec51` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2026-12-12 13:04:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2f2aa83f8bceedde01adb88791171f45` |
| SHA-1 | `851676eba981bf51722e9c9d26dde464625aa563` |
| SHA-256 | `234cb6a0f945fadcdab1e6f2c68d720ddeceda4578db16e7b3035aa71566ec51` |
| SHA3-384 | `906807fb95e2de3494bfeebe6685fe704f68ccaf34724e5699c12e8ce731c5032f2a619378c4469be97d5109371a62cc` |
| TLSH | `T14AD39E86D783D1FAE8151672242BF3339731E57A0022EE57D7B4EE33EC21A02950A76D` |
| TELFHASH | `t11441f0aafeb219ecb7c09802d34b5721ee2ee23b346039fe09f1675036f14126565d34` |
| SSDEEP | `3072:RXRLidXqAZsqPHaM3nk8Pt5nu1L8SxHB/sHS:RBmdXqAZsr18PLmbh/sy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_234cb6a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "234cb6a0f945fadcdab1e6f2c68d720ddeceda4578db16e7b3035aa71566ec51"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-12 13:04:10"
  condition:
    hash.sha256(0, filesize) == "234cb6a0f945fadcdab1e6f2c68d720ddeceda4578db16e7b3035aa71566ec51"
}
```

### Sample 93: `e47be36507b63afd`

| Field | Value |
|---|---|
| SHA-256 | `e47be36507b63afdabbba8b7c2f1b95475a66d7d9e64ec7a55f8305efe07f100` |
| Family label | `unknown` |
| File name | `rl.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:03:13` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `71f2c8e3136f291771e7f759a409e64f` |
| SHA-1 | `0beba7bd173b84249b29bb088baa1b939fed5048` |
| SHA-256 | `e47be36507b63afdabbba8b7c2f1b95475a66d7d9e64ec7a55f8305efe07f100` |
| SHA3-384 | `90d4a11e211f98f519cd6d63e78e9d68e610ed15fde7890a69dcc43c89b89ee132cab9c632950717ada983efa8503520` |
| TLSH | `T1C311DAA9F064DB627C86103C7D6E6646CC068D1BAEB82F54FCCB7845792C261306632E` |
| SSDEEP | `24:klC7pSytU/KWm/Kl2Z/K+khr+wFvoYFed394U76Y46UUWW0WPu:kloJtUHmS2Zpkh66F03SU734/U70Eu` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_093_e47be365
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e47be36507b63afdabbba8b7c2f1b95475a66d7d9e64ec7a55f8305efe07f100"
    family = "unknown"
    file_name = "rl.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:03:13"
  condition:
    hash.sha256(0, filesize) == "e47be36507b63afdabbba8b7c2f1b95475a66d7d9e64ec7a55f8305efe07f100"
}
```

### Sample 94: `f422ec8494a37d11`

| Field | Value |
|---|---|
| SHA-256 | `f422ec8494a37d11891ab86839424e57d8aaaac265473db7d6324ef41a980fbb` |
| Family label | `Mirai` |
| File name | `cats.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:03:11` |
| Reporter | `abuse_ch` |
| Tags | `Mirai, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5202415aa84f821ff4f6143131c93b8d` |
| SHA-1 | `ca93f82742465fcc524694a73c4322f2db3cd608` |
| SHA-256 | `f422ec8494a37d11891ab86839424e57d8aaaac265473db7d6324ef41a980fbb` |
| SHA3-384 | `3ac339b05526f16e1e67d10b97758032763a4b739414dd5bed681e63a3f3598196d73e04d3ca83762ef7d22751e8a66c` |
| TLSH | `T198016DF3F82499E6B6D9283DB38EB0605BD34C5FA5F4BF1800837D389C1D915B459662` |
| SSDEEP | `12:pyKNnjMFvTBTtZyFsovxReuNRkuLASPGW4YUTK0uBpGTK0uB4F+HFHJKJBJeBS:pySnwN5uf1ASPl4YUTK0uBMTK0uBIC1o` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_f422ec84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f422ec8494a37d11891ab86839424e57d8aaaac265473db7d6324ef41a980fbb"
    family = "Mirai"
    file_name = "cats.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:03:11"
  condition:
    hash.sha256(0, filesize) == "f422ec8494a37d11891ab86839424e57d8aaaac265473db7d6324ef41a980fbb"
}
```

### Sample 95: `32bc193d26f954f0`

| Field | Value |
|---|---|
| SHA-256 | `32bc193d26f954f0839d50b9d5949f4e35902c93b2f71013f11002b49233e701` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-12 13:02:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b429a489563afb3135c0bc85a93cc86c` |
| SHA-1 | `1d9bcc825626da80f1cabfab870caf7a4a85035d` |
| SHA-256 | `32bc193d26f954f0839d50b9d5949f4e35902c93b2f71013f11002b49233e701` |
| SHA3-384 | `d3d498709d436e3f3608bdf5fffcafac208bb71463b912602b1b34bd529863072566a6e3966572bdc22e376b42280fcd` |
| TLSH | `T17E556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSP:SDjxB4m5n8XlaPWi+d+a4TjxQP49` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_095_32bc193d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32bc193d26f954f0839d50b9d5949f4e35902c93b2f71013f11002b49233e701"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:02:12"
  condition:
    hash.sha256(0, filesize) == "32bc193d26f954f0839d50b9d5949f4e35902c93b2f71013f11002b49233e701"
}
```

### Sample 96: `27baa764595fa992`

| Field | Value |
|---|---|
| SHA-256 | `27baa764595fa9927270f49e0a21c0194f649d887a0ff861c328e220652e1fa5` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-12 13:02:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ed842f7cbcbf80c004181109ac5a9c04` |
| SHA-1 | `34d8897cbbeb11dfb8165d1d1f959b918eab44dc` |
| SHA-256 | `27baa764595fa9927270f49e0a21c0194f649d887a0ff861c328e220652e1fa5` |
| SHA3-384 | `59017a39211848e9f4d0abaed30e1a2337083a39f41a9865ea92de211eee3652111e13b08810ee93fa2cd0810e24a2cb` |
| TLSH | `T1F3F34B5AFC819B21D9D125BBFE5E528D33131BB8E3EA71128D245F25638B91B0F3B901` |
| TELFHASH | `t163418660ab542e6ca7e080dcd28fa43dfb7634ae6b262416d94e937fc917ce37115413` |
| SSDEEP | `3072:+cNVnNQpKS7IKzKVqKFsGYiYCqSVH9mYa8juLEfjGIq4m83UH3Pf/Hg:+crnupKS7IKzKVq3CqShoYa8juLErGIT` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_27baa764
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27baa764595fa9927270f49e0a21c0194f649d887a0ff861c328e220652e1fa5"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-12 13:02:10"
  condition:
    hash.sha256(0, filesize) == "27baa764595fa9927270f49e0a21c0194f649d887a0ff861c328e220652e1fa5"
}
```

### Sample 97: `1c8d6b7eaaacd215`

| Field | Value |
|---|---|
| SHA-256 | `1c8d6b7eaaacd215ac4d056c2da52adc02fc69ee74881162bcf55ea444868e2a` |
| Family label | `unknown` |
| File name | `b.sh` |
| File type | `sh` |
| First seen | `2026-12-12 13:01:13` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9f23774ac0baf2a4817471dfa8a0bbdc` |
| SHA-1 | `d5bcc1d42871f2f5a231ec5282e87af6c4df0122` |
| SHA-256 | `1c8d6b7eaaacd215ac4d056c2da52adc02fc69ee74881162bcf55ea444868e2a` |
| SHA3-384 | `2d9c2fd8dfdadca2a288d9b2555c777acb8b2cc36ea578656a0757a1a94928c6b960ef4706a4e7f16df2b8ec07e5b7a0` |
| TLSH | `T112A1E8E6BC19E932322AD0397ECD5686E783193F4D69380174DE9814B73C918717D63D` |
| SSDEEP | `96:MHJNOIUFsMK1LyShnPkdczg/4Qh/TwLRdvN:MHjONsZQcarh/M` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_097_1c8d6b7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c8d6b7eaaacd215ac4d056c2da52adc02fc69ee74881162bcf55ea444868e2a"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:01:13"
  condition:
    hash.sha256(0, filesize) == "1c8d6b7eaaacd215ac4d056c2da52adc02fc69ee74881162bcf55ea444868e2a"
}
```

### Sample 98: `7ddec140544c081a`

| Field | Value |
|---|---|
| SHA-256 | `7ddec140544c081a3a76f890c2d9d7ca5e031ca7df6275b0244ccb71145e34af` |
| Family label | `unknown` |
| File name | `simple` |
| File type | `sh` |
| First seen | `2026-12-12 13:01:11` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f66be4c256514c8626329bbf0467b825` |
| SHA-1 | `5d5f0065aa3a2bf344afcf0dbceee68cb78b751c` |
| SHA-256 | `7ddec140544c081a3a76f890c2d9d7ca5e031ca7df6275b0244ccb71145e34af` |
| SHA3-384 | `669fff1a3bf2c1d633b129a8f2d454bdd0cd492b1484bd8315590b46554e556d2c6eb9896a92c2a7bb934092b7767330` |
| TLSH | `T14921DDACF24D8CBCC7C762609E3F604E880D5135AE412C1078E6A8ECAEF520530EF64E` |
| SSDEEP | `24:GNdkvfwjOIrifywLHE8ttUrbmHe5w4jEgJIIPCQNt74UQNtCEVGDij5/bPh:ckVIrOHB4muFNVl74XdGq` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_098_7ddec140
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ddec140544c081a3a76f890c2d9d7ca5e031ca7df6275b0244ccb71145e34af"
    family = "unknown"
    file_name = "simple"
    file_type = "sh"
    first_seen = "2026-12-12 13:01:11"
  condition:
    hash.sha256(0, filesize) == "7ddec140544c081a3a76f890c2d9d7ca5e031ca7df6275b0244ccb71145e34af"
}
```

### Sample 99: `ff16cab39e13fd2b`

| Field | Value |
|---|---|
| SHA-256 | `ff16cab39e13fd2ba72ab64d5a45f4609c3e5867fc53540bf7d47026c011a638` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-12 13:01:09` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a79bf9cab1ab49709dbeabbd885a25ef` |
| SHA-1 | `91ebd2ffb31c0063c72c19f22c723c645c2efe3a` |
| SHA-256 | `ff16cab39e13fd2ba72ab64d5a45f4609c3e5867fc53540bf7d47026c011a638` |
| SHA3-384 | `0263be79e7ccd948a79fd9b0d49afefd9044b82f1e31b21e27b99856b25908b41866d87e9417c39fbb6528ec82099f6a` |
| TLSH | `T147E38EE2F500DD3EFC4FD73B80568609F260B3B51A832B356117F963AC361A54A2BE85` |
| SSDEEP | `3072:5Thi6cQ/Lfsrb/YinRdh5epCF/S25q2LYfuCayF5H6D3H0V:5ThpLfsr7Yinfh5eESX2LYfOyfaD3UV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_ff16cab3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff16cab39e13fd2ba72ab64d5a45f4609c3e5867fc53540bf7d47026c011a638"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-12 13:01:09"
  condition:
    hash.sha256(0, filesize) == "ff16cab39e13fd2ba72ab64d5a45f4609c3e5867fc53540bf7d47026c011a638"
}
```

### Sample 100: `7596d874b570f670`

| Field | Value |
|---|---|
| SHA-256 | `7596d874b570f67069edec9e582be2722d406e3528456eee06dfcd808349c0b6` |
| Family label | `unknown` |
| File name | `nm_univ` |
| File type | `sh` |
| First seen | `2026-12-12 13:00:15` |
| Reporter | `abuse_ch` |
| Tags | `sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f9c7b37eff94ccb1aff18d4560ead01b` |
| SHA-1 | `10e5209551f03d1c9c10d7a107d0f66a981275fe` |
| SHA-256 | `7596d874b570f67069edec9e582be2722d406e3528456eee06dfcd808349c0b6` |
| SHA3-384 | `c2f3392e184bd3fece6aa3ea79a973a33ff4a94e2e718e4da650a39b3af4f40d896756b7952d66a35a712cd1edb55620` |
| TLSH | `T12E31EBAEBA0DC5E897C730B5DD2F404E140A503A45EB2B99B8F2A8743CD4085F2FD60A` |
| SSDEEP | `48:c0g7HlWDAyvzZHhqHvXA9gpPgnof747fIcjFrBR:c0gTlWDLzZHUHvw9gpPgnoD+wcxr7` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_100_7596d874
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7596d874b570f67069edec9e582be2722d406e3528456eee06dfcd808349c0b6"
    family = "unknown"
    file_name = "nm_univ"
    file_type = "sh"
    first_seen = "2026-12-12 13:00:15"
  condition:
    hash.sha256(0, filesize) == "7596d874b570f67069edec9e582be2722d406e3528456eee06dfcd808349c0b6"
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
 * Generated: 2026-12-12T14:54:40.769920+00:00
 */

rule MalwareBazaar_unknown_001_d5d4c8ff
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde"
    family = "unknown"
    file_name = "Zbjvkc_sGYLItQu.exe"
    file_type = "exe"
    first_seen = "2026-12-12 14:50:38"
  condition:
    hash.sha256(0, filesize) == "d5d4c8ffd3f33f498e365f7f7bc1c8da02f2095010a2894fb886ce81309d4dde"
}

rule MalwareBazaar_unknown_002_4b6f47ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4b6f47ecf14dc38bee6ad138d5e453f389df4a52381d39f42df8a99327cd3c48"
    family = "unknown"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 14:15:12"
  condition:
    hash.sha256(0, filesize) == "4b6f47ecf14dc38bee6ad138d5e453f389df4a52381d39f42df8a99327cd3c48"
}

rule MalwareBazaar_unknown_003_403eb10b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "403eb10b2c5d294ce1ca51d21f89abf16631577aa7bbe5180a045e3d1911ff8f"
    family = "unknown"
    file_name = "Lightcordinstaller.exe"
    file_type = "exe"
    first_seen = "2026-12-12 13:57:56"
  condition:
    hash.sha256(0, filesize) == "403eb10b2c5d294ce1ca51d21f89abf16631577aa7bbe5180a045e3d1911ff8f"
}

rule MalwareBazaar_Mirai_004_4f9d993b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b"
    family = "Mirai"
    file_name = "4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b"
    file_type = "elf"
    first_seen = "2026-12-12 13:55:38"
  condition:
    hash.sha256(0, filesize) == "4f9d993b6e943dab56a6c440fbd800823286fbb6cf4243438bcdabc4bcf9c11b"
}

rule MalwareBazaar_unknown_005_65fd3e98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
    family = "unknown"
    file_name = "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:42"
  condition:
    hash.sha256(0, filesize) == "65fd3e98119cdbbc9d47e6c521e35f3f382fadad31a3053bc019bdbf57ad687a"
}

rule MalwareBazaar_unknown_006_e996fd5d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea"
    family = "unknown"
    file_name = "e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea"
    file_type = "bat"
    first_seen = "2026-12-12 13:48:29"
  condition:
    hash.sha256(0, filesize) == "e996fd5dac9ffc8576f342c49ef540c0a313d8cbabe17572c7ebe7c6197a1cea"
}

rule MalwareBazaar_unknown_007_b4997b6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe"
    family = "unknown"
    file_name = "b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe"
    file_type = "ps1"
    first_seen = "2026-12-12 13:48:29"
  condition:
    hash.sha256(0, filesize) == "b4997b6a00218a8294a8e43de523380abcf70da14fe68ea6ee3ff9935fab92fe"
}

rule MalwareBazaar_unknown_008_2b7b1459
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
    family = "unknown"
    file_name = "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
    file_type = "py"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "2b7b145985ecffb2c57b965d5fb3efc2fa5f96f2246bdd6226921cf132812117"
}

rule MalwareBazaar_unknown_009_32265dba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
    family = "unknown"
    file_name = "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "32265dba6092b3a07215cf747b4b74b5102c71121dbc517b536d1c8a2dc6e067"
}

rule MalwareBazaar_unknown_010_5291c650
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
    family = "unknown"
    file_name = "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "5291c6505d50e3d5797084929f250adddcc36f926bbe1bcf56af46c3bdae513c"
}

rule MalwareBazaar_unknown_011_86c594ca
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
    family = "unknown"
    file_name = "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
    file_type = "exe"
    first_seen = "2026-12-12 13:48:07"
  condition:
    hash.sha256(0, filesize) == "86c594cadd28bae02a1e24e70b1de54e0858cd0cdc6f54047fba80a5924ed60b"
}

rule MalwareBazaar_Mirai_012_d4e54dbf
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d4e54dbfc0a06bc443f3a0b8757e619e49e6311947e8c14e91856b533d06596c"
    family = "Mirai"
    file_name = "tadashi.test"
    file_type = "elf"
    first_seen = "2026-12-12 13:47:17"
  condition:
    hash.sha256(0, filesize) == "d4e54dbfc0a06bc443f3a0b8757e619e49e6311947e8c14e91856b533d06596c"
}

rule MalwareBazaar_WannaCry_013_5decce68
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5decce681d2625fafe4e0a04c546fe581d184fc47d86e35f9c0d8135d0784ee1"
    family = "WannaCry"
    file_name = "2178bd43ffa9dc3708702c9c6867f023"
    file_type = "dll"
    first_seen = "2026-12-12 13:46:07"
  condition:
    hash.sha256(0, filesize) == "5decce681d2625fafe4e0a04c546fe581d184fc47d86e35f9c0d8135d0784ee1"
}

rule MalwareBazaar_unknown_014_5e42e096
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5e42e09694ba3e6abf86590658c7f84f93cb21fd547a911094b17685fb47beae"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:44:10"
  condition:
    hash.sha256(0, filesize) == "5e42e09694ba3e6abf86590658c7f84f93cb21fd547a911094b17685fb47beae"
}

rule MalwareBazaar_Mirai_015_1b6834e4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1b6834e4d66c96a4bdf02b6bdf479508d883604da0f2d7efb1ada9c6c9523ab3"
    family = "Mirai"
    file_name = "tadashi.x86"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:40"
  condition:
    hash.sha256(0, filesize) == "1b6834e4d66c96a4bdf02b6bdf479508d883604da0f2d7efb1ada9c6c9523ab3"
}

rule MalwareBazaar_Mirai_016_087d9dc7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "087d9dc79725480959ee5d92f2d55a1a5dd1984da6088784b9b1e32a0ce76d90"
    family = "Mirai"
    file_name = "tadashi.x64"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:36"
  condition:
    hash.sha256(0, filesize) == "087d9dc79725480959ee5d92f2d55a1a5dd1984da6088784b9b1e32a0ce76d90"
}

rule MalwareBazaar_Mirai_017_f3a19b74
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f3a19b747d9c20a29022e2bd3a93cf061c88e6450f13f5b863c97bf99c04bd0d"
    family = "Mirai"
    file_name = "tadashi.ppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:32"
  condition:
    hash.sha256(0, filesize) == "f3a19b747d9c20a29022e2bd3a93cf061c88e6450f13f5b863c97bf99c04bd0d"
}

rule MalwareBazaar_Mirai_018_1939c86f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1939c86f65e229bc589a620571216cff91e47e5b07a4992cfa9c9c3aa147c4a0"
    family = "Mirai"
    file_name = "tadashi.mpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:29"
  condition:
    hash.sha256(0, filesize) == "1939c86f65e229bc589a620571216cff91e47e5b07a4992cfa9c9c3aa147c4a0"
}

rule MalwareBazaar_Mirai_019_c170ae07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c170ae07c7bea31e7aea70adf5aeb787be8b6993966837145f983d418f8c9f77"
    family = "Mirai"
    file_name = "tadashi.mips"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:25"
  condition:
    hash.sha256(0, filesize) == "c170ae07c7bea31e7aea70adf5aeb787be8b6993966837145f983d418f8c9f77"
}

rule MalwareBazaar_Mirai_020_79d695a9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "79d695a9eed13919815ab2529347c9273708b3ff648f275af8f315ff1fbbb458"
    family = "Mirai"
    file_name = "tadashi.arm8"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:21"
  condition:
    hash.sha256(0, filesize) == "79d695a9eed13919815ab2529347c9273708b3ff648f275af8f315ff1fbbb458"
}

rule MalwareBazaar_Mirai_021_d722f2a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d722f2a1284319ad43a917788ab1f5dc34f3cb73a985c38211846b93dab09232"
    family = "Mirai"
    file_name = "tadashi.arm7"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:17"
  condition:
    hash.sha256(0, filesize) == "d722f2a1284319ad43a917788ab1f5dc34f3cb73a985c38211846b93dab09232"
}

rule MalwareBazaar_CoinMiner_022_d921cbd9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d921cbd9ddb715f9e99f8707a953a14d24a1c41e0ccb12c4ff47f3efc2c0d70c"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:43:14"
  condition:
    hash.sha256(0, filesize) == "d921cbd9ddb715f9e99f8707a953a14d24a1c41e0ccb12c4ff47f3efc2c0d70c"
}

rule MalwareBazaar_Mirai_023_361661de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "361661de3d9e1436f83737397a1366f866b12a4ee2fcfec277c12487019204f7"
    family = "Mirai"
    file_name = "tadashi.arm64"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:13"
  condition:
    hash.sha256(0, filesize) == "361661de3d9e1436f83737397a1366f866b12a4ee2fcfec277c12487019204f7"
}

rule MalwareBazaar_unknown_024_964e0c09
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "964e0c092ed0997f39b378d627bff7fd3d5b5e669ac36c1ea77f89bd46d4d233"
    family = "unknown"
    file_name = "1.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:43:12"
  condition:
    hash.sha256(0, filesize) == "964e0c092ed0997f39b378d627bff7fd3d5b5e669ac36c1ea77f89bd46d4d233"
}

rule MalwareBazaar_Mirai_025_16b52818
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "16b52818a8244c985dc6bb3dbbd31701f076e00abdf6067efee7d7ec0459c1a7"
    family = "Mirai"
    file_name = "tadashi.arm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:10"
  condition:
    hash.sha256(0, filesize) == "16b52818a8244c985dc6bb3dbbd31701f076e00abdf6067efee7d7ec0459c1a7"
}

rule MalwareBazaar_Mirai_026_d43c2628
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d43c2628d48061b371b686799ecc74386743803b6fd5d327e337097bf3438443"
    family = "Mirai"
    file_name = "tadashi.arm5"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:06"
  condition:
    hash.sha256(0, filesize) == "d43c2628d48061b371b686799ecc74386743803b6fd5d327e337097bf3438443"
}

rule MalwareBazaar_Mirai_027_a0543bdc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a0543bdc4d62d19003d0b6f28d1e8bf36a283e56eaa7abe5a535dfdd72a6fb61"
    family = "Mirai"
    file_name = "tadashi.android.arm64"
    file_type = "elf"
    first_seen = "2026-12-12 13:43:01"
  condition:
    hash.sha256(0, filesize) == "a0543bdc4d62d19003d0b6f28d1e8bf36a283e56eaa7abe5a535dfdd72a6fb61"
}

rule MalwareBazaar_Mirai_028_d0f63190
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d0f631900bdc5e28541a74388b104ac4f4d34adc635f41def622887aa1ae348a"
    family = "Mirai"
    file_name = "tadashi.android.arm"
    file_type = "elf"
    first_seen = "2026-12-12 13:42:56"
  condition:
    hash.sha256(0, filesize) == "d0f631900bdc5e28541a74388b104ac4f4d34adc635f41def622887aa1ae348a"
}

rule MalwareBazaar_Mirai_029_ce6a9ef1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ce6a9ef1b810f1d450e8ffa60116ddddb354642e6256079a85e8f87ca95531be"
    family = "Mirai"
    file_name = "arm4"
    file_type = "elf"
    first_seen = "2026-12-12 13:42:52"
  condition:
    hash.sha256(0, filesize) == "ce6a9ef1b810f1d450e8ffa60116ddddb354642e6256079a85e8f87ca95531be"
}

rule MalwareBazaar_unknown_030_56d83de6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "56d83de668160b7e079ce11ec8ed4aabdf7347be9c073441675352f25ff002ae"
    family = "unknown"
    file_name = "wd.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:42:12"
  condition:
    hash.sha256(0, filesize) == "56d83de668160b7e079ce11ec8ed4aabdf7347be9c073441675352f25ff002ae"
}

rule MalwareBazaar_unknown_031_78b4d0c7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78b4d0c7f688170e6e474fc9acb426dcf7f12a264a4b50f5f94b7eb7a6d3533d"
    family = "unknown"
    file_name = "wget.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:42:10"
  condition:
    hash.sha256(0, filesize) == "78b4d0c7f688170e6e474fc9acb426dcf7f12a264a4b50f5f94b7eb7a6d3533d"
}

rule MalwareBazaar_Prometei_032_301a7d75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "301a7d75dd97c4e25a84fdad114059e14ede13fd20aa0666f0f2b5f56141ffd3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:41:10"
  condition:
    hash.sha256(0, filesize) == "301a7d75dd97c4e25a84fdad114059e14ede13fd20aa0666f0f2b5f56141ffd3"
}

rule MalwareBazaar_unknown_033_684c25f5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "684c25f5984fb95428580afaf0c28c701cbf47924b5975e849cdeac4aafd02cb"
    family = "unknown"
    file_name = "atterna.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:40:13"
  condition:
    hash.sha256(0, filesize) == "684c25f5984fb95428580afaf0c28c701cbf47924b5975e849cdeac4aafd02cb"
}

rule MalwareBazaar_Mirai_034_74606720
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "746067201f45c178b852558075f8410ede4e801305082386a16c602a26b6f6b1"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:40:11"
  condition:
    hash.sha256(0, filesize) == "746067201f45c178b852558075f8410ede4e801305082386a16c602a26b6f6b1"
}

rule MalwareBazaar_unknown_035_75c21efc
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75c21efc91f3f7b5e05ba327a9cb71ef073df23cce7b2117f24bbc349302d05d"
    family = "unknown"
    file_name = "kla.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:38:14"
  condition:
    hash.sha256(0, filesize) == "75c21efc91f3f7b5e05ba327a9cb71ef073df23cce7b2117f24bbc349302d05d"
}

rule MalwareBazaar_Prometei_036_08a73a29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "08a73a297d77fae2504ed24f186c9588fa881ac50731dc3f283d48485f72b591"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:38:11"
  condition:
    hash.sha256(0, filesize) == "08a73a297d77fae2504ed24f186c9588fa881ac50731dc3f283d48485f72b591"
}

rule MalwareBazaar_unknown_037_6ffa6892
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6ffa689275881620e6c1b2b2876bdb8823a0c7ac1680feb2ac3081bd8f2b73f1"
    family = "unknown"
    file_name = "install.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:37:16"
  condition:
    hash.sha256(0, filesize) == "6ffa689275881620e6c1b2b2876bdb8823a0c7ac1680feb2ac3081bd8f2b73f1"
}

rule MalwareBazaar_Mirai_038_7d7a9665
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7d7a966521f45e5def58e2867fecc5a98744f24f61c46c38617ee3d7c72059c0"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:37:13"
  condition:
    hash.sha256(0, filesize) == "7d7a966521f45e5def58e2867fecc5a98744f24f61c46c38617ee3d7c72059c0"
}

rule MalwareBazaar_Hajime_039_74d0b399
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74d0b39979b130d6a51bd9bfb7432f435240defd0a805d159187b3a007982bb0"
    family = "Hajime"
    file_name = ".i"
    file_type = "elf"
    first_seen = "2026-12-12 13:37:10"
  condition:
    hash.sha256(0, filesize) == "74d0b39979b130d6a51bd9bfb7432f435240defd0a805d159187b3a007982bb0"
}

rule MalwareBazaar_Mirai_040_da4c270b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "da4c270bd803bcc6e69e4335f3ee74a45a4885b5496496f1ba9fbb679ecd1c7f"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:33:12"
  condition:
    hash.sha256(0, filesize) == "da4c270bd803bcc6e69e4335f3ee74a45a4885b5496496f1ba9fbb679ecd1c7f"
}

rule MalwareBazaar_Mirai_041_24eb10dd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24eb10dd5fc7afd37ad8c953ff2e360122d3ec0980badac662987ee74304e553"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:33:09"
  condition:
    hash.sha256(0, filesize) == "24eb10dd5fc7afd37ad8c953ff2e360122d3ec0980badac662987ee74304e553"
}

rule MalwareBazaar_unknown_042_511e7320
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "511e73204cfee4b92a8447fac1ce6a50e15c65194b4baf11dfc331d7f423e8fc"
    family = "unknown"
    file_name = "i.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:32:11"
  condition:
    hash.sha256(0, filesize) == "511e73204cfee4b92a8447fac1ce6a50e15c65194b4baf11dfc331d7f423e8fc"
}

rule MalwareBazaar_Mirai_043_a516398d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a516398d09ad1e99c923494328b73110ac071c869c9e1590f0a9251e06cd04e9"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-12 13:31:11"
  condition:
    hash.sha256(0, filesize) == "a516398d09ad1e99c923494328b73110ac071c869c9e1590f0a9251e06cd04e9"
}

rule MalwareBazaar_unknown_044_33d4383c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33d4383c15fada07f6dfb87bcb4aa99071398db250ed8adee6a6030a05dfb986"
    family = "unknown"
    file_name = "k7i.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:30:16"
  condition:
    hash.sha256(0, filesize) == "33d4383c15fada07f6dfb87bcb4aa99071398db250ed8adee6a6030a05dfb986"
}

rule MalwareBazaar_CoinMiner_045_24c65c39
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "24c65c396762bdc69c73658a0761472121bdb4b831a0a95be61a91f99b34e127"
    family = "CoinMiner"
    file_name = "x.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:30:13"
  condition:
    hash.sha256(0, filesize) == "24c65c396762bdc69c73658a0761472121bdb4b831a0a95be61a91f99b34e127"
}

rule MalwareBazaar_Mirai_046_51553cde
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "51553cdec3e91c4af1c3031595c7dede636bfa16067ca35554a13e14ff5b134e"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-12 13:30:11"
  condition:
    hash.sha256(0, filesize) == "51553cdec3e91c4af1c3031595c7dede636bfa16067ca35554a13e14ff5b134e"
}

rule MalwareBazaar_Mirai_047_3746ef0c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3746ef0cb04494c5427982927994d616c8a71b464c6578b479c5f4fc4bf742cc"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-12 13:28:13"
  condition:
    hash.sha256(0, filesize) == "3746ef0cb04494c5427982927994d616c8a71b464c6578b479c5f4fc4bf742cc"
}

rule MalwareBazaar_Mirai_048_5b3d59de
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5b3d59de51ba97218fa35da8dfe540cbf1500d05d1e0c3c58baa829e1dce327f"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-12 13:28:11"
  condition:
    hash.sha256(0, filesize) == "5b3d59de51ba97218fa35da8dfe540cbf1500d05d1e0c3c58baa829e1dce327f"
}

rule MalwareBazaar_unknown_049_2a2db892
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a2db89250582c5821ee546bcfacfad2616a2425575e3e1af255991ca71d8884"
    family = "unknown"
    file_name = "femboy.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:27:14"
  condition:
    hash.sha256(0, filesize) == "2a2db89250582c5821ee546bcfacfad2616a2425575e3e1af255991ca71d8884"
}

rule MalwareBazaar_unknown_050_957e20e9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "957e20e9220bc6d81f4b045af159b0ccac44bb1a8a8492d8382bed387f56a0d5"
    family = "unknown"
    file_name = "wd_dvr.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:27:11"
  condition:
    hash.sha256(0, filesize) == "957e20e9220bc6d81f4b045af159b0ccac44bb1a8a8492d8382bed387f56a0d5"
}

rule MalwareBazaar_Mirai_051_9b91639f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b91639fdd73ed1f0d465cc2297287c0b72ef83c01a135ad52577226336320de"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-12 13:27:09"
  condition:
    hash.sha256(0, filesize) == "9b91639fdd73ed1f0d465cc2297287c0b72ef83c01a135ad52577226336320de"
}

rule MalwareBazaar_unknown_052_11417315
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "11417315867b739d7653542d4a6bd04592f1f9a3a299a71aa4bf312af721940e"
    family = "unknown"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:25:15"
  condition:
    hash.sha256(0, filesize) == "11417315867b739d7653542d4a6bd04592f1f9a3a299a71aa4bf312af721940e"
}

rule MalwareBazaar_Mirai_053_ab3de3c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab3de3c53efe272a82c41bc51e00803519962cde0037f6ccb305ad42959ca162"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-12 13:25:13"
  condition:
    hash.sha256(0, filesize) == "ab3de3c53efe272a82c41bc51e00803519962cde0037f6ccb305ad42959ca162"
}

rule MalwareBazaar_Prometei_054_b13224e1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b13224e1db35055940186c239aedd8d6c0ca7180f2c8329f972551b4baaf0474"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:24:12"
  condition:
    hash.sha256(0, filesize) == "b13224e1db35055940186c239aedd8d6c0ca7180f2c8329f972551b4baaf0474"
}

rule MalwareBazaar_Prometei_055_3bd8fc71
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bd8fc71012b474d7372674d5390b01132791405555c9fed80f3251b876180eb"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:23:11"
  condition:
    hash.sha256(0, filesize) == "3bd8fc71012b474d7372674d5390b01132791405555c9fed80f3251b876180eb"
}

rule MalwareBazaar_Mirai_056_9d9d074f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9d9d074ff660d61f3ef03f06a374d0fefe0188fd395fa3df7df4913d4002bc5f"
    family = "Mirai"
    file_name = "zermpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:22:09"
  condition:
    hash.sha256(0, filesize) == "9d9d074ff660d61f3ef03f06a374d0fefe0188fd395fa3df7df4913d4002bc5f"
}

rule MalwareBazaar_unknown_057_dc6f3760
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dc6f37608b110ff3799304e6190b30963491e1d5deb7558ce5c4448044007eff"
    family = "unknown"
    file_name = "wd_f660.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:21:10"
  condition:
    hash.sha256(0, filesize) == "dc6f37608b110ff3799304e6190b30963491e1d5deb7558ce5c4448044007eff"
}

rule MalwareBazaar_Mirai_058_050883ec
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "050883ec24ec31a5053e7e31e4e86c9f64c95be744382c7db474c1fab71d5170"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:19:09"
  condition:
    hash.sha256(0, filesize) == "050883ec24ec31a5053e7e31e4e86c9f64c95be744382c7db474c1fab71d5170"
}

rule MalwareBazaar_CoinMiner_059_22e53dc5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22e53dc54a39d158bd0c6020596ad71bfbdd5b639fd9dda55916cc81e8c5e83a"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:18:10"
  condition:
    hash.sha256(0, filesize) == "22e53dc54a39d158bd0c6020596ad71bfbdd5b639fd9dda55916cc81e8c5e83a"
}

rule MalwareBazaar_Prometei_060_5d0adb48
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5d0adb48b48b7a293e4ca231f0be091e78704abe60c881fa4d3174742048ceb3"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:17:10"
  condition:
    hash.sha256(0, filesize) == "5d0adb48b48b7a293e4ca231f0be091e78704abe60c881fa4d3174742048ceb3"
}

rule MalwareBazaar_unknown_061_e998ce38
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e998ce380f678eb3705a797b76da322e1ec08ea953513ff6a76834258c9d6025"
    family = "unknown"
    file_name = "sv2"
    file_type = "sh"
    first_seen = "2026-12-12 13:16:12"
  condition:
    hash.sha256(0, filesize) == "e998ce380f678eb3705a797b76da322e1ec08ea953513ff6a76834258c9d6025"
}

rule MalwareBazaar_CoinMiner_062_f2de0bfa
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f2de0bfa2a9bc20416dfcb00afc600767bd83eed8c3ac3314b866bafdc538023"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:16:09"
  condition:
    hash.sha256(0, filesize) == "f2de0bfa2a9bc20416dfcb00afc600767bd83eed8c3ac3314b866bafdc538023"
}

rule MalwareBazaar_Prometei_063_2001dad3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2001dad35261664369b47171fd0d94ff323a413e156677638f415194f110ad4e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:15:12"
  condition:
    hash.sha256(0, filesize) == "2001dad35261664369b47171fd0d94ff323a413e156677638f415194f110ad4e"
}

rule MalwareBazaar_unknown_064_ac385e75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ac385e75d68c784cf97a70423ba1b684e3c1872fef489674d9a1641339ee6850"
    family = "unknown"
    file_name = "run.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:14:21"
  condition:
    hash.sha256(0, filesize) == "ac385e75d68c784cf97a70423ba1b684e3c1872fef489674d9a1641339ee6850"
}

rule MalwareBazaar_unknown_065_4aeb9842
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4aeb9842b01141ad99384cac255ae3f68938938691e61cf008b9af2ddf5fc184"
    family = "unknown"
    file_name = "b"
    file_type = "sh"
    first_seen = "2026-12-12 13:14:18"
  condition:
    hash.sha256(0, filesize) == "4aeb9842b01141ad99384cac255ae3f68938938691e61cf008b9af2ddf5fc184"
}

rule MalwareBazaar_CoinMiner_066_a45aa73c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a45aa73c722b0c0a90934c70a2e6e816f943462971eae88b7fe22f4abc97874e"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:14:16"
  condition:
    hash.sha256(0, filesize) == "a45aa73c722b0c0a90934c70a2e6e816f943462971eae88b7fe22f4abc97874e"
}

rule MalwareBazaar_Mirai_067_c8ea3b2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c8ea3b2bbf31704b5407f6b818f5e995ae784ddbd4182a56562235a1e8f79c8a"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-12 13:14:13"
  condition:
    hash.sha256(0, filesize) == "c8ea3b2bbf31704b5407f6b818f5e995ae784ddbd4182a56562235a1e8f79c8a"
}

rule MalwareBazaar_Mirai_068_22616714
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22616714f515a941e35b7393e8488fc49bc242f65accb9d7c6b0ddae100cfa04"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:14:11"
  condition:
    hash.sha256(0, filesize) == "22616714f515a941e35b7393e8488fc49bc242f65accb9d7c6b0ddae100cfa04"
}

rule MalwareBazaar_Mirai_069_3b86b996
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3b86b9969053f9339724c2300eaad3be4e49093d99cf31df392ccd9d45e6902e"
    family = "Mirai"
    file_name = "e0639344196c.elf"
    file_type = "elf"
    first_seen = "2026-12-12 13:14:01"
  condition:
    hash.sha256(0, filesize) == "3b86b9969053f9339724c2300eaad3be4e49093d99cf31df392ccd9d45e6902e"
}

rule MalwareBazaar_Mirai_070_6b079559
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6b079559f944916e0555c264f77da92fba717783a34327689cb302ac778a5a98"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:13:12"
  condition:
    hash.sha256(0, filesize) == "6b079559f944916e0555c264f77da92fba717783a34327689cb302ac778a5a98"
}

rule MalwareBazaar_Mirai_071_7c5fa7eb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7c5fa7eb850345ff70846587b3555a03ad60cafe407ea1d39bb556544aa71a63"
    family = "Mirai"
    file_name = "x.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:12:20"
  condition:
    hash.sha256(0, filesize) == "7c5fa7eb850345ff70846587b3555a03ad60cafe407ea1d39bb556544aa71a63"
}

rule MalwareBazaar_unknown_072_a8070392
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a80703926c26a5adc8d3938ba13f78370d785e07e29bf7449c9aba51b0fbc2a8"
    family = "unknown"
    file_name = "wd_dvr3.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:12:16"
  condition:
    hash.sha256(0, filesize) == "a80703926c26a5adc8d3938ba13f78370d785e07e29bf7449c9aba51b0fbc2a8"
}

rule MalwareBazaar_Mirai_073_1d439d42
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1d439d42509dd6754bdd3ab1f4703bc3e744adf670bf47b65880532e99576aaa"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-12 13:12:13"
  condition:
    hash.sha256(0, filesize) == "1d439d42509dd6754bdd3ab1f4703bc3e744adf670bf47b65880532e99576aaa"
}

rule MalwareBazaar_Mirai_074_3dd15315
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3dd153150bd3471d5b5b18cfcffce57cc0009cfc33fd6a76e40f3c88834af882"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:12:11"
  condition:
    hash.sha256(0, filesize) == "3dd153150bd3471d5b5b18cfcffce57cc0009cfc33fd6a76e40f3c88834af882"
}

rule MalwareBazaar_CoinMiner_075_4cfbf21b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4cfbf21ba8d970f1391dc4803c853d00902f2c37f709d33f9dbd09bc9a8f752d"
    family = "CoinMiner"
    file_name = "mini5.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:11:11"
  condition:
    hash.sha256(0, filesize) == "4cfbf21ba8d970f1391dc4803c853d00902f2c37f709d33f9dbd09bc9a8f752d"
}

rule MalwareBazaar_Mirai_076_44b42408
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "44b42408d952a404e49f8b68659ae02de5e53dcbff6b866609a56191b3c7edd3"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-12 13:11:09"
  condition:
    hash.sha256(0, filesize) == "44b42408d952a404e49f8b68659ae02de5e53dcbff6b866609a56191b3c7edd3"
}

rule MalwareBazaar_unknown_077_488d6544
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7"
    family = "unknown"
    file_name = "488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:10:16"
  condition:
    hash.sha256(0, filesize) == "488d65447d06c57cd4921a72e24e1e1c62127db9a2e757068567d74b9d7814a7"
}

rule MalwareBazaar_unknown_078_65dfbca7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65dfbca70b42b35b88e0d3044386b7b257d671515c884a514aba22f10a99c20d"
    family = "unknown"
    file_name = "sh-v1.txt"
    file_type = "sh"
    first_seen = "2026-12-12 13:10:12"
  condition:
    hash.sha256(0, filesize) == "65dfbca70b42b35b88e0d3044386b7b257d671515c884a514aba22f10a99c20d"
}

rule MalwareBazaar_CoinMiner_079_f1daa5b8
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1daa5b80e93e3e83cff48dab1d1db325499400d6e1092b6a1a06bb23335c01c"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:09:16"
  condition:
    hash.sha256(0, filesize) == "f1daa5b80e93e3e83cff48dab1d1db325499400d6e1092b6a1a06bb23335c01c"
}

rule MalwareBazaar_unknown_080_85529d01
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85529d01dff099286a413ce7093f3c4541cac6245fdee7578d1b4e8e9e69cdd0"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:09:13"
  condition:
    hash.sha256(0, filesize) == "85529d01dff099286a413ce7093f3c4541cac6245fdee7578d1b4e8e9e69cdd0"
}

rule MalwareBazaar_unknown_081_4fae6669
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4fae6669bd03e5136f8fc4ea396b0e1efd6cd7deef85bd53dd35ce52b571e244"
    family = "unknown"
    file_name = "tftp.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:08:20"
  condition:
    hash.sha256(0, filesize) == "4fae6669bd03e5136f8fc4ea396b0e1efd6cd7deef85bd53dd35ce52b571e244"
}

rule MalwareBazaar_unknown_082_81e7d002
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "81e7d002e066335a4318ce49d93c3118b2778968927a8ce850a26a424ba17cb7"
    family = "unknown"
    file_name = "rp.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:08:17"
  condition:
    hash.sha256(0, filesize) == "81e7d002e066335a4318ce49d93c3118b2778968927a8ce850a26a424ba17cb7"
}

rule MalwareBazaar_Mirai_083_78d15a45
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "78d15a45ebe5f3f10805331a51960efb713067d530b0e7331eadd5e5a8d1fd90"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-12 13:08:13"
  condition:
    hash.sha256(0, filesize) == "78d15a45ebe5f3f10805331a51960efb713067d530b0e7331eadd5e5a8d1fd90"
}

rule MalwareBazaar_Mirai_084_4149c1e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "4149c1e6b9730117b78f080b402a2a13a15d2c5cb39f68df8eb2cd0a45a05a61"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-12 13:08:11"
  condition:
    hash.sha256(0, filesize) == "4149c1e6b9730117b78f080b402a2a13a15d2c5cb39f68df8eb2cd0a45a05a61"
}

rule MalwareBazaar_unknown_085_c1b94bfe
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c1b94bfebd92183c0754aa7005cdb9bacec78ed2cae1964a804d56bd0a52bf2e"
    family = "unknown"
    file_name = "ftpget.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:07:15"
  condition:
    hash.sha256(0, filesize) == "c1b94bfebd92183c0754aa7005cdb9bacec78ed2cae1964a804d56bd0a52bf2e"
}

rule MalwareBazaar_CoinMiner_086_22ce2eee
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "22ce2eee91144e14df9a71c8f0c3ca0cd03660421f111a097126d52c0a78f198"
    family = "CoinMiner"
    file_name = "i"
    file_type = "sh"
    first_seen = "2026-12-12 13:07:13"
  condition:
    hash.sha256(0, filesize) == "22ce2eee91144e14df9a71c8f0c3ca0cd03660421f111a097126d52c0a78f198"
}

rule MalwareBazaar_unknown_087_ed9556c3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed9556c34bd225190c1dc33bb0489077f00a76d386e7f4b43f3a2e346e1c29ec"
    family = "unknown"
    file_name = "stg.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:06:17"
  condition:
    hash.sha256(0, filesize) == "ed9556c34bd225190c1dc33bb0489077f00a76d386e7f4b43f3a2e346e1c29ec"
}

rule MalwareBazaar_Mirai_088_8d61397d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8d61397d7c1defdb95f3dd9ccb029d0c8001492e0395b0555d9166c799a442d1"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-12 13:06:14"
  condition:
    hash.sha256(0, filesize) == "8d61397d7c1defdb95f3dd9ccb029d0c8001492e0395b0555d9166c799a442d1"
}

rule MalwareBazaar_Mirai_089_85af1d4e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "85af1d4e2ea0f953a516d6369c47a87a7e43cdc2ed65ef43f492830d49cd42b2"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-12 13:06:12"
  condition:
    hash.sha256(0, filesize) == "85af1d4e2ea0f953a516d6369c47a87a7e43cdc2ed65ef43f492830d49cd42b2"
}

rule MalwareBazaar_Mirai_090_3fcf1102
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3fcf11024b3e96051f9b6eaf3b384201d9a1bc96b1c9e87ede3cf42ee7f61514"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-12 13:06:09"
  condition:
    hash.sha256(0, filesize) == "3fcf11024b3e96051f9b6eaf3b384201d9a1bc96b1c9e87ede3cf42ee7f61514"
}

rule MalwareBazaar_Mirai_091_3df9f071
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3df9f07113aaace89a6eb2c95cc197efcbb4bea99135afbea81d6a994b776742"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-12 13:04:12"
  condition:
    hash.sha256(0, filesize) == "3df9f07113aaace89a6eb2c95cc197efcbb4bea99135afbea81d6a994b776742"
}

rule MalwareBazaar_Mirai_092_234cb6a0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "234cb6a0f945fadcdab1e6f2c68d720ddeceda4578db16e7b3035aa71566ec51"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-12 13:04:10"
  condition:
    hash.sha256(0, filesize) == "234cb6a0f945fadcdab1e6f2c68d720ddeceda4578db16e7b3035aa71566ec51"
}

rule MalwareBazaar_unknown_093_e47be365
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e47be36507b63afdabbba8b7c2f1b95475a66d7d9e64ec7a55f8305efe07f100"
    family = "unknown"
    file_name = "rl.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:03:13"
  condition:
    hash.sha256(0, filesize) == "e47be36507b63afdabbba8b7c2f1b95475a66d7d9e64ec7a55f8305efe07f100"
}

rule MalwareBazaar_Mirai_094_f422ec84
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f422ec8494a37d11891ab86839424e57d8aaaac265473db7d6324ef41a980fbb"
    family = "Mirai"
    file_name = "cats.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:03:11"
  condition:
    hash.sha256(0, filesize) == "f422ec8494a37d11891ab86839424e57d8aaaac265473db7d6324ef41a980fbb"
}

rule MalwareBazaar_Prometei_095_32bc193d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "32bc193d26f954f0839d50b9d5949f4e35902c93b2f71013f11002b49233e701"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-12 13:02:12"
  condition:
    hash.sha256(0, filesize) == "32bc193d26f954f0839d50b9d5949f4e35902c93b2f71013f11002b49233e701"
}

rule MalwareBazaar_Mirai_096_27baa764
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "27baa764595fa9927270f49e0a21c0194f649d887a0ff861c328e220652e1fa5"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-12 13:02:10"
  condition:
    hash.sha256(0, filesize) == "27baa764595fa9927270f49e0a21c0194f649d887a0ff861c328e220652e1fa5"
}

rule MalwareBazaar_unknown_097_1c8d6b7e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1c8d6b7eaaacd215ac4d056c2da52adc02fc69ee74881162bcf55ea444868e2a"
    family = "unknown"
    file_name = "b.sh"
    file_type = "sh"
    first_seen = "2026-12-12 13:01:13"
  condition:
    hash.sha256(0, filesize) == "1c8d6b7eaaacd215ac4d056c2da52adc02fc69ee74881162bcf55ea444868e2a"
}

rule MalwareBazaar_unknown_098_7ddec140
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7ddec140544c081a3a76f890c2d9d7ca5e031ca7df6275b0244ccb71145e34af"
    family = "unknown"
    file_name = "simple"
    file_type = "sh"
    first_seen = "2026-12-12 13:01:11"
  condition:
    hash.sha256(0, filesize) == "7ddec140544c081a3a76f890c2d9d7ca5e031ca7df6275b0244ccb71145e34af"
}

rule MalwareBazaar_Mirai_099_ff16cab3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ff16cab39e13fd2ba72ab64d5a45f4609c3e5867fc53540bf7d47026c011a638"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-12 13:01:09"
  condition:
    hash.sha256(0, filesize) == "ff16cab39e13fd2ba72ab64d5a45f4609c3e5867fc53540bf7d47026c011a638"
}

rule MalwareBazaar_unknown_100_7596d874
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7596d874b570f67069edec9e582be2722d406e3528456eee06dfcd808349c0b6"
    family = "unknown"
    file_name = "nm_univ"
    file_type = "sh"
    first_seen = "2026-12-12 13:00:15"
  condition:
    hash.sha256(0, filesize) == "7596d874b570f67069edec9e582be2722d406e3528456eee06dfcd808349c0b6"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
