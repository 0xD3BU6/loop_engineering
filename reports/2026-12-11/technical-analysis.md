# MalwareBazaar Sample-by-Sample Technical Analysis - 2026-12-11

## Executive Summary

The agent analyzed 100 recent MalwareBazaar submissions one by one and extracted 649 defensive IOCs. This is static metadata analysis: samples were not downloaded, unpacked, executed, or dynamically tested.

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
| Total IOCs | 649 |
| Unique family labels | 5 |
| Unique file types | 6 |

## Dataset Overview

### Top Families

| Family | Samples |
|---|---:|
| Mirai | 57 |
| unknown | 33 |
| Prometei | 8 |
| SilentNet | 1 |
| SnappyClient | 1 |

### File Type Distribution

| File type | Samples |
|---|---:|
| elf | 72 |
| macho | 15 |
| exe | 5 |
| sh | 4 |
| jar | 3 |
| pdf | 1 |

## Per-Sample Analysis

### Sample 1: `b71e1e4fe5a3e530`

| Field | Value |
|---|---|
| SHA-256 | `b71e1e4fe5a3e5305f7faaf654fc978672094c5677b7ca7489bbb7af36266bcd` |
| Family label | `unknown` |
| File name | `macho_b71e1e4fe5a3.bin` |
| File type | `macho` |
| First seen | `2026-12-11 15:01:30` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7beea0660448e4b33a823325fa5a4619` |
| SHA-1 | `bca4bb967ae42d5adc4c1e4d5677b985f78a5ff8` |
| SHA-256 | `b71e1e4fe5a3e5305f7faaf654fc978672094c5677b7ca7489bbb7af36266bcd` |
| SHA3-384 | `c437b8ea7c8a836a46c5e695048e93da2cf72144f1ee39d075ed9a655e0e73220e99813ba8e8029cddb5ad0a880309dc` |
| TLSH | `T1D33622905B73115EEC0294338C791F6959506AC0BA48A3EA6336F35B1E33BA3F5B7D21` |
| SSDEEP | `49152:vWoj2X+gUDNKuZBWmwXG9GcvWpDQoeO3ISOcLnfk41nuVPw6GgeDfIa9h2YqMFM9:vWo2nouf7uV1` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_001_b71e1e4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b71e1e4fe5a3e5305f7faaf654fc978672094c5677b7ca7489bbb7af36266bcd"
    family = "unknown"
    file_name = "macho_b71e1e4fe5a3.bin"
    file_type = "macho"
    first_seen = "2026-12-11 15:01:30"
  condition:
    hash.sha256(0, filesize) == "b71e1e4fe5a3e5305f7faaf654fc978672094c5677b7ca7489bbb7af36266bcd"
}
```

### Sample 2: `a667b175c051a3ae`

| Field | Value |
|---|---|
| SHA-256 | `a667b175c051a3ae1b38e432db18178c183a3ae3227de6d19185c05231bc2f91` |
| Family label | `unknown` |
| File name | `macho_a667b175c051.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:59:28` |
| Reporter | `c4ffeine` |
| Tags | `AMOS, ClickFix, Foxveil, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `54c10d62f9b27a1a4e0d5b7666c84487` |
| SHA-1 | `eadbfab8bc2a1806b508830e2d2ddb43b7279739` |
| SHA-256 | `a667b175c051a3ae1b38e432db18178c183a3ae3227de6d19185c05231bc2f91` |
| SHA3-384 | `32d249c1c632313b016b9b4baa967bd23314ac1b8483dd3612a889c028881bf9f191ee80702458c0c96ef6680dfdce55` |
| TLSH | `T1B4061210DFAFA0ABD54600739CDA8B55873010B0CE09DEE51B18F269AE3A6D3375697F` |
| SSDEEP | `49152:QPptfaVeVBicpVUj2E58KE1dfI/03Oapu/BSIlNIvIEpAB:63GEbfI/l` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_002_a667b175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a667b175c051a3ae1b38e432db18178c183a3ae3227de6d19185c05231bc2f91"
    family = "unknown"
    file_name = "macho_a667b175c051.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:59:28"
  condition:
    hash.sha256(0, filesize) == "a667b175c051a3ae1b38e432db18178c183a3ae3227de6d19185c05231bc2f91"
}
```

### Sample 3: `b080e9d3d5672b38`

| Field | Value |
|---|---|
| SHA-256 | `b080e9d3d5672b38e8113ab3ab41406502412e52da904872c0ae46125239472b` |
| Family label | `unknown` |
| File name | `macho_b080e9d3d567.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:54:17` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8440d2f039b8738456da6194f3f0bdbc` |
| SHA-1 | `92d1120e1485af164f461d0b9c46f0bd1a2285da` |
| SHA-256 | `b080e9d3d5672b38e8113ab3ab41406502412e52da904872c0ae46125239472b` |
| SHA3-384 | `fa97e23d34a28108dddc2e7bc46a0335970e4285855cbadde91d3198b737260d9ae015385e3a41b106372b7e97cb9398` |
| TLSH | `T1601612D0AB661997D58820FA7C6A1F0551E09E900E04FDFAE272C74A3D36783BAD317D` |
| SSDEEP | `49152:xquOCTkXgijAs6jyZRQBZnGQsSDhUDIOiHqJEAFQcY3qZRQl:xqo1GQ33` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_003_b080e9d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b080e9d3d5672b38e8113ab3ab41406502412e52da904872c0ae46125239472b"
    family = "unknown"
    file_name = "macho_b080e9d3d567.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:54:17"
  condition:
    hash.sha256(0, filesize) == "b080e9d3d5672b38e8113ab3ab41406502412e52da904872c0ae46125239472b"
}
```

### Sample 4: `65b746c190b1996d`

| Field | Value |
|---|---|
| SHA-256 | `65b746c190b1996d94f07cafe529ac00918409be5dba514c501611caf18195c2` |
| Family label | `unknown` |
| File name | `macho_65b746c190b1.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:51:48` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5aa714c940828edaabfa74e459dc6624` |
| SHA-1 | `834d78d3bee38049080b284fcc6b836c6892b916` |
| SHA-256 | `65b746c190b1996d94f07cafe529ac00918409be5dba514c501611caf18195c2` |
| SHA3-384 | `dce44eac2714df778b2e914a083ea8a8689ae78b14945788b8d99fbafe0be7daec1514f369da38f25f70618081c4a1c5` |
| TLSH | `T16A2602608A2F60A6E8812033ECD90B1545B02D90CD0CFEF19396B767DF37693A6565FB` |
| SSDEEP | `49152:M+qZD7AzK9AOebMT5ESX43Gfy4Iie+05bDnHnt5RzMEsDuPPQ+LyV07MqE0t:vqZWNnt5V` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_004_65b746c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65b746c190b1996d94f07cafe529ac00918409be5dba514c501611caf18195c2"
    family = "unknown"
    file_name = "macho_65b746c190b1.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:51:48"
  condition:
    hash.sha256(0, filesize) == "65b746c190b1996d94f07cafe529ac00918409be5dba514c501611caf18195c2"
}
```

### Sample 5: `46e56e1b47848c41`

| Field | Value |
|---|---|
| SHA-256 | `46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d` |
| Family label | `Mirai` |
| File name | `46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d` |
| File type | `elf` |
| First seen | `2026-12-11 14:44:16` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e21427d7f642631334c16b14b973d2ad` |
| SHA-1 | `0bb4dd785bac4e09654f94fc991694bd01b5740d` |
| SHA-256 | `46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d` |
| SHA3-384 | `981e0b065b8cb30e042360b4f18df6ec8e2f5ece02a1a6631d9a4d7929f75cb84323e659f23626007321b47055054088` |
| TLSH | `T15804C606AB910FFBDCAFDD3746E9070139CC651B22A93B363674D528F54A50B4AE3C68` |
| SSDEEP | `1536:U5PsJNAeUTGLNYGpj/qBMXTELqVzSaGnhlK/m3bt4UDdy8ZQa5/Ic6pP83gllGP0:Mje1NTpbDXT8zR4Z8y3pPLl9mW9H` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_005_46e56e1b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d"
    family = "Mirai"
    file_name = "46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d"
    file_type = "elf"
    first_seen = "2026-12-11 14:44:16"
  condition:
    hash.sha256(0, filesize) == "46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d"
}
```

### Sample 6: `972b583b8c68b504`

| Field | Value |
|---|---|
| SHA-256 | `972b583b8c68b5040a3d394a6c8a0e519ca440ed5cdd33f85d437972761f8ba9` |
| Family label | `unknown` |
| File name | `macho_972b583b8c68.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:40:35` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5b814c2a0c63ddb29d94f9be01663ab8` |
| SHA-1 | `b9de3844c5a3f23f496bec3e32ab41c28aa93700` |
| SHA-256 | `972b583b8c68b5040a3d394a6c8a0e519ca440ed5cdd33f85d437972761f8ba9` |
| SHA3-384 | `43e5e2352964646dc6578ae758546fb24a30de6bce8aab5e0f53da4290c2d12ac7a9c6d4a20ff3ceb8247b6775c751a6` |
| TLSH | `T1D3161210827B1176C84C27325C121BC967E0EE96458CFFFE5774CB667A3B7D2A9A3221` |
| SSDEEP | `49152:Rj7yL0dzkAsdspoVbWVak61BAZaQeszZ31VK7F9P6dtyAIdspQlzW1UaunlgZaof:B7zKHE` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_006_972b583b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "972b583b8c68b5040a3d394a6c8a0e519ca440ed5cdd33f85d437972761f8ba9"
    family = "unknown"
    file_name = "macho_972b583b8c68.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:40:35"
  condition:
    hash.sha256(0, filesize) == "972b583b8c68b5040a3d394a6c8a0e519ca440ed5cdd33f85d437972761f8ba9"
}
```

### Sample 7: `3bab5b072145a652`

| Field | Value |
|---|---|
| SHA-256 | `3bab5b072145a652e15aa63210a8219dc20ec9a02d2bd4850030817996295f1c` |
| Family label | `unknown` |
| File name | `macho_3bab5b072145.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:37:16` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a097f2a8f7008d668da5b3fbb8806879` |
| SHA-1 | `86442dfd6c9de170a4a5c278ee2c6b43980d2988` |
| SHA-256 | `3bab5b072145a652e15aa63210a8219dc20ec9a02d2bd4850030817996295f1c` |
| SHA3-384 | `e9ada3f591fb35f0395c59376523366489e2669fabc4545596bca51a0d0b6debff98dcf221b10b1d2718f04980691a70` |
| TLSH | `T1C62622201633ACE9F9C2113128091F563A902795DA4CB8FB272DD3B6FD367D3659F622` |
| SSDEEP | `49152:6ZKTQVMRBpyKsabVyrr4mHmBs5ROXDQtF3DXsMf3dgMPRvAks2hxyD7kmZuHs5Nn:6gcHF3DXsMQ` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_007_3bab5b07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bab5b072145a652e15aa63210a8219dc20ec9a02d2bd4850030817996295f1c"
    family = "unknown"
    file_name = "macho_3bab5b072145.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:37:16"
  condition:
    hash.sha256(0, filesize) == "3bab5b072145a652e15aa63210a8219dc20ec9a02d2bd4850030817996295f1c"
}
```

### Sample 8: `ed46fbcb5d9108b3`

| Field | Value |
|---|---|
| SHA-256 | `ed46fbcb5d9108b3bc6578eef343bda9829e5603e0675c178dc669327e016eb8` |
| Family label | `unknown` |
| File name | `macho_ed46fbcb5d91.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:34:11` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `20c0720fda23a967a27b78c45584e78b` |
| SHA-1 | `18962e9fbef6c583ab4faa5b39fec57c7c907fe9` |
| SHA-256 | `ed46fbcb5d9108b3bc6578eef343bda9829e5603e0675c178dc669327e016eb8` |
| SHA3-384 | `e850fa30f2bf747d50c26019619e98a79633d1241ec1cecb3158a99ccdf5e10c3cf4b736d3d681c9dd710edc36dca846` |
| TLSH | `T1ED1623204772E976EC8711358C1D0F2829656AE14E44B2F9A723F2972C33FD37A9B527` |
| SSDEEP | `49152:gJZqREMYMsyzDFw4Saku623C0VvXb3EQayy+mxJ1Y2uaoum:IZepXbj` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_008_ed46fbcb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed46fbcb5d9108b3bc6578eef343bda9829e5603e0675c178dc669327e016eb8"
    family = "unknown"
    file_name = "macho_ed46fbcb5d91.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:34:11"
  condition:
    hash.sha256(0, filesize) == "ed46fbcb5d9108b3bc6578eef343bda9829e5603e0675c178dc669327e016eb8"
}
```

### Sample 9: `ab7e15b36ffdad5e`

| Field | Value |
|---|---|
| SHA-256 | `ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c` |
| Family label | `unknown` |
| File name | `ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c` |
| File type | `elf` |
| First seen | `2026-12-11 14:32:16` |
| Reporter | `chka` |
| Tags | `elf, honeypot, mips` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `df4f2fa64fcf290de45da8747c63171e` |
| SHA-1 | `fbd5fc3e1bfae5432b7f786bffb1c371aef600c1` |
| SHA-256 | `ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c` |
| SHA3-384 | `3b3abf54ca5b0f711155ae09336b02cb2c7d0a89401a15ff48e7e8089c335f408fc49c79ce0322429e4eb6c1cd0df3e8` |
| TLSH | `T1D7D01297F7503DE6E521DE3884475703035188A59557C6660718FA24BC1D5A48CF6694` |
| SSDEEP | `3:Bkkk/tHlElXZlllR/ijTgXFlPol0ejtjzlnbjllWppX+ltllviaaADfjlAxjVHSY:Btk/tKXogIl08GppK9aADRAx5LGPkEEV` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_009_ab7e15b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c"
    family = "unknown"
    file_name = "ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c"
    file_type = "elf"
    first_seen = "2026-12-11 14:32:16"
  condition:
    hash.sha256(0, filesize) == "ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c"
}
```

### Sample 10: `5110d07f61f99daa`

| Field | Value |
|---|---|
| SHA-256 | `5110d07f61f99daa375b6d9269f4973f79a6534335069191c6766de28b64e728` |
| Family label | `unknown` |
| File name | `macho_5110d07f61f9.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:26:11` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `49a813e5bf76e01fc845ba403960931d` |
| SHA-1 | `498a082feda99cf4ce2ba3d2f27110d5086553ea` |
| SHA-256 | `5110d07f61f99daa375b6d9269f4973f79a6534335069191c6766de28b64e728` |
| SHA3-384 | `7988d1a7fc6d9770c0eab46c0cfff48605134452ab5253e1d57d0da639719f6e2bdbca34de930010194c812cc0187fe4` |
| TLSH | `T13E061280CFAE5167C29940335DCA8B1586B431A0CF48DEEA131526AEDD373D3B6971BB` |
| SSDEEP | `49152:O+nIGxbR6ajOySsqsI1axj6T+no2NThwchYSeMK9:Ol1hTf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_010_5110d07f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5110d07f61f99daa375b6d9269f4973f79a6534335069191c6766de28b64e728"
    family = "unknown"
    file_name = "macho_5110d07f61f9.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:26:11"
  condition:
    hash.sha256(0, filesize) == "5110d07f61f99daa375b6d9269f4973f79a6534335069191c6766de28b64e728"
}
```

### Sample 11: `2ff36e928be9af45`

| Field | Value |
|---|---|
| SHA-256 | `2ff36e928be9af4530f7f45881431dc5a1290429a1fd8beb021f577954245164` |
| Family label | `unknown` |
| File name | `macho_2ff36e928be9.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:24:53` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e94df2db2eff8b597a3a18dcc2a2b331` |
| SHA-1 | `4c3a8545bb675ed2e087defdf3e695e594820413` |
| SHA-256 | `2ff36e928be9af4530f7f45881431dc5a1290429a1fd8beb021f577954245164` |
| SHA3-384 | `d667f32cf9a47543b48e641492ad0e76ee0f9a9ba3a1c0cb1ac0091a83326bec2f26d8fd4cef06c7f754f17fcc5f9fd0` |
| TLSH | `T1C436222256360AF6E4D1A87658095F0A0D90EAF25E01E7FDB230D6BA3D373D36667313` |
| SSDEEP | `49152:jCPGdysCUJZXoTcrDBT7Gz9wrjm/tOqs0M8CJQnOqLncht6rTz7usoAUlRZo5+rr:2PGdZJxq7chgatx` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_011_2ff36e92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ff36e928be9af4530f7f45881431dc5a1290429a1fd8beb021f577954245164"
    family = "unknown"
    file_name = "macho_2ff36e928be9.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:24:53"
  condition:
    hash.sha256(0, filesize) == "2ff36e928be9af4530f7f45881431dc5a1290429a1fd8beb021f577954245164"
}
```

### Sample 12: `eca9ce298f70f931`

| Field | Value |
|---|---|
| SHA-256 | `eca9ce298f70f931d71c72cb53d62c4c1f22336081dbf7dec6e45bc3a2e073a0` |
| Family label | `unknown` |
| File name | `9517fd8444` |
| File type | `macho` |
| First seen | `2026-12-11 14:24:06` |
| Reporter | `anonymous` |
| Tags | `ClickFix, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9cfdb405ae91942eef482b09ad9f1812` |
| SHA-1 | `27da8010fc368bd058f5e390495f70f65a47923d` |
| SHA-256 | `eca9ce298f70f931d71c72cb53d62c4c1f22336081dbf7dec6e45bc3a2e073a0` |
| SHA3-384 | `adacd78b0cb7c7a59607020ad7ea5eb16787e7dc968c55e3618ce769825dcaf3803a5f64243f6e38edbdac1bd7e86605` |
| TLSH | `T1C1873983E4A61194C4E5D3B488614262AB707C5C0B7973DB6B60FF642F327E48EBB791` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `196608:vjvcfgENUrpWUZYf4eg6F4JTz6YJ5sZDscR58BfzVqhzecCqZDky:qUdWcYf4CuMYvODXHwhqtDH4y` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_012_eca9ce29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eca9ce298f70f931d71c72cb53d62c4c1f22336081dbf7dec6e45bc3a2e073a0"
    family = "unknown"
    file_name = "9517fd8444"
    file_type = "macho"
    first_seen = "2026-12-11 14:24:06"
  condition:
    hash.sha256(0, filesize) == "eca9ce298f70f931d71c72cb53d62c4c1f22336081dbf7dec6e45bc3a2e073a0"
}
```

### Sample 13: `849130a27374480a`

| Field | Value |
|---|---|
| SHA-256 | `849130a27374480a9be17bb778b941fb0089e9e47daf4ad4713f78173192077b` |
| Family label | `unknown` |
| File name | `macho_849130a27374.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:23:35` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `425bb6c052119661856ae70f90d540ef` |
| SHA-1 | `ba251d67d35950ca5e7b83a5c728ec9a29e08b43` |
| SHA-256 | `849130a27374480a9be17bb778b941fb0089e9e47daf4ad4713f78173192077b` |
| SHA3-384 | `9ab3acc82c84dffd45acea195d480afecadb79a1d3b650afbafdd1b7bec7da6abe7d3cf76864262526ef345cbeed0576` |
| TLSH | `T1F92623E02A3A1A02D4E350314F19AFF62D686BF5990DF1E1163DB9176C342C378E76DA` |
| SSDEEP | `49152:4Q5DQNXNs32pVf7hLtazstrKWrUr983YWE+viwF3WlthdgHUYiPJTTq/Gp93x9JC:VQNXfT` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_013_849130a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "849130a27374480a9be17bb778b941fb0089e9e47daf4ad4713f78173192077b"
    family = "unknown"
    file_name = "macho_849130a27374.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:23:35"
  condition:
    hash.sha256(0, filesize) == "849130a27374480a9be17bb778b941fb0089e9e47daf4ad4713f78173192077b"
}
```

### Sample 14: `b4e858cd5d90bfeb`

| Field | Value |
|---|---|
| SHA-256 | `b4e858cd5d90bfeb7f227cb611a71f0b28c3c1a238e71913a3c081d55ac23853` |
| Family label | `unknown` |
| File name | `ae33fcb4f9` |
| File type | `macho` |
| First seen | `2026-12-11 14:22:20` |
| Reporter | `anonymous` |
| Tags | `ClickFix, macho` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `2c20ef0998f023118240948cda95b641` |
| SHA-1 | `73e993618b8a118ede3ee4d86c32a01b72ba23bd` |
| SHA-256 | `b4e858cd5d90bfeb7f227cb611a71f0b28c3c1a238e71913a3c081d55ac23853` |
| SHA3-384 | `1e524c18317379ba20834daf27cc7ae83e9442b0139eee38926dd0f6e3cdfb3297620c3cd302d02149ddc8ac2b12c731` |
| TLSH | `T160774AE4781CF096EE59BFBD3F7043987624BC850BC289076514FEAA9DF27E84B12560` |
| SSDEEP | `196608:YfTFcyc4ee35fpXJ2PgDj9M04lDW78sBfuXD7L2LVVM9uQDo96V:YfTFc+ee35fpXJ2PYC04lDWoAsDIg0K` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_014_b4e858cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4e858cd5d90bfeb7f227cb611a71f0b28c3c1a238e71913a3c081d55ac23853"
    family = "unknown"
    file_name = "ae33fcb4f9"
    file_type = "macho"
    first_seen = "2026-12-11 14:22:20"
  condition:
    hash.sha256(0, filesize) == "b4e858cd5d90bfeb7f227cb611a71f0b28c3c1a238e71913a3c081d55ac23853"
}
```

### Sample 15: `1cb7bfa1b6bb8fb3`

| Field | Value |
|---|---|
| SHA-256 | `1cb7bfa1b6bb8fb3aac75870b10511026098805b42b5395b9d1e20407b020547` |
| Family label | `unknown` |
| File name | `macho_1cb7bfa1b6bb.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:22:17` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9520e5eae8cb29ab73dbc78f22a7cd94` |
| SHA-1 | `4acf5b2abcfe2da294283720fdba3848795116f5` |
| SHA-256 | `1cb7bfa1b6bb8fb3aac75870b10511026098805b42b5395b9d1e20407b020547` |
| SHA3-384 | `15119a1d6dd0dc60619af87bed20d4136b38bae23ac70eaec1bbe1cab53788fe2c03e7efca81ededa52d1946e382f13b` |
| TLSH | `T1E32612508FEB1093DA961073ADCA9B15847435D1CF88E9E51345A19ACE3B3D3B2A60FF` |
| SSDEEP | `49152:n5IETWePUQ04/6ck/I/IsDi1pst5MZOIeV/H83JV6kWP8ofSS20LI6UroZ:5Divst5MxS/HEJVm` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_015_1cb7bfa1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1cb7bfa1b6bb8fb3aac75870b10511026098805b42b5395b9d1e20407b020547"
    family = "unknown"
    file_name = "macho_1cb7bfa1b6bb.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:22:17"
  condition:
    hash.sha256(0, filesize) == "1cb7bfa1b6bb8fb3aac75870b10511026098805b42b5395b9d1e20407b020547"
}
```

### Sample 16: `d32fd18252754f57`

| Field | Value |
|---|---|
| SHA-256 | `d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706` |
| Family label | `Mirai` |
| File name | `d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706` |
| File type | `elf` |
| First seen | `2026-12-11 14:21:38` |
| Reporter | `vlasovmichael` |
| Tags | `downloader.mirai, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b3b23215f4b4013a0cb99ea5029108d` |
| SHA-1 | `7af1dde70a6bbaed883ba5d7c48b3f5d35ebe091` |
| SHA-256 | `d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706` |
| SHA3-384 | `74bbceef710ffb582552fd22f5a1155c4a707b594443d83f0e184589fcc4844696f48ca8d2b4b465107e0cd09162cc3e` |
| TLSH | `T11F41F11A6FC01F36DD66CC36058B27523ACC842B616A63525334E860BD3EA45E6D3898` |
| SSDEEP | `24:uY23H/ki9mpHRWIixr+lJL4mmlZ9GpeIgO/qM+UTK8mKUlu/OTWwFLCdXZkt:kff2Mpsl6df9HOScTLmPkOTlFSXZM` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_016_d32fd182
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706"
    family = "Mirai"
    file_name = "d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706"
    file_type = "elf"
    first_seen = "2026-12-11 14:21:38"
  condition:
    hash.sha256(0, filesize) == "d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706"
}
```

### Sample 17: `699d219fad10b0e7`

| Field | Value |
|---|---|
| SHA-256 | `699d219fad10b0e70f5a6a52eb8405d3179b4aeaa601a332137f8188e3226924` |
| Family label | `unknown` |
| File name | `macho_699d219fad10.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:20:58` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `87ed453fa33d04593503a21b472cf848` |
| SHA-1 | `4bf15b4d541395944c31a6b4b231fdcd2abc78fa` |
| SHA-256 | `699d219fad10b0e70f5a6a52eb8405d3179b4aeaa601a332137f8188e3226924` |
| SHA3-384 | `e7b4a496c2c181f88c0b41304cbd03ca8f50e8fdf416dc8b3a5391a4c52111764530b14256188e3369a84091f20f328b` |
| TLSH | `T1132612208B2F60AAD86551739CC54B1495B03D90CD0CFFE547A2B726DE3B293B2568FB` |
| SSDEEP | `49152:a/+xlgYrwPWLcrfumYAUNHMnLs7OTLRfyDxyOA8XwfGrEf1uWuw4B3SHpmjUS:YnN0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_017_699d219f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "699d219fad10b0e70f5a6a52eb8405d3179b4aeaa601a332137f8188e3226924"
    family = "unknown"
    file_name = "macho_699d219fad10.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:20:58"
  condition:
    hash.sha256(0, filesize) == "699d219fad10b0e70f5a6a52eb8405d3179b4aeaa601a332137f8188e3226924"
}
```

### Sample 18: `af51f52dfa98ce82`

| Field | Value |
|---|---|
| SHA-256 | `af51f52dfa98ce82468cf5e92402b124557a332a766118110774f6475026bac6` |
| Family label | `unknown` |
| File name | `sample_2df195495c81` |
| File type | `elf` |
| First seen | `2026-12-11 14:18:24` |
| Reporter | `abuse_ch` |
| Tags | `elf, upx-dec` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f4b4b268de50af1deddac5e6a3448210` |
| SHA-1 | `fe27076b865152c27f77d5b5ea0306720c5cfa38` |
| SHA-256 | `af51f52dfa98ce82468cf5e92402b124557a332a766118110774f6475026bac6` |
| SHA3-384 | `1648b41c3180f60d6022239edf48e2de7f475b262deb874f62e09272c4775b7d880ec00ad7d32c8de0bcf0a6c57b0ecf` |
| TLSH | `T179A72383F8E21594C8EE9331C5724167BA753C0A0B7823D72691B7782F3BBE0A976751` |
| TELFHASH | `t18a42bd7149b934b5a6a6d910f3b3b4f4a6371cf562f538b00027a895efc5e812cda837` |
| GIMPHASH | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| SSDEEP | `786432:kbwF9cPkHBp9k6BhgDioIWkc7SZrv8Ub2tNVWWByXYH3YBvwTrE4:kwgPkhbqhIt5Zrv8wMVWFSzTH` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_018_af51f52d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af51f52dfa98ce82468cf5e92402b124557a332a766118110774f6475026bac6"
    family = "unknown"
    file_name = "sample_2df195495c81"
    file_type = "elf"
    first_seen = "2026-12-11 14:18:24"
  condition:
    hash.sha256(0, filesize) == "af51f52dfa98ce82468cf5e92402b124557a332a766118110774f6475026bac6"
}
```

### Sample 19: `2df195495c8107c0`

| Field | Value |
|---|---|
| SHA-256 | `2df195495c8107c0050d1664aba20b5e6f73c018c7ee6674599e511da9f4f3f4` |
| Family label | `unknown` |
| File name | `sample_2df195495c81` |
| File type | `elf` |
| First seen | `2026-12-11 14:18:03` |
| Reporter | `anonymous` |
| Tags | `elf, garble, golang, upx, x86_64` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `73448e0ccae2aedad4319350fc7033a9` |
| SHA-1 | `2529eea8a4141f8a3164a99a5fe6ca19542f1a52` |
| SHA-256 | `2df195495c8107c0050d1664aba20b5e6f73c018c7ee6674599e511da9f4f3f4` |
| SHA3-384 | `619d7cca59b1f9f18baaeb109a03b85f5f4b125d0bb37b04e70c728c5146b553a85e3e0da952a9bb039f24aea780ea99` |
| TLSH | `T179A73305B175A7E4EF2C0B7742B067505B9D6EE2A9569F272E02080E48E7ED8DCEF530` |
| SSDEEP | `786432:Qtqz69wF9cPkHBp9k6BhgDioIWkc7SZrv8Ub2tNVWWByXYH3YBvwTrEG:Q0z69wgPkhbqhIt5Zrv8wMVWFSzTN` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_019_2df19549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2df195495c8107c0050d1664aba20b5e6f73c018c7ee6674599e511da9f4f3f4"
    family = "unknown"
    file_name = "sample_2df195495c81"
    file_type = "elf"
    first_seen = "2026-12-11 14:18:03"
  condition:
    hash.sha256(0, filesize) == "2df195495c8107c0050d1664aba20b5e6f73c018c7ee6674599e511da9f4f3f4"
}
```

### Sample 20: `13814c216732270b`

| Field | Value |
|---|---|
| SHA-256 | `13814c216732270b8d273301cfff254586c3ae0ee70bda9cef0975d768bee784` |
| Family label | `unknown` |
| File name | `macho_13814c216732.bin` |
| File type | `macho` |
| First seen | `2026-12-11 14:11:18` |
| Reporter | `c4ffeine` |
| Tags | `ClickFix, Foxveil, loader, Mach-O, macho, macOS` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4a8e1bf60da7b8efc9624e2da6ca7e80` |
| SHA-1 | `8f0eadca3e6e4b7524acaebaf8a697e7e95c3446` |
| SHA-256 | `13814c216732270b8d273301cfff254586c3ae0ee70bda9cef0975d768bee784` |
| SHA3-384 | `b7eef450f8113ecfde90175a41c651f48d948ab07bce6f3d3a4bc911f3e68b2615cd182d7b239248aa2d84fe95ba23d2` |
| TLSH | `T1371612E0AF632667D58520719D0E1FD8135056F11984BBF72A24CA772C3BAD3A9E2F31` |
| SSDEEP | `49152:FbIOsxbuDmrgrkJlabYo9uT07tHib3AAn/tVs258lznlxxDmWqo82wBNwKxYIAmJ:tuT0laf/tG2` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `macho`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_020_13814c21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13814c216732270b8d273301cfff254586c3ae0ee70bda9cef0975d768bee784"
    family = "unknown"
    file_name = "macho_13814c216732.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:11:18"
  condition:
    hash.sha256(0, filesize) == "13814c216732270b8d273301cfff254586c3ae0ee70bda9cef0975d768bee784"
}
```

### Sample 21: `3e8b6f750dcff9b9`

| Field | Value |
|---|---|
| SHA-256 | `3e8b6f750dcff9b9018a5b289687a2eb64431ed870d17fc8146dcd3820393177` |
| Family label | `unknown` |
| File name | `client.jar` |
| File type | `jar` |
| First seen | `2026-12-11 13:56:48` |
| Reporter | `LoneNco` |
| Tags | `hypixel, jar, manticore, minecraft, rat, sblock-arbitrum, signed, skyblock, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4ce4a6283e682bee975d157cc3ea6968` |
| SHA-1 | `c8c5954d9a7ba8998b3510b08f57849751e71cb9` |
| SHA-256 | `3e8b6f750dcff9b9018a5b289687a2eb64431ed870d17fc8146dcd3820393177` |
| SHA3-384 | `fb1b706c89f057417f8370d09b7f035af27ddacd67feec7f1fd7fc16b3c56ac0aef12d6155db6fec42fb120e1e03be36` |
| TLSH | `T186762229AD9EE835D6F7B0364074C442E10CAD8DF68AEA0709F20759CD25F612B47BDE` |
| SSDEEP | `196608:rYL40xgHdYH9vRCvFYm4O0ZmkWEbklwYkNBE4Xzha39Ii:hd9YHVRCvFYmgZmDKSkA4O+i` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_021_3e8b6f75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e8b6f750dcff9b9018a5b289687a2eb64431ed870d17fc8146dcd3820393177"
    family = "unknown"
    file_name = "client.jar"
    file_type = "jar"
    first_seen = "2026-12-11 13:56:48"
  condition:
    hash.sha256(0, filesize) == "3e8b6f750dcff9b9018a5b289687a2eb64431ed870d17fc8146dcd3820393177"
}
```

### Sample 22: `253c2a4128c68dd3`

| Field | Value |
|---|---|
| SHA-256 | `253c2a4128c68dd39d916838a66c7fb07500af01ccd42e15a030c690311f671a` |
| Family label | `unknown` |
| File name | `ExternalDupeV1.2.9.exe` |
| File type | `exe` |
| First seen | `2026-12-11 13:56:31` |
| Reporter | `LoneNco` |
| Tags | `donutsmp, exe, minecraft, nyx, pyinstaller, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `edd91092c7e1a4a522a614e98097fe33` |
| SHA-1 | `a415c17afb55b6a6fa4057a8029f41c8161ca7f3` |
| SHA-256 | `253c2a4128c68dd39d916838a66c7fb07500af01ccd42e15a030c690311f671a` |
| SHA3-384 | `f8f1aa040d83367e3744bad2e029b3d051e4aab02038c4dad5d8323ca66a184dfda68608cd5dc0914a830cb78a958cd7` |
| IMPHASH | `e3e80a143805ea18936c8f612e25d363` |
| TLSH | `T1172733A4E2649DEBF1E3843CD63568825395FDA71BF1C1EF067488A07E137E99438722` |
| SSDEEP | `393216:CnVI4FfMaV/d4pF+ue7x+oVM0pgu9W+tHjdO15WXTQvKCgGhRRtA:SI4Gw/2pFU+eM+f9W+NjIyTQSRGhRRtA` |
| ICON-DHASH | `c6c2ccc4f4e0e0f8` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_022_253c2a41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "253c2a4128c68dd39d916838a66c7fb07500af01ccd42e15a030c690311f671a"
    family = "unknown"
    file_name = "ExternalDupeV1.2.9.exe"
    file_type = "exe"
    first_seen = "2026-12-11 13:56:31"
  condition:
    hash.sha256(0, filesize) == "253c2a4128c68dd39d916838a66c7fb07500af01ccd42e15a030c690311f671a"
}
```

### Sample 23: `3199bfd20ab37f48`

| Field | Value |
|---|---|
| SHA-256 | `3199bfd20ab37f48cc6ff4bafd2b4d39bdcbe52ad5d372b104e467c51c2197a0` |
| Family label | `unknown` |
| File name | `PolarFabricLauncher.jar` |
| File type | `jar` |
| First seen | `2026-12-11 13:56:20` |
| Reporter | `LoneNco` |
| Tags | `hypixel, jar, loader, minecraft, polar, skyblock` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f83c4e4940dccd37e3fd9f5ed7b81ca4` |
| SHA-1 | `90bfeaa223f7ee5a34df4a21ea23eeb68a819127` |
| SHA-256 | `3199bfd20ab37f48cc6ff4bafd2b4d39bdcbe52ad5d372b104e467c51c2197a0` |
| SHA3-384 | `4a0bc2039dd8af13862bf4a529a87c7443d471cdbf16f6829786775ef6ef3987cfa013d018ad4e8d57b1711de65831d3` |
| TLSH | `T17AF423932DAEAB31C797B67A0D43CD239C0D1D3C2DC2E03B09378759BA2E95406D589A` |
| SSDEEP | `12288:RRCZwLn4JtPDqQM80vmKuz2/Tvc+hQTG8p9ZgRBWb8APsyIrsvjQQtmb8WFNYawE:RRCZwTUut8yuaWThpXa4xSsvkQtZWzME` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_023_3199bfd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3199bfd20ab37f48cc6ff4bafd2b4d39bdcbe52ad5d372b104e467c51c2197a0"
    family = "unknown"
    file_name = "PolarFabricLauncher.jar"
    file_type = "jar"
    first_seen = "2026-12-11 13:56:20"
  condition:
    hash.sha256(0, filesize) == "3199bfd20ab37f48cc6ff4bafd2b4d39bdcbe52ad5d372b104e467c51c2197a0"
}
```

### Sample 24: `b9d53938d3815f9e`

| Field | Value |
|---|---|
| SHA-256 | `b9d53938d3815f9e57f133efb79bdb159028dcce05a1c21d13681a746be575c1` |
| Family label | `SilentNet` |
| File name | `Paradox-1.3.0.jar` |
| File type | `jar` |
| First seen | `2026-12-11 13:55:38` |
| Reporter | `LoneNco` |
| Tags | `jar, minecraft, paradox-client, silentnet, stealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c8a9cf1f2bbabf5636625b9dc15900ae` |
| SHA-1 | `9cde2de3bc34624211e47353ad19754d88bd1cd1` |
| SHA-256 | `b9d53938d3815f9e57f133efb79bdb159028dcce05a1c21d13681a746be575c1` |
| SHA3-384 | `8d1713559ee9d573fc605a942ac0473ff788e54b9c8be87151a027f551dbc3f239ed4fc30a4275c11d9792da1187e2b1` |
| TLSH | `T1726533BB7435682FE489E3F70BE59C14A1B95792491DCC9F20090D6B25CA331EEA383D` |
| SSDEEP | `24576:qzg3Ne/leljsx9AAGvLCF/dh+Y7PZZiGBtuDS544awQB/IBkZsBUnzRhJUYaRonj:Wg34/lSlCNdh1tZiGeo44P0IBkZsB2vL` |

#### Technical Assessment

- The sample is tracked as `SilentNet` by MalwareBazaar metadata.
- The observed artifact type is `jar`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SilentNet_024_b9d53938
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9d53938d3815f9e57f133efb79bdb159028dcce05a1c21d13681a746be575c1"
    family = "SilentNet"
    file_name = "Paradox-1.3.0.jar"
    file_type = "jar"
    first_seen = "2026-12-11 13:55:38"
  condition:
    hash.sha256(0, filesize) == "b9d53938d3815f9e57f133efb79bdb159028dcce05a1c21d13681a746be575c1"
}
```

### Sample 25: `34362d40e89c2b8b`

| Field | Value |
|---|---|
| SHA-256 | `34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3` |
| Family label | `unknown` |
| File name | `34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3` |
| File type | `sh` |
| First seen | `2026-12-11 13:55:15` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b01ea7b721583a2803d8f931c28a39f9` |
| SHA-1 | `c3c528b85c5b0e2054a6141dd35586f21d511b00` |
| SHA-256 | `34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3` |
| SHA3-384 | `cea33fa27c62a2490cd14ff6237348594b47c69e154f63bf7499563705c8118cd275291feae62d9b673f8fb6459a6a32` |
| TLSH | `T12541CBF7FD744D327289543CEA8A659999834A375C327C81E0C76C707A3C15AB218F3A` |
| SSDEEP | `48:ks4e941+4wvOzvEBPBXZ8JXBCBFZyJXS2pgQwwGOBcnAE7PDNRygui7cz:ks4rIEJxCgJiglG9nrThAz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_025_34362d40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3"
    family = "unknown"
    file_name = "34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3"
    file_type = "sh"
    first_seen = "2026-12-11 13:55:15"
  condition:
    hash.sha256(0, filesize) == "34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3"
}
```

### Sample 26: `75252fa76f6fa365`

| Field | Value |
|---|---|
| SHA-256 | `75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984` |
| Family label | `unknown` |
| File name | `75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984` |
| File type | `elf` |
| First seen | `2026-12-11 13:54:19` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d614fd353c65b60c13781c2de03973a4` |
| SHA-1 | `728e7636a051ba672b1df0a8d1eeda94c90370d3` |
| SHA-256 | `75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984` |
| SHA3-384 | `c96726164b9bc388a1e15fdda7960c6387c8db82a80d0ccd6a1b43ae11e074ed3a2a8f30433feb9c3f5c2db1035c2c70` |
| TLSH | `T14E930246BF25DE0ACF100CA326DE9E9E8C687A5B468FB4B56DD5948F17D00C97853309` |
| SSDEEP | `1536:pxpJNlEYvXndUt/afLuZmVelu9eoCtcCCzNbC4RWC0CQFW3RLlNCzgbb:phNlHuBafLeBtfCzpta8xlBf` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_026_75252fa7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984"
    family = "unknown"
    file_name = "75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984"
    file_type = "elf"
    first_seen = "2026-12-11 13:54:19"
  condition:
    hash.sha256(0, filesize) == "75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984"
}
```

### Sample 27: `e65c997b43753243`

| Field | Value |
|---|---|
| SHA-256 | `e65c997b437532439f32fe45ff5933d49fe5c1298f7ce241c778484ad3529890` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:42:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1e2b56fe0a2ec6be6773833946a3d49` |
| SHA-1 | `3f8e3c258689fbca39d64c6acbe94fe82723a38e` |
| SHA-256 | `e65c997b437532439f32fe45ff5933d49fe5c1298f7ce241c778484ad3529890` |
| SHA3-384 | `e9082e2ddaa854a4d20dd9223ac555d0c33418eae92a8ec2b0af42355119dcf3a1b24ce381be0371f3e37c5ef62d2083` |
| TLSH | `T124556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSv:SDjxB4m5n8XlaPWi+d+a4TjxQP4l` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_027_e65c997b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e65c997b437532439f32fe45ff5933d49fe5c1298f7ce241c778484ad3529890"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:42:13"
  condition:
    hash.sha256(0, filesize) == "e65c997b437532439f32fe45ff5933d49fe5c1298f7ce241c778484ad3529890"
}
```

### Sample 28: `63604472937a5277`

| Field | Value |
|---|---|
| SHA-256 | `63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a` |
| Family label | `Mirai` |
| File name | `nabm68k` |
| File type | `elf` |
| First seen | `2026-12-11 13:42:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `83fd18f0d3763b58c7fe7d676db59adb` |
| SHA-1 | `358cbf48b969e1a56dd89a4be2488961c009861a` |
| SHA-256 | `63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a` |
| SHA3-384 | `e26d800543dd47b0847905746822a8f5ae3d9abc439ddb755a0de1c27845414cad4165222318515b741c6a8d620998e6` |
| TLSH | `T1B5B36BE2F501CD7EFC0EE73B80434609B670E3A15AC21E7663677967A9761E40873E86` |
| SSDEEP | `3072:ukomQpElhIf3adyYiWScJudUdwcpFCn81ZNQfQlv:u3mHIf3aMYiUuu5pFCn83NLlv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_028_63604472
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-11 13:42:10"
  condition:
    hash.sha256(0, filesize) == "63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a"
}
```

### Sample 29: `f40dab15ce6b76c6`

| Field | Value |
|---|---|
| SHA-256 | `f40dab15ce6b76c66ecd3fcaafd4ebe00b68f389b188060cdc973e9364fc1e63` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:37:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f22aa6870cdb50072e515c4ae6b55721` |
| SHA-1 | `ac780c343e0a99af8314b76ea09baabe75f1dbc7` |
| SHA-256 | `f40dab15ce6b76c66ecd3fcaafd4ebe00b68f389b188060cdc973e9364fc1e63` |
| SHA3-384 | `6601f7af372af6d770bc43236f910d5b9837ac4cb1d38f5275e7efecb916154bb8803ac128bf96cd061d36f4dfc5a893` |
| TLSH | `T193556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSf:SDjxB4m5n8XlaPWi+d+a4TjxQP4d` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_029_f40dab15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f40dab15ce6b76c66ecd3fcaafd4ebe00b68f389b188060cdc973e9364fc1e63"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:37:12"
  condition:
    hash.sha256(0, filesize) == "f40dab15ce6b76c66ecd3fcaafd4ebe00b68f389b188060cdc973e9364fc1e63"
}
```

### Sample 30: `1e28f94bcb399084`

| Field | Value |
|---|---|
| SHA-256 | `1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0` |
| Family label | `unknown` |
| File name | `1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0` |
| File type | `sh` |
| First seen | `2026-12-11 13:36:15` |
| Reporter | `chka` |
| Tags | `honeypot, sh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `52510fe99faf0f02fa6487732ba5032c` |
| SHA-1 | `a087a1e4dff2bf28e429aab44f233a8b29eaa20c` |
| SHA-256 | `1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0` |
| SHA3-384 | `e6b81850e97a6de6acfdeff6b3691a8f74117080f2091680ae538cac7c99d25deffcd76dda86f0cd38a91d67ba54d201` |
| TLSH | `T139318AF3F974D931399D4879B6A8152428D35E3F95983511A4C7EC3AC19C88CE25CB3A` |
| SSDEEP | `48:5dCLx0v+ypFfJDAOv3aYxAlV3ikEK9Ax0:5dCuTDtP5kF9Ax0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_030_1e28f94b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0"
    family = "unknown"
    file_name = "1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0"
    file_type = "sh"
    first_seen = "2026-12-11 13:36:15"
  condition:
    hash.sha256(0, filesize) == "1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0"
}
```

### Sample 31: `0786895da202ae8a`

| Field | Value |
|---|---|
| SHA-256 | `0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9` |
| Family label | `Mirai` |
| File name | `0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9` |
| File type | `elf` |
| First seen | `2026-12-11 13:33:16` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea562ad5907f193190964b2e47daf1e4` |
| SHA-1 | `ee4164cad10e9e15a8b7020f311f44791cbde779` |
| SHA-256 | `0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9` |
| SHA3-384 | `b3b1ef7a89932f8460b25cd3302ac737185588945f2b41f767378b954be17770abe7efb3b3fecfb5e9f6d9077caaec9c` |
| TLSH | `T190D47C9CFE4E3C42D2C7E33CDB8547A1612B75E4D72782B27A41121DE8D6EE8CBA1611` |
| SSDEEP | `12288:/KaHzuNt57PKPqQM1HpFrLoY69tjUWPs5rlJI:/JHa78M1HpBsYdP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_031_0786895d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9"
    family = "Mirai"
    file_name = "0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9"
    file_type = "elf"
    first_seen = "2026-12-11 13:33:16"
  condition:
    hash.sha256(0, filesize) == "0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9"
}
```

### Sample 32: `285b7e987b7e3557`

| Field | Value |
|---|---|
| SHA-256 | `285b7e987b7e3557b8f8771d2f8d9881a889892626b378868920e9e3fd204265` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:27:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7f156c667bb71d550008afd45357b3df` |
| SHA-1 | `a7e240038c4c365e3173c82d3fdb7e037ae3137f` |
| SHA-256 | `285b7e987b7e3557b8f8771d2f8d9881a889892626b378868920e9e3fd204265` |
| SHA3-384 | `345fe0291f5297c10af8ad429bd2529c35a3dbef1b36ab4839e371338adf052b9ff86b5e4b13e432e784ef2e2efaf1c0` |
| TLSH | `T163556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSv:SDjxB4m5n8XlaPWi+d+a4TjxQP4B` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_032_285b7e98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "285b7e987b7e3557b8f8771d2f8d9881a889892626b378868920e9e3fd204265"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:27:12"
  condition:
    hash.sha256(0, filesize) == "285b7e987b7e3557b8f8771d2f8d9881a889892626b378868920e9e3fd204265"
}
```

### Sample 33: `450f0494b3d5d99b`

| Field | Value |
|---|---|
| SHA-256 | `450f0494b3d5d99bdcb1bfdaa7ca8c2ef7df54207fb31b480e370e8209f01f98` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:26:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `3f22227bf5e7c1e58392845d4370cb64` |
| SHA-1 | `0cdb76e3605be11c3645a60ee308f6518db80a34` |
| SHA-256 | `450f0494b3d5d99bdcb1bfdaa7ca8c2ef7df54207fb31b480e370e8209f01f98` |
| SHA3-384 | `0b652124ead5aa10b7ef26eb5b204cd1c36314bbbe6a63905cf86267d93050dd346417008bed7f4031540da49fe9da57` |
| TLSH | `T13C556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSr:SDjxB4m5n8XlaPWi+d+a4TjxQP4B` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_033_450f0494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "450f0494b3d5d99bdcb1bfdaa7ca8c2ef7df54207fb31b480e370e8209f01f98"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:26:11"
  condition:
    hash.sha256(0, filesize) == "450f0494b3d5d99bdcb1bfdaa7ca8c2ef7df54207fb31b480e370e8209f01f98"
}
```

### Sample 34: `d3e86ec459fe4a25`

| Field | Value |
|---|---|
| SHA-256 | `d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7` |
| Family label | `Mirai` |
| File name | `d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7` |
| File type | `elf` |
| First seen | `2026-12-11 13:25:23` |
| Reporter | `Threatlantern` |
| Tags | `cowrie, elf, honeypot, Mirai, ssh` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `397a6269a3456de20430fa95a439d9a7` |
| SHA-1 | `5d4d63daac83bac9794b94ff853dc8d4bee9cedb` |
| SHA-256 | `d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7` |
| SHA3-384 | `99b8a3ab865eff30e117d37ff6396b7467908ee509302a95835bbe3de9977142abe3e6399aa0b99ca93d744db099d351` |
| TLSH | `T1F0342A8AFC81AF65D5D422BBFE2E428A331317B8D2EB71129D145F2476CA94F0F3A541` |
| SSDEEP | `6144:T2s/gAWuboqsJ9xcJxspJBqQgTuaJZRhVabE5wKSDP99zBa77oNsKqqfPqO:T2s/bW+UmJqBxAuaPRhVabEDSDP99zBl` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_034_d3e86ec4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7"
    family = "Mirai"
    file_name = "d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7"
    file_type = "elf"
    first_seen = "2026-12-11 13:25:23"
  condition:
    hash.sha256(0, filesize) == "d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7"
}
```

### Sample 35: `cb8a820ec21249c5`

| Field | Value |
|---|---|
| SHA-256 | `cb8a820ec21249c5fe1d13e245a2366a7552c1e0030501932697b681b14e6145` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:24:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c245ce16fe99d2b8c8619d8a8e49f1be` |
| SHA-1 | `3c10d9a4e25ae20fae34db81b8035bb57cd94301` |
| SHA-256 | `cb8a820ec21249c5fe1d13e245a2366a7552c1e0030501932697b681b14e6145` |
| SHA3-384 | `36eb5011920d6c1a92d43a990acf5fd1090e95d612bef145461968c132f5caf1c16348a98af32c2d88181705db791c36` |
| TLSH | `T1F7556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSN:SDjxB4m5n8XlaPWi+d+a4TjxQP4X` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_035_cb8a820e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb8a820ec21249c5fe1d13e245a2366a7552c1e0030501932697b681b14e6145"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:24:11"
  condition:
    hash.sha256(0, filesize) == "cb8a820ec21249c5fe1d13e245a2366a7552c1e0030501932697b681b14e6145"
}
```

### Sample 36: `67cdbe9aa4b8a74c`

| Field | Value |
|---|---|
| SHA-256 | `67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c` |
| Family label | `unknown` |
| File name | `67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c.bin` |
| File type | `sh` |
| First seen | `2026-12-11 13:23:42` |
| Reporter | `IDON` |
| Tags | `sh, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `46aa2184ef24c145b1d0f60d5c13cfb6` |
| SHA-1 | `30bb75b13a8c7dd5959d61ac80c31a1522cdf3aa` |
| SHA-256 | `67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c` |
| SHA3-384 | `f90aaa3efa957c920d173d71a77d562f72b963bbbe7bca86a013f6c61c6095c11d8ff5071b1621921d4c2c063b0e2009` |
| TLSH | `T1AF31BBE3F9744D36B188583CAA89615699838A3B9C717C41E0C36C703E3D259B21CF76` |
| SSDEEP | `48:ks4e941+PvOzvEBp+FZyJXqpgQwwGOBcnAE7PDNRygui7cz:ks4rklJMlG9nrThAz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_036_67cdbe9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c"
    family = "unknown"
    file_name = "67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c.bin"
    file_type = "sh"
    first_seen = "2026-12-11 13:23:42"
  condition:
    hash.sha256(0, filesize) == "67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c"
}
```

### Sample 37: `198e15782e267904`

| Field | Value |
|---|---|
| SHA-256 | `198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7` |
| Family label | `unknown` |
| File name | `198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7.bin` |
| File type | `sh` |
| First seen | `2026-12-11 13:23:35` |
| Reporter | `IDON` |
| Tags | `sh, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddac401da2f9500791f2994b56dd0570` |
| SHA-1 | `600383a4938a9e96be975d05f19c1736e875646f` |
| SHA-256 | `198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7` |
| SHA3-384 | `13861e88879745f2b2c9812d8dbe85f1c3b2fca8ddefcac2b1de1b0886ac1b6adc52e5f6c5d5a5fb18efe892251f9c03` |
| TLSH | `T14C31DCE3F9744D32B189983CBA8961569A838B3B9C316C41E0C76C703E3D25AB21DF35` |
| SSDEEP | `48:ks4e941+PvOzvEBp+FZyJXCGOBcnAE7PDNRygui7cz:ks4rklJyG9nrThAz` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `sh`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_037_198e1578
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7"
    family = "unknown"
    file_name = "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7.bin"
    file_type = "sh"
    first_seen = "2026-12-11 13:23:35"
  condition:
    hash.sha256(0, filesize) == "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7"
}
```

### Sample 38: `a6678c9b8b0cecd4`

| Field | Value |
|---|---|
| SHA-256 | `a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8` |
| Family label | `unknown` |
| File name | `a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8.bin` |
| File type | `elf` |
| First seen | `2026-12-11 13:23:20` |
| Reporter | `IDON` |
| Tags | `elf, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b43ad0f452906b86285df6759cde9cfe` |
| SHA-1 | `10ec92a7b384018ae4c8740370043d1517f16c2c` |
| SHA-256 | `a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8` |
| SHA3-384 | `18eb32264f3250d3be9b39d7ada3c67bce8d98bb4a04c241037118d9fc288813db3a8ebad59e2f1ae19956b583709811` |
| TLSH | `T1B2757D17F67184BCD8E9CC74835FA07BE624B8458321765B2BD49B102F29FA09F1D7A2` |
| SSDEEP | `24576:MSsh4+CDgNGZmf22CkONbYKC+i7VSYxAvT7QoZoYn7:ah4+CDgNY527mbYKHicYKvT7QoZB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_038_a6678c9b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8"
    family = "unknown"
    file_name = "a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8.bin"
    file_type = "elf"
    first_seen = "2026-12-11 13:23:20"
  condition:
    hash.sha256(0, filesize) == "a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8"
}
```

### Sample 39: `947550f1e77b4216`

| Field | Value |
|---|---|
| SHA-256 | `947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7` |
| Family label | `unknown` |
| File name | `947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7.bin` |
| File type | `elf` |
| First seen | `2026-12-11 13:23:12` |
| Reporter | `IDON` |
| Tags | `elf, SSH` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a161851a5a53323dbc94c92fb7a483d0` |
| SHA-1 | `d2da63440991e36e452205f6d4f0b23c172b33b1` |
| SHA-256 | `947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7` |
| SHA3-384 | `92df8d82763376724121d7decb7d4a12a23897ac42c08cbb9ba69cb3078ca8ab2fd04099ec4314e05ac0fbe67b47ae32` |
| TLSH | `T12C655A5BB9039A92C4C422B9F97D8688334363BCD3DA3106E914CB3879DF85E4D39B95` |
| SSDEEP | `24576:X+DHB/bcXVEfh9yj2TVESpg4NAYnMovhhsQbgeKee0Vb+a4TFw:X6HB/wUhK2vpxTZPwp01p` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_039_947550f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7"
    family = "unknown"
    file_name = "947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7.bin"
    file_type = "elf"
    first_seen = "2026-12-11 13:23:12"
  condition:
    hash.sha256(0, filesize) == "947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7"
}
```

### Sample 40: `285abe6af317eff0`

| Field | Value |
|---|---|
| SHA-256 | `285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c` |
| Family label | `Mirai` |
| File name | `splarm7` |
| File type | `elf` |
| First seen | `2026-12-11 13:19:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `198bc6a8e96599476b588ecc10f5f177` |
| SHA-1 | `41d240bccab67f4723c60f1824949e4c3a2e901e` |
| SHA-256 | `285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c` |
| SHA3-384 | `bbc69637d7b04d864989d6a5f6aae450151df5314300c63e75b2cf9201e2c6c7dff61fdbaac8438a49020b215827dd4b` |
| TLSH | `T12AD3395AFD819F11D5D521BAFE5E528933231BBCE3EA71129D246B2023CB91B0F3B941` |
| TELFHASH | `t15a41f0368fb00dbc67f8c915c19ee42a9af931e907113c93860da70bda83992701cc1b` |
| SSDEEP | `3072:rX2mU3ehCG4Uyws+WcK6z08Z6wboJa9W8sVCUvVrUm8x37Zb:rXtUOhb4UywpWd6gQUJaE8sVC2Vrw3Fb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_040_285abe6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-11 13:19:14"
  condition:
    hash.sha256(0, filesize) == "285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c"
}
```

### Sample 41: `b3a3b4e70d3e94bd`

| Field | Value |
|---|---|
| SHA-256 | `b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058` |
| Family label | `Mirai` |
| File name | `b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058` |
| File type | `elf` |
| First seen | `2026-12-11 13:18:16` |
| Reporter | `chka` |
| Tags | `arm, elf, honeypot, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `82786669461d5f16e59f7c0bed400217` |
| SHA-1 | `628c1c5b8e793c605a3e5a4c946fc7716eb465cc` |
| SHA-256 | `b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058` |
| SHA3-384 | `1241710ebceeb577f26ae09fa4ce8b1e0d4f95ef179bfec8c560f3b5b59ce0ef2c2dbe8ea78fb6351be7931bdf7a037a` |
| TLSH | `T119042A45EA408B13C0D627BAF6DF42453333AB5497EB73069528AFB43F8679E4E13606` |
| TELFHASH | `t107311171667851269aa1dc64d9ed97b2252ac7172340ff36df26c0cc281a44af62ac0f` |
| SSDEEP | `3072:/oudaXwrYZsnDycta2S+CRHi18LxKzVH3835owM/R6AI2ituC:fd8ZsDNta2S+CRHiKgVH3wewM/RotuC` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_041_b3a3b4e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058"
    family = "Mirai"
    file_name = "b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058"
    file_type = "elf"
    first_seen = "2026-12-11 13:18:16"
  condition:
    hash.sha256(0, filesize) == "b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058"
}
```

### Sample 42: `9b19baba7f611b72`

| Field | Value |
|---|---|
| SHA-256 | `9b19baba7f611b72525d1b4b504a895495bf67f02c2475dba047413a21aec00c` |
| Family label | `Mirai` |
| File name | `splarm5` |
| File type | `elf` |
| First seen | `2026-12-11 13:16:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c636b25a16738995a86fb86bc43e3691` |
| SHA-1 | `5872116f0fe60ecf4f4bc60c900a96cd34b929a0` |
| SHA-256 | `9b19baba7f611b72525d1b4b504a895495bf67f02c2475dba047413a21aec00c` |
| SHA3-384 | `70fcf9454594519c263556f226082997993da3acaf942d33e1eea28a6ac464c0732797232aac215d397118e5380ae5a9` |
| TLSH | `T151B32A45BD919A12CAC56577FB1F838C372717B8D2EA32079D296F20338B8670E3B585` |
| TELFHASH | `t1aad01224db058fdc5b07150550ca1707739cf596452e98fe46e45d1910558667c23706` |
| SSDEEP | `3072:m2pvcsHtnTi0CggC9pHtwYaiZW792YJR:m2pEsNe0bDr3aiZ42CR` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_042_9b19baba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b19baba7f611b72525d1b4b504a895495bf67f02c2475dba047413a21aec00c"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:16:11"
  condition:
    hash.sha256(0, filesize) == "9b19baba7f611b72525d1b4b504a895495bf67f02c2475dba047413a21aec00c"
}
```

### Sample 43: `cdacaac796373991`

| Field | Value |
|---|---|
| SHA-256 | `cdacaac796373991bd315cc5cb39440429fa5700cf2b3849f5d2d68d8dfb701e` |
| Family label | `Mirai` |
| File name | `arm5` |
| File type | `elf` |
| First seen | `2026-12-11 13:15:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Gafgyt, Mirai` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ce838697cff2f7f851dca84b0c44e5dd` |
| SHA-1 | `f3b837b87a82c1c39664236207881c3056de0257` |
| SHA-256 | `cdacaac796373991bd315cc5cb39440429fa5700cf2b3849f5d2d68d8dfb701e` |
| SHA3-384 | `da048f4ae3a90b9888a8f21cb2451b748c4edfb403ed344ec517d9b5a1ce156331462287f95487362d50d700e2c785fb` |
| TLSH | `T151153B55F8809F62C6D1257AFB5F82A8331347B5C3EB720699198B343BD782F4B3A641` |
| TELFHASH | `t121f0c0ae497c3e09561778746edc51f2a40b8477df3f0f229a228711311e1e2ca494bb` |
| SSDEEP | `24576:r/y+JFdi6dePdM1Qhbq3fuNP7yh4W3B0:r6dMxmh7yh4j` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_043_cdacaac7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdacaac796373991bd315cc5cb39440429fa5700cf2b3849f5d2d68d8dfb701e"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:15:12"
  condition:
    hash.sha256(0, filesize) == "cdacaac796373991bd315cc5cb39440429fa5700cf2b3849f5d2d68d8dfb701e"
}
```

### Sample 44: `b0763d2b27b61093`

| Field | Value |
|---|---|
| SHA-256 | `b0763d2b27b6109311f726dcdd01dfcd8f79037828fda6769cccfbd5fbb9db28` |
| Family label | `Mirai` |
| File name | `splmpsl` |
| File type | `elf` |
| First seen | `2026-12-11 13:14:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5e214f9a4340457ceca0b9c349d05921` |
| SHA-1 | `3eaccb24c77f34e97a1fc9e67880a2fb3c58d115` |
| SHA-256 | `b0763d2b27b6109311f726dcdd01dfcd8f79037828fda6769cccfbd5fbb9db28` |
| SHA3-384 | `d8b1b871df3da58a20f6854baadb24751e46615be695b7862ae42104d60181fbcf7487cf2f6d326b57724181b16ea798` |
| TLSH | `T150E31909BF610FFBD86FDD3746A80B0635CC555312E83B7A3674C928F64A64B49E3864` |
| SSDEEP | `3072:o1RjjOUmpeo1PtvmLTqLcRV/RVvRJp4kQ:rU8HVmJVTvTp7Q` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_044_b0763d2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0763d2b27b6109311f726dcdd01dfcd8f79037828fda6769cccfbd5fbb9db28"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 13:14:10"
  condition:
    hash.sha256(0, filesize) == "b0763d2b27b6109311f726dcdd01dfcd8f79037828fda6769cccfbd5fbb9db28"
}
```

### Sample 45: `8c96f03c5654f427`

| Field | Value |
|---|---|
| SHA-256 | `8c96f03c5654f42728c62d25e52fb449b661d2a18bee0974f93496864bfd0752` |
| Family label | `Mirai` |
| File name | `zerarm` |
| File type | `elf` |
| First seen | `2026-12-11 13:12:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `77cd6a85e0bc88dd77065b337a6cc8b6` |
| SHA-1 | `811c37aa8f260e4a0db888dd4419f0d1aa36e601` |
| SHA-256 | `8c96f03c5654f42728c62d25e52fb449b661d2a18bee0974f93496864bfd0752` |
| SHA3-384 | `9b12e3dcf48259ff690a2828378cf721b40ba2554158e8ecd66e720aab2483518d61182ab6d73e8ffef4196ac0eb4765` |
| TLSH | `T186B33989BD519A13C6C525B7FB1F828C3B2713B8D2EA32079D256F21738B8270E7B545` |
| TELFHASH | `t1dfd0803ddfa44bfc07a5160694de6e1177fdf44c486134fb41e87e09c471936a111756` |
| SSDEEP | `3072:1U2jqxogIMtA5kP2DHfpb9YjiZfr6iRUW8:1U2I+w/yF+GZftRl8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_045_8c96f03c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c96f03c5654f42728c62d25e52fb449b661d2a18bee0974f93496864bfd0752"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-11 13:12:17"
  condition:
    hash.sha256(0, filesize) == "8c96f03c5654f42728c62d25e52fb449b661d2a18bee0974f93496864bfd0752"
}
```

### Sample 46: `e06241a16aeac5a2`

| Field | Value |
|---|---|
| SHA-256 | `e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab` |
| Family label | `Mirai` |
| File name | `nabmips` |
| File type | `elf` |
| First seen | `2026-12-11 13:12:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `af7e63a9d0703f427c0eb7ad346770cf` |
| SHA-1 | `1f064e39451dc1a5f0654d3f729db9f4497ea2b7` |
| SHA-256 | `e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab` |
| SHA3-384 | `3551635eb49a7f544527fa2d21a1926b7fc924ae4a3225090060445675297df28cf3a4021d7ae1e8502746ccab2136f9` |
| TLSH | `T193E3EA5E7E218F6DF369C73047B38F21A75823E626E1D645E2ACD5001E2034D685FFA9` |
| TELFHASH | `t1b521ac1c497823f097351cae5aedff36e59031df4a222d3b8e10e8adaa6dd425e00c1c` |
| SSDEEP | `1536:e3iSpiSBJSomyrTyfuoTP8tk6oBc0kN8QRlrAQK9klk4xVSrTzG6yo0EcWeqeo4C:eSsvoTVW0yFrikvSrHIo4AWCuo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_046_e06241a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-11 13:12:14"
  condition:
    hash.sha256(0, filesize) == "e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab"
}
```

### Sample 47: `920284c06787c358`

| Field | Value |
|---|---|
| SHA-256 | `920284c06787c3584fdd1826f3a603ee79d9718e70a8eb14d4cee4d8c5062c93` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:11:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `22da3ece4aa156149ec89b571a6d88f5` |
| SHA-1 | `cba2f1c9c32bdcdfa711df4a513bd43de9e5c98d` |
| SHA-256 | `920284c06787c3584fdd1826f3a603ee79d9718e70a8eb14d4cee4d8c5062c93` |
| SHA3-384 | `ed3550787368812c6a2224cb845ed589bb43c60519142d5fe53f61ccbf110e8ad60a2888cca46cd28077dadf7ca54f07` |
| TLSH | `T13D556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSR:SDjxB4m5n8XlaPWi+d+a4TjxQP4T` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_047_920284c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "920284c06787c3584fdd1826f3a603ee79d9718e70a8eb14d4cee4d8c5062c93"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:11:15"
  condition:
    hash.sha256(0, filesize) == "920284c06787c3584fdd1826f3a603ee79d9718e70a8eb14d4cee4d8c5062c93"
}
```

### Sample 48: `aacf96f73c16e67f`

| Field | Value |
|---|---|
| SHA-256 | `aacf96f73c16e67f816c045760bf60fb929ceae6307d97daeb7d121834f7d27e` |
| Family label | `Mirai` |
| File name | `nabarm` |
| File type | `elf` |
| First seen | `2026-12-11 13:11:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `828dc3c3c50e1cf87c53cd416ff385d0` |
| SHA-1 | `88a5dc1cc5e3b03fe3956db26d105632ca9018da` |
| SHA-256 | `aacf96f73c16e67f816c045760bf60fb929ceae6307d97daeb7d121834f7d27e` |
| SHA3-384 | `9a35a88a5539b39628e2f10247d850d44b6516a3efaec902b253f1b7ef978251295fdc42bc43ffe66885c0340d88958f` |
| TLSH | `T10FB33A55BD419A12CAC565B7FB1F428C372717B8D3EA32079D256F21338B86B0E3B681` |
| SSDEEP | `3072:xLnsAid7mv2+DMXL8C9pHV/Y5sP7zmdIJP:xLnPyav2zbPLQ5sP2daP` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_048_aacf96f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aacf96f73c16e67f816c045760bf60fb929ceae6307d97daeb7d121834f7d27e"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-11 13:11:13"
  condition:
    hash.sha256(0, filesize) == "aacf96f73c16e67f816c045760bf60fb929ceae6307d97daeb7d121834f7d27e"
}
```

### Sample 49: `dbb9ad349151db53`

| Field | Value |
|---|---|
| SHA-256 | `dbb9ad349151db537fc08ad5464f35d380f35b8925d27bb64d3cba6cbe64f317` |
| Family label | `Mirai` |
| File name | `jklmpsl` |
| File type | `elf` |
| First seen | `2026-12-11 13:10:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ff7c9dbce31c7341358c7f0f6c354b72` |
| SHA-1 | `ea21c26dd5ce519cd9f325bde73ccb3d7adbbcaa` |
| SHA-256 | `dbb9ad349151db537fc08ad5464f35d380f35b8925d27bb64d3cba6cbe64f317` |
| SHA3-384 | `7c75d15abfcd3c6cd2d385884fc80f59333a193a60ec66088b38f05f6111641e7787882e8c48ed10345a811685a2610d` |
| TLSH | `T19DE31809BF614FFBD86FDD3746A90B0639CC554322E83B763674C928F64A64B09E3864` |
| SSDEEP | `3072:U757DVY2CakENOoPtHXCZcRVBa71CH2bkQi:F9anNZ5nVI1u2AQi` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_049_dbb9ad34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dbb9ad349151db537fc08ad5464f35d380f35b8925d27bb64d3cba6cbe64f317"
    family = "Mirai"
    file_name = "jklmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 13:10:15"
  condition:
    hash.sha256(0, filesize) == "dbb9ad349151db537fc08ad5464f35d380f35b8925d27bb64d3cba6cbe64f317"
}
```

### Sample 50: `a611f840d751e456`

| Field | Value |
|---|---|
| SHA-256 | `a611f840d751e456e063053c9c71c16f6ab886fe162bb53d254fb81c968a999e` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:09:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `606b357d88c55be194189302659904cc` |
| SHA-1 | `f0c2556f7a9930150eeefb56ae2ee4e9e04663b5` |
| SHA-256 | `a611f840d751e456e063053c9c71c16f6ab886fe162bb53d254fb81c968a999e` |
| SHA3-384 | `77cd865b7a85221573c1dc23c0510245beaf0ebbf0d38aee4123fb8b4beee6a9d0a3127c892ea15cd3b83dfc0c89526b` |
| TLSH | `T118556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSS:SDjxB4m5n8XlaPWi+d+a4TjxQP4c` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_050_a611f840
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a611f840d751e456e063053c9c71c16f6ab886fe162bb53d254fb81c968a999e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:09:17"
  condition:
    hash.sha256(0, filesize) == "a611f840d751e456e063053c9c71c16f6ab886fe162bb53d254fb81c968a999e"
}
```

### Sample 51: `cfc8ebd544e0eea5`

| Field | Value |
|---|---|
| SHA-256 | `cfc8ebd544e0eea57af506922373cab084e33c9bc9c74c513cd55cdf6afbd1de` |
| Family label | `Mirai` |
| File name | `splx86` |
| File type | `elf` |
| First seen | `2026-12-11 13:09:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `152c5603d859c1dce3d6119f633d1412` |
| SHA-1 | `ef27b941b93dbbf3bd3ac34b56fb7b9463744c0b` |
| SHA-256 | `cfc8ebd544e0eea57af506922373cab084e33c9bc9c74c513cd55cdf6afbd1de` |
| SHA3-384 | `728a68b79223dac4c9f8491dd098e5c0e13f50821999660f95f79973117ce0dc5001c1160ea13014642860b38fc98349` |
| TLSH | `T1C6A37CCAF283E4F5E81901712173F7369735E67E1110DD8BE7A4AE37ED22602961A36C` |
| TELFHASH | `t1764107ba6e760de8bbc06d07a60e5721ee296b3b25243ba305f3553432d6112127bc38` |
| SSDEEP | `1536:Nm20mAGowFactdpR3V59ZZjb2Le1p9gGDAdFgh//z8e2cAKGv4abqBDSJN5So:0frwXRNblp9RArQbTAKU4xBDgSo` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_051_cfc8ebd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfc8ebd544e0eea57af506922373cab084e33c9bc9c74c513cd55cdf6afbd1de"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-11 13:09:15"
  condition:
    hash.sha256(0, filesize) == "cfc8ebd544e0eea57af506922373cab084e33c9bc9c74c513cd55cdf6afbd1de"
}
```

### Sample 52: `58fdf599c7d31a31`

| Field | Value |
|---|---|
| SHA-256 | `58fdf599c7d31a318739a62455ec9d5e47d52004eb3b8254e6902edff116637e` |
| Family label | `Mirai` |
| File name | `jklppc` |
| File type | `elf` |
| First seen | `2026-12-11 13:09:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ab35be995828e0cf334e055b16f3864b` |
| SHA-1 | `c4f11eca652178c5abe5c493eb460137f45955a7` |
| SHA-256 | `58fdf599c7d31a318739a62455ec9d5e47d52004eb3b8254e6902edff116637e` |
| SHA3-384 | `d8a3e23d3202e50088e08ef2ea6deb8df518909c910e5c18f5dbfaabdb19956d654e5df946b54b48198962745daae29a` |
| TLSH | `T169B37D05B71C0943E1A75EF03A3F7BD1D7A99A9020F0E689395EBF4A9272E320545ECD` |
| SSDEEP | `3072:YeS7DALvKeUA5Y3LS9+HdeSeGBoxEh/Qj39:NQDYCA54Le+9eNGBo6d039` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_052_58fdf599
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58fdf599c7d31a318739a62455ec9d5e47d52004eb3b8254e6902edff116637e"
    family = "Mirai"
    file_name = "jklppc"
    file_type = "elf"
    first_seen = "2026-12-11 13:09:12"
  condition:
    hash.sha256(0, filesize) == "58fdf599c7d31a318739a62455ec9d5e47d52004eb3b8254e6902edff116637e"
}
```

### Sample 53: `72f4fb436f163773`

| Field | Value |
|---|---|
| SHA-256 | `72f4fb436f163773372984b15da8fe3a76cdcce9e948416886c911de8694106d` |
| Family label | `unknown` |
| File name | `DTEK_204.pdf` |
| File type | `pdf` |
| First seen | `2026-12-11 13:08:21` |
| Reporter | `smica83` |
| Tags | `pdf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d41b67b62d5a0acce686430bae87af23` |
| SHA-1 | `4643bde5bf817fb5158b7cf3ed192aafb80fe885` |
| SHA-256 | `72f4fb436f163773372984b15da8fe3a76cdcce9e948416886c911de8694106d` |
| SHA3-384 | `0a0dc074fbe3562cdbc29a7deb5ea4b081e2c6c1cc149c3f8bb93cd34600a9170cd69a2d11d2dc42990d34f9b67d0be7` |
| TLSH | `T1F7042304B0DCE04DA9991CC9D03ADDC1CCF185873E4564B2362DAAE4FF43DEB9661A7A` |
| SSDEEP | `3072:faV7GAncAIrWTjhb9F1SJOXMKY9Z7JqyLTMsEcfklsKzELtbt6EZyxrwXB:fa4AeKhdXxeGogskZAt6QISB` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `pdf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_053_72f4fb43
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72f4fb436f163773372984b15da8fe3a76cdcce9e948416886c911de8694106d"
    family = "unknown"
    file_name = "DTEK_204.pdf"
    file_type = "pdf"
    first_seen = "2026-12-11 13:08:21"
  condition:
    hash.sha256(0, filesize) == "72f4fb436f163773372984b15da8fe3a76cdcce9e948416886c911de8694106d"
}
```

### Sample 54: `3e4c162bf9a3c15f`

| Field | Value |
|---|---|
| SHA-256 | `3e4c162bf9a3c15fb2ec210ef64b303b31001fc90c7929fbefdba93adc03bee6` |
| Family label | `Mirai` |
| File name | `nabarm7` |
| File type | `elf` |
| First seen | `2026-12-11 13:08:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `d6dfbd2b58add163ad4e4d4bd272bfb5` |
| SHA-1 | `8ec4fadf8876cfa2635f18d25b77ffb132a1530d` |
| SHA-256 | `3e4c162bf9a3c15fb2ec210ef64b303b31001fc90c7929fbefdba93adc03bee6` |
| SHA3-384 | `65582037a779cd8bd073c7b929dcb919c133aad8104c0d5720cadecd788a8417b4a39a393b5ec7ab73a7054f5a9f809d` |
| TLSH | `T195D33A5AFD819B11D5D521BAFE5E518933231BBCE3EE71129E246B2063CB91B0F3B901` |
| TELFHASH | `t14c4123269fa80dac67e8856881ade4365bf830be532538979a5c774b8f439d1702c81a` |
| SSDEEP | `3072:xHLH3sMddutxmAHh9JKVZBPFqNyo1kaxbOVCx9wrtScc33Jq:xHT3fdd+xmAHh9QV3o91kaxbOVCHwrmY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_054_3e4c162b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e4c162bf9a3c15fb2ec210ef64b303b31001fc90c7929fbefdba93adc03bee6"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-11 13:08:10"
  condition:
    hash.sha256(0, filesize) == "3e4c162bf9a3c15fb2ec210ef64b303b31001fc90c7929fbefdba93adc03bee6"
}
```

### Sample 55: `e1d7627caec1385e`

| Field | Value |
|---|---|
| SHA-256 | `e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc` |
| Family label | `unknown` |
| File name | `PDFDocument.pdf` |
| File type | `exe` |
| First seen | `2026-12-11 13:07:19` |
| Reporter | `SquiblydooBlog` |
| Tags | `exe, signed` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7b8aacd46d781da962e1948e539fe353` |
| SHA-1 | `0b1fd4203639ba48753f620e8adf3ba64093d031` |
| SHA-256 | `e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc` |
| SHA3-384 | `5055610933ba579f1c3233ab10a52d5fd05d06a7a6e2325133ed77d7a49548f386b75f6fb8cdab5a0cd43833759877e9` |
| IMPHASH | `12f716e3b1076abaa84a683f49c5ba48` |
| TLSH | `T1C2653A04F753ECE8EE1301B8713246223F529D1AABDC189F218DB6753EB1252546B9FB` |
| SSDEEP | `24576:bGmUgNCx+z1eK/qXc51U5/TOxn0FXH3NfLUOtadPToC4F8/:yWzecyag3NfLphF` |
| ICON-DHASH | `74e4d4d4ecf4d4d4` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_055_e1d7627c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc"
    family = "unknown"
    file_name = "PDFDocument.pdf"
    file_type = "exe"
    first_seen = "2026-12-11 13:07:19"
  condition:
    hash.sha256(0, filesize) == "e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc"
}
```

### Sample 56: `6d03e48fcd7e12cf`

| Field | Value |
|---|---|
| SHA-256 | `6d03e48fcd7e12cf985a5b001240dc74180e29a279d0ea478419ff4ad27ccbd4` |
| Family label | `Mirai` |
| File name | `nklarm` |
| File type | `elf` |
| First seen | `2026-12-11 13:06:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `bfeb6dd16b69d50b8d6348dcaf3719d5` |
| SHA-1 | `224a8ef40f41e4c288a7f29111110ad5faf5c9bb` |
| SHA-256 | `6d03e48fcd7e12cf985a5b001240dc74180e29a279d0ea478419ff4ad27ccbd4` |
| SHA3-384 | `d201580f000a11a364bfb08ceb4ceb291da509cc9502b8ffc41c58a318983a148f1f37cb8e458246689a2bb7e0619c79` |
| TLSH | `T171B33B85BD515A13C6C525BBFB1F828C3B2713B8D2EA32079D296F61738B8270E3B545` |
| TELFHASH | `t1e3d02234cf444bf41792490010ce6f00672cb528254038ab44982d0e42322a1e133a12` |
| SSDEEP | `3072:fEHg8i/oZKFHWgW02XHfpjcY+RZkQLeBkWw:fEHTQ8nTNNL+RZIB1w` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_056_6d03e48f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d03e48fcd7e12cf985a5b001240dc74180e29a279d0ea478419ff4ad27ccbd4"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-11 13:06:13"
  condition:
    hash.sha256(0, filesize) == "6d03e48fcd7e12cf985a5b001240dc74180e29a279d0ea478419ff4ad27ccbd4"
}
```

### Sample 57: `7de3e885f05c0637`

| Field | Value |
|---|---|
| SHA-256 | `7de3e885f05c0637d34b3f3b810b62277460891d1c06874064bf94b2be005fd8` |
| Family label | `Mirai` |
| File name | `zerarm6` |
| File type | `elf` |
| First seen | `2026-12-11 13:06:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38e24e1800efd17abfdfce1a352b0b0b` |
| SHA-1 | `b336acb7553eda3a6fa7d70c236df06f81e10c1a` |
| SHA-256 | `7de3e885f05c0637d34b3f3b810b62277460891d1c06874064bf94b2be005fd8` |
| SHA3-384 | `9cee02f31a3ed2c29446acd9a9ffa532c73bc54650195d132a532ef8917e89f57d20c1153edf79720b41cbaff610d610` |
| TLSH | `T1D2B34C56BD819B11D5C112BAFE1E618E33231BBCE3DE72169D146F20638B86B0F3B945` |
| TELFHASH | `t197c01220efc12b8443d0565896d4e4305750f4ec86046cd556940d879a2688bf0b970a` |
| SSDEEP | `3072:mSjXzU/lt0Sl20sQwye+iAN9HNZvbMaIi/n/Bh7C439g4:zjDUj9lf9wL+B9teaIi/nZ3i4` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_057_7de3e885
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7de3e885f05c0637d34b3f3b810b62277460891d1c06874064bf94b2be005fd8"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-11 13:06:11"
  condition:
    hash.sha256(0, filesize) == "7de3e885f05c0637d34b3f3b810b62277460891d1c06874064bf94b2be005fd8"
}
```

### Sample 58: `04f30422a719791a`

| Field | Value |
|---|---|
| SHA-256 | `04f30422a719791a5c6ce45bf8da4c0a7d77a0ac3bfda54b88108bead5e3e17f` |
| Family label | `Prometei` |
| File name | `na` |
| File type | `elf` |
| First seen | `2026-12-11 13:05:22` |
| Reporter | `abuse_ch` |
| Tags | `elf, Prometei` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `527e7216cabdb6df237112a72852789d` |
| SHA-1 | `8a8629451549e66fd8559227ec7b88365bd5dbf2` |
| SHA-256 | `04f30422a719791a5c6ce45bf8da4c0a7d77a0ac3bfda54b88108bead5e3e17f` |
| SHA3-384 | `55afa843e577562e2aa7bfd79488ee9db207cbdcd4571252d6b393ac6ea979388a5187b0cb4f44b24484a634fcc0f3eb` |
| TLSH | `T114556BBBF2A770BCC167D030478BCBA2AC35B4B501212D7B61C4A9763D62DE11766B27` |
| TELFHASH | `t10ad1bb700bf635b061dbca20f343f1754d3214ba65f439e42662be88ef95e414c6e52b` |
| SSDEEP | `24576:S7PjxB4gb5n8X1zaP7axA+d+a4TIucpWETPjkjcSA:SDjxB4m5n8XlaPWi+d+a4TjxQP4O` |

#### Technical Assessment

- The sample is tracked as `Prometei` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Prometei_058_04f30422
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04f30422a719791a5c6ce45bf8da4c0a7d77a0ac3bfda54b88108bead5e3e17f"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:05:22"
  condition:
    hash.sha256(0, filesize) == "04f30422a719791a5c6ce45bf8da4c0a7d77a0ac3bfda54b88108bead5e3e17f"
}
```

### Sample 59: `23480f973f5fab6e`

| Field | Value |
|---|---|
| SHA-256 | `23480f973f5fab6e071352c47da55866e174fcee6a77e3788e007dadfa8fc52b` |
| Family label | `Mirai` |
| File name | `jklarm5` |
| File type | `elf` |
| First seen | `2026-12-11 13:05:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0b9835c47666caac7841152543b3b3b7` |
| SHA-1 | `d7482057d970d4d5ef867972aae5921b4f7cf6c0` |
| SHA-256 | `23480f973f5fab6e071352c47da55866e174fcee6a77e3788e007dadfa8fc52b` |
| SHA3-384 | `a4a65ab00398fd0846cf361da0de772c33b80616e6a75db312ff2f8dea7dd3c5b97c684474739620a0d57ceba8477db0` |
| TLSH | `T184B33B45BD915A12CAC565B7FB1F428C372717B8D3EA32079D296F60338B8670E3B581` |
| TELFHASH | `t15cd01219ed05deac5b01050560eb5703b76df54d141a48f942d41d199051a2bb473341` |
| SSDEEP | `3072:+K0wYg12zFjZvwic0a9pHBHYI7xfcJrY57:+K0XgQp5wrvn4I7xAr67` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_059_23480f97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23480f973f5fab6e071352c47da55866e174fcee6a77e3788e007dadfa8fc52b"
    family = "Mirai"
    file_name = "jklarm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:05:19"
  condition:
    hash.sha256(0, filesize) == "23480f973f5fab6e071352c47da55866e174fcee6a77e3788e007dadfa8fc52b"
}
```

### Sample 60: `f4ad42062fb95bfb`

| Field | Value |
|---|---|
| SHA-256 | `f4ad42062fb95bfb2801501da6217fe154a7514f2a16bb78a61b14325e3e84dc` |
| Family label | `Mirai` |
| File name | `nabsh4` |
| File type | `elf` |
| First seen | `2026-12-11 13:04:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `396f7b1b175aef5f468c5c405bc6b0b9` |
| SHA-1 | `dd684b7032ce7d0900a4c8775c37d2f51bbd3cf2` |
| SHA-256 | `f4ad42062fb95bfb2801501da6217fe154a7514f2a16bb78a61b14325e3e84dc` |
| SHA3-384 | `42cdcdd0c6330e4e8d7aa46c5bd261a4771730d9cbe0d308f14c95b7b137f7373e1aad086b1a2c745751dbe53fa0db71` |
| TLSH | `T141A3AF73E5A90E89D05D92B4B0F5DF394B33A0B480471EB969E9C76D9083E84F50D7B8` |
| SSDEEP | `3072:za9b565ib3Cc1M0uP2Qa3FgGQCGqf9kxK0:8bcU3CyMJ+1sgf9IK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_060_f4ad4206
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f4ad42062fb95bfb2801501da6217fe154a7514f2a16bb78a61b14325e3e84dc"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-11 13:04:17"
  condition:
    hash.sha256(0, filesize) == "f4ad42062fb95bfb2801501da6217fe154a7514f2a16bb78a61b14325e3e84dc"
}
```

### Sample 61: `aa4eb0ac286f84fb`

| Field | Value |
|---|---|
| SHA-256 | `aa4eb0ac286f84fbc5e69730b34a88ddbcbbdec5d09687950501e91ec1c53461` |
| Family label | `Mirai` |
| File name | `b` |
| File type | `elf` |
| First seen | `2026-12-11 13:04:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c417b7a085c45c9ae70e640d94e0a22` |
| SHA-1 | `793c85162a1f019dd88c3e2a4cb5117d99eb1e36` |
| SHA-256 | `aa4eb0ac286f84fbc5e69730b34a88ddbcbbdec5d09687950501e91ec1c53461` |
| SHA3-384 | `8c64c991055ed6dd08cd16d2ee2966d5774667606043592f441d4ea10026b3c93b8150fa84a709b9cc652a88d1fcb768` |
| TLSH | `T177D33A5AFD819B11D5D521BAFE5E528933231BBCE3EA31129D246F2463CB91B0F3B901` |
| TELFHASH | `t15f414521dfa80d9cabd0456882adf1258afa31bd53153c83d71c7b978e539d3742cc16` |
| SSDEEP | `3072:V7QYKf+3g2xezYWmZI897KVZBPFatZo7aR+JRbnZhrUPKG36aKUe:V74fN2xyY9ZI89uV3I67aR+JRbZhrG3+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_061_aa4eb0ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa4eb0ac286f84fbc5e69730b34a88ddbcbbdec5d09687950501e91ec1c53461"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-11 13:04:15"
  condition:
    hash.sha256(0, filesize) == "aa4eb0ac286f84fbc5e69730b34a88ddbcbbdec5d09687950501e91ec1c53461"
}
```

### Sample 62: `3f6e227892c3eea0`

| Field | Value |
|---|---|
| SHA-256 | `3f6e227892c3eea0246529026c410ee7fc4faa00dbd6b705cf7803cdb5baee6a` |
| Family label | `Mirai` |
| File name | `zermips` |
| File type | `elf` |
| First seen | `2026-12-11 13:04:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9e5e5fa70e878af247edfb5c923cd2ba` |
| SHA-1 | `2b38b90d7f477531a85d839d4cb277ec76ac6209` |
| SHA-256 | `3f6e227892c3eea0246529026c410ee7fc4faa00dbd6b705cf7803cdb5baee6a` |
| SHA3-384 | `a77201605416da4ee9ecd20f9decd6c12853c4a9607103162c2440b91980ae2152b7ce89349ae711306ef1ca90ede081` |
| TLSH | `T147D3E84E7E218F6DF76987354BB38F24A75923E226E1D681E2ACD5001E3034D645FFA8` |
| TELFHASH | `t1ed219a0c893813f097750c9a6bedff77e5a171df4a222d378e10e96eaa6d9819d00c0c` |
| SSDEEP | `1536:sjx2yv2ys0y1K+wt9O8NQTxh0jmmFMFL8AVaUu942FdTBEexuqKD6i5Re3DnA5GK:sjt5QTxGwLzP6dTeqK/4nwGT+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_062_3f6e2278
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f6e227892c3eea0246529026c410ee7fc4faa00dbd6b705cf7803cdb5baee6a"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-11 13:04:12"
  condition:
    hash.sha256(0, filesize) == "3f6e227892c3eea0246529026c410ee7fc4faa00dbd6b705cf7803cdb5baee6a"
}
```

### Sample 63: `eb8db4ae6a0701ee`

| Field | Value |
|---|---|
| SHA-256 | `eb8db4ae6a0701ee2dbe489e6f64d14e47f8b050ab6fc3900a9d9fa843609589` |
| Family label | `Mirai` |
| File name | `nabmpsl` |
| File type | `elf` |
| First seen | `2026-12-11 13:03:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f8a868988dc56a98128bf86d0c70ba3b` |
| SHA-1 | `737e06ffde245742851e7e7bf7755740d29b97e5` |
| SHA-256 | `eb8db4ae6a0701ee2dbe489e6f64d14e47f8b050ab6fc3900a9d9fa843609589` |
| SHA3-384 | `597ffa1c30d1da8f1a61e4913a92cf869596070aa5577395c6a27a04289bda59564950e97ce47098344fa78d24d74e5a` |
| TLSH | `T1D8E31809BF614FFBD86FDD3746A90B0639CC554322E83B763674C928F64A64B09E3864` |
| SSDEEP | `3072:U757DVYPpakENOoPtHXCZcRVBa71CH2bkQ/:FxanNZ5nVI1u2AQ/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_063_eb8db4ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb8db4ae6a0701ee2dbe489e6f64d14e47f8b050ab6fc3900a9d9fa843609589"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 13:03:12"
  condition:
    hash.sha256(0, filesize) == "eb8db4ae6a0701ee2dbe489e6f64d14e47f8b050ab6fc3900a9d9fa843609589"
}
```

### Sample 64: `96abb8984c85d8be`

| Field | Value |
|---|---|
| SHA-256 | `96abb8984c85d8be5fb865159c60c520fb59ab9deb3e1702d7f1bfe7e23b52c3` |
| Family label | `Mirai` |
| File name | `nklarm6` |
| File type | `elf` |
| First seen | `2026-12-11 13:02:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a72628c7aa91bea3e57edc0b5a4737b5` |
| SHA-1 | `3d5c9a6f42ec164d067f8c86ffb1706c5c98b08a` |
| SHA-256 | `96abb8984c85d8be5fb865159c60c520fb59ab9deb3e1702d7f1bfe7e23b52c3` |
| SHA3-384 | `96ca6c842ac6d002e47d62b978b58cae18d854a6768373ae2a15f9bbfc2c33813ff7c0296853965323afc8c8fd2ab94d` |
| TLSH | `T175B33B56BD819B11D5C112BBFE1E528E33231BBCE3DE72169D146B20678B86B0F3B905` |
| TELFHASH | `t13b513069df740eb96be45158c1aef1090bf971ed2b553892cd1c664fca432c2b07cc12` |
| SSDEEP | `3072:D6aRYC+FMga4YBi6+9WN9HNZvtMaIi/n/Bh7C43Eg7:D6eRsMgHYB/+S9tUaIi/nZ397` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_064_96abb898
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96abb8984c85d8be5fb865159c60c520fb59ab9deb3e1702d7f1bfe7e23b52c3"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-11 13:02:13"
  condition:
    hash.sha256(0, filesize) == "96abb8984c85d8be5fb865159c60c520fb59ab9deb3e1702d7f1bfe7e23b52c3"
}
```

### Sample 65: `fd8e4e764f98b8af`

| Field | Value |
|---|---|
| SHA-256 | `fd8e4e764f98b8af3f865d0209388c91b64f74dd4aebf9f631780840d6806c75` |
| Family label | `Mirai` |
| File name | `nklsh4` |
| File type | `elf` |
| First seen | `2026-12-11 13:02:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0d968d4546927d6b6d47253a8b1df073` |
| SHA-1 | `4299725e20c601233efde79433c0130fe0568068` |
| SHA-256 | `fd8e4e764f98b8af3f865d0209388c91b64f74dd4aebf9f631780840d6806c75` |
| SHA3-384 | `532599dba548b3a640ee7f94bc37315a4417b56315cb64d642bc3955629010f3282898cbc4240e43159effed2e2bd73f` |
| TLSH | `T16CA3AF72D9690E48D15861B4B0B2CF399B23B5F0818B1EFA68ABC76D5183DC8B1457FC` |
| SSDEEP | `1536:ZMYUtZKY+5ipi+cvk4k0O3qww6qa1KVJJH7mZy1LpCzjAtE5Js:Z6T+5E0c4k0O3dqacV/iy1dZtsJs` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_065_fd8e4e76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd8e4e764f98b8af3f865d0209388c91b64f74dd4aebf9f631780840d6806c75"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-11 13:02:11"
  condition:
    hash.sha256(0, filesize) == "fd8e4e764f98b8af3f865d0209388c91b64f74dd4aebf9f631780840d6806c75"
}
```

### Sample 66: `e33f16da650ed841`

| Field | Value |
|---|---|
| SHA-256 | `e33f16da650ed841ea85871add07ed8f1e731b2dfb2ad899a49d91df0aad15e7` |
| Family label | `Mirai` |
| File name | `nabarm5` |
| File type | `elf` |
| First seen | `2026-12-11 13:00:11` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0ef39bfc2d45bb203796d77e2d7d73f0` |
| SHA-1 | `0277e563d74564eaed06fda152f7c461aacc3267` |
| SHA-256 | `e33f16da650ed841ea85871add07ed8f1e731b2dfb2ad899a49d91df0aad15e7` |
| SHA3-384 | `8231d04cb63f6a6cb1319a1962df62816feba795d07daca5d96f44827921d8dc6589c777bca9c0d9f46228e7edd1f6e5` |
| TLSH | `T199B33B45BD919A12CAC565B7FB1F428C372717B8D3EA32079D256F60338B86B0E3B581` |
| TELFHASH | `t1dfd02224ea009bac4a00110160db0b0373bdf20d000a48f843a00e0b8014c263436700` |
| SSDEEP | `3072:je84qD/IeQ+jnMifGa9pHB6Y4rv+cJbYoA:je89zzQ+bM4NnR4rvNb3A` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_066_e33f16da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e33f16da650ed841ea85871add07ed8f1e731b2dfb2ad899a49d91df0aad15e7"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:00:11"
  condition:
    hash.sha256(0, filesize) == "e33f16da650ed841ea85871add07ed8f1e731b2dfb2ad899a49d91df0aad15e7"
}
```

### Sample 67: `69eeb370df863f94`

| Field | Value |
|---|---|
| SHA-256 | `69eeb370df863f941c2c17349f655701079e1272f0dc514c8a076341e07a2025` |
| Family label | `unknown` |
| File name | `ksmd` |
| File type | `elf` |
| First seen | `2026-12-11 12:58:13` |
| Reporter | `abuse_ch` |
| Tags | `elf` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `50ef89c4cffd901de4710c67dfca1a9e` |
| SHA-1 | `2942dca7c65b85c8bd647f53b25e2fa5a8a2bba9` |
| SHA-256 | `69eeb370df863f941c2c17349f655701079e1272f0dc514c8a076341e07a2025` |
| SHA3-384 | `8b3c29d76b1f18fca2384449d0da7b429c1b903ba5661c16bea3707064bf7898dbeb7f65393ad0d049fee14f9b81f4a9` |
| TLSH | `T136666C53FA7214ECD9AAC834435E6263F621B85D03257BE727D49B103E2ABA06F3D711` |
| TELFHASH | `t184b260f48be835e1d1a4c8aad7b6f570c27f18bb2b9474b548253d16cfb5e09081ac17` |
| SSDEEP | `98304:VjU+/Zpv59yZpJRJpzdZ1mekzJZqt17YhVxK/2XSG9gUPZKGgxas8kCQM:OjpX/ke4Z3jm2XtFKA` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_067_69eeb370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69eeb370df863f941c2c17349f655701079e1272f0dc514c8a076341e07a2025"
    family = "unknown"
    file_name = "ksmd"
    file_type = "elf"
    first_seen = "2026-12-11 12:58:13"
  condition:
    hash.sha256(0, filesize) == "69eeb370df863f941c2c17349f655701079e1272f0dc514c8a076341e07a2025"
}
```

### Sample 68: `62f9b88d6f8f0022`

| Field | Value |
|---|---|
| SHA-256 | `62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f` |
| Family label | `SnappyClient` |
| File name | `dump-PAYLOAD.bin` |
| File type | `exe` |
| First seen | `2026-12-11 12:55:27` |
| Reporter | `iamaachum` |
| Tags | `dropped-by-HijackLoader, exe, seo-master-club, SnappyClient` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `25cf4bf500d8f63c71262b02f8a8e3a8` |
| SHA-1 | `26def3d42af7b5bef842c5eba59838f4bf539ba6` |
| SHA-256 | `62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f` |
| SHA3-384 | `00174653783dacc746ff461a8660f7371f1a9ae56a37ad60e5da8c7242ac45ed0de89b9810bbb0d266f970bd86497222` |
| IMPHASH | `6c309b003fff3ddfcd2899739717b638` |
| TLSH | `T1BD069E23B9818077D7525230CD2CBB1657EDF67807F299E7B7A49DC96A70CC27A26203` |
| SSDEEP | `98304:+ocePxOuz36HUpjLGBjd48+brZsR/441CoXHtVdusFzvDEu:+jePxOuzKHyLdzrGJ44vHw6zR` |

#### Technical Assessment

- The sample is tracked as `SnappyClient` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_SnappyClient_068_62f9b88d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f"
    family = "SnappyClient"
    file_name = "dump-PAYLOAD.bin"
    file_type = "exe"
    first_seen = "2026-12-11 12:55:27"
  condition:
    hash.sha256(0, filesize) == "62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f"
}
```

### Sample 69: `29630d3275d7f3ab`

| Field | Value |
|---|---|
| SHA-256 | `29630d3275d7f3ab3a96c5504ec37969710260e91ef3aa13d93b1e0da5e4ab82` |
| Family label | `Mirai` |
| File name | `zerx86` |
| File type | `elf` |
| First seen | `2026-12-11 12:55:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c54f85811119ee892801f16bad1c7097` |
| SHA-1 | `4fbdb87552244a5dfa19b12f3c01491303dde15d` |
| SHA-256 | `29630d3275d7f3ab3a96c5504ec37969710260e91ef3aa13d93b1e0da5e4ab82` |
| SHA3-384 | `46d59fd89c8c95b455a335900036035ed11b5908b442de05fca372abacd1d25ef3be951accb2430466f5b54fb8b50344` |
| TLSH | `T126938DC9E287E0F6E81509B12167F7368BB6F67A0160ED97E364ED33EC32542921635C` |
| TELFHASH | `t1c0412cfd1e7508e47bc0ac03e25e6760be2e632b355076a301f3553432ea992527bc38` |
| SSDEEP | `1536:wmkBohc8Qrbe+zZ/zZpaWAohRCHyEFR83ozVBa0+CbePULmDRLQHsuGeGpH5dHg2:0CyQ74CUUaDUG3pZtjLU8sIamVaEVSU` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_069_29630d32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29630d3275d7f3ab3a96c5504ec37969710260e91ef3aa13d93b1e0da5e4ab82"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-11 12:55:21"
  condition:
    hash.sha256(0, filesize) == "29630d3275d7f3ab3a96c5504ec37969710260e91ef3aa13d93b1e0da5e4ab82"
}
```

### Sample 70: `690c5d6cc135dd40`

| Field | Value |
|---|---|
| SHA-256 | `690c5d6cc135dd400ee151267708d3fee08bdd16b0614aef71d61bcbcf541811` |
| Family label | `Mirai` |
| File name | `nklx86` |
| File type | `elf` |
| First seen | `2026-12-11 12:55:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `67b596ed1a2ddbce6b26be5a4c57fd84` |
| SHA-1 | `d129615eaa59f25393ca3c1c71aebb0b0fa9cfbf` |
| SHA-256 | `690c5d6cc135dd400ee151267708d3fee08bdd16b0614aef71d61bcbcf541811` |
| SHA3-384 | `309621ffb4f87f67eceeaf09078fb2438fa68b7582afc562e1a6dcc1729c4d1bf2f787fcc1e22856f888b2294c9de2f4` |
| TLSH | `T124938CCAE2C7E4F9E81609701577F7368A31F6BA0154D887E364FD37E8226419A1A35C` |
| TELFHASH | `t1ac4101fa1e761ce4b7c0ad07e24a6b21bd286b77162077a309f3653832d99534277c39` |
| SSDEEP | `1536:3d76Q9152Svogm1cXhGA6t6t8ELFHqteFifn5dHghZB8UYxMjtZVkqt4nSa5S8:3MC16+G08leFC5tSAMhZau4pS8` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_070_690c5d6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "690c5d6cc135dd400ee151267708d3fee08bdd16b0614aef71d61bcbcf541811"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-11 12:55:18"
  condition:
    hash.sha256(0, filesize) == "690c5d6cc135dd400ee151267708d3fee08bdd16b0614aef71d61bcbcf541811"
}
```

### Sample 71: `42923fb60d1cdf9f`

| Field | Value |
|---|---|
| SHA-256 | `42923fb60d1cdf9f55ee53259700eaec38677a0dcb20a29f80d8a6e979ad5e74` |
| Family label | `Mirai` |
| File name | `splppc` |
| File type | `elf` |
| First seen | `2026-12-11 12:55:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `a6d81479a745a4945a955c0d91343049` |
| SHA-1 | `5aa3425f2c80b0993e1c00dd6fa3f9e1837d2f4e` |
| SHA-256 | `42923fb60d1cdf9f55ee53259700eaec38677a0dcb20a29f80d8a6e979ad5e74` |
| SHA3-384 | `b9cbec55b1900e15a99f691aa47420f153a31544e556cfa2e062c9ef222ebce457e5f142ed9974d9514a43fef9570901` |
| TLSH | `T1EAB37D05B71C0943E1A75EF03A3F7BD1D7A99A9020F0E689395EBF4A9272E320545ECD` |
| SSDEEP | `3072:YeS7DAcKKeUA5Y3LS9+HdeSeGBoxEh/Qj3S:NQDP9A54Le+9eNGBo6d03S` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_071_42923fb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42923fb60d1cdf9f55ee53259700eaec38677a0dcb20a29f80d8a6e979ad5e74"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:55:15"
  condition:
    hash.sha256(0, filesize) == "42923fb60d1cdf9f55ee53259700eaec38677a0dcb20a29f80d8a6e979ad5e74"
}
```

### Sample 72: `766a090d91c46c04`

| Field | Value |
|---|---|
| SHA-256 | `766a090d91c46c04fdfb58b4c2d9c603ec7614b35047e71ed7504daa93b7e8f1` |
| Family label | `unknown` |
| File name | `dump-PAYLOAD.bin` |
| File type | `exe` |
| First seen | `2026-12-11 12:54:43` |
| Reporter | `iamaachum` |
| Tags | `dropped-by-HijackLoader, exe, WARDENStealer` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `fd453483bd922d24f80385e431949ecf` |
| SHA-1 | `bb467c7ee75c9f40e7affee64b36cc80d198699d` |
| SHA-256 | `766a090d91c46c04fdfb58b4c2d9c603ec7614b35047e71ed7504daa93b7e8f1` |
| SHA3-384 | `3625bbd0e35314546d5fae7b44c487e84e9de84d2d2b7caac496db945dc9dd579a6619b5781fe7ade9cf1e6a51fa9a8b` |
| IMPHASH | `f54bdc4635a60a878f2d207b4d960af0` |
| TLSH | `T15D15021BF6ED84EAC575C1748564AA23E5B1BC150B20A6EF9792721D0E37BF08E3DB04` |
| SSDEEP | `24576:UswDr2HVITyuI+fWq4THXas5S+bW7Vu563V+xbE+B:dH+ybIkLXas547VuBh` |
| ICON-DHASH | `1048b27171b24810` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_072_766a090d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "766a090d91c46c04fdfb58b4c2d9c603ec7614b35047e71ed7504daa93b7e8f1"
    family = "unknown"
    file_name = "dump-PAYLOAD.bin"
    file_type = "exe"
    first_seen = "2026-12-11 12:54:43"
  condition:
    hash.sha256(0, filesize) == "766a090d91c46c04fdfb58b4c2d9c603ec7614b35047e71ed7504daa93b7e8f1"
}
```

### Sample 73: `99998b1f892b6e16`

| Field | Value |
|---|---|
| SHA-256 | `99998b1f892b6e16baa78bb6ad74a579a4a6b5a69cada718bd1c160b41003be6` |
| Family label | `Mirai` |
| File name | `zerm68k` |
| File type | `elf` |
| First seen | `2026-12-11 12:54:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `5eee2cf10da70dad71505837fb3f9f6b` |
| SHA-1 | `a0c2477204465be3a68185bd45c7670bc703bbd5` |
| SHA-256 | `99998b1f892b6e16baa78bb6ad74a579a4a6b5a69cada718bd1c160b41003be6` |
| SHA3-384 | `9030738334f226c8babd565495052ca9d251e3f0463c0afc70c1693c3cc02872e472396eff539d3a46142958b8fa6ba4` |
| TLSH | `T13EB35BE6B900DD3DFC0ED77B80534609F274E2A54A831E36636BB927A9371A40937F85` |
| SSDEEP | `3072:9VrxlTS/FyCtfqh+nYi4MDldEdgCzYpLdB2dZouZIJC4O:9VrfTutfqhCYi4cEFzYVdB2dZtZ/4O` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_073_99998b1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99998b1f892b6e16baa78bb6ad74a579a4a6b5a69cada718bd1c160b41003be6"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:54:15"
  condition:
    hash.sha256(0, filesize) == "99998b1f892b6e16baa78bb6ad74a579a4a6b5a69cada718bd1c160b41003be6"
}
```

### Sample 74: `ef37e0d69ace09eb`

| Field | Value |
|---|---|
| SHA-256 | `ef37e0d69ace09ebea59896725ee0ca9d5700860cf826b0b338cde754d5c0e69` |
| Family label | `Mirai` |
| File name | `splarm6` |
| File type | `elf` |
| First seen | `2026-12-11 12:54:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `48d46229522e53abefa1ab56e5cebddc` |
| SHA-1 | `6dcd0413ee3715e9a37643fcf450cfd6d69138b5` |
| SHA-256 | `ef37e0d69ace09ebea59896725ee0ca9d5700860cf826b0b338cde754d5c0e69` |
| SHA3-384 | `3dbd536229ff018980b6632991635af5ecb7704f90832534ce9511f1783c9527518439f37a5daa4061923aa320f5e970` |
| TLSH | `T113C33C56BD819B11D5C115BAFE1E628E33231BBCE3DE72169D146F20638B86B0F3B905` |
| TELFHASH | `t1c5c08010df0428d44711441c02e95613d71af57f1d0541d7875c0fdb3457dc9741b705` |
| SSDEEP | `3072:uLUAiF9ErklH5jbw/bKhZ2Khk5paU4JjvEVS9N31rs:uLJiDEwlH5jbwGhUHaU4Jjj3ds` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_074_ef37e0d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef37e0d69ace09ebea59896725ee0ca9d5700860cf826b0b338cde754d5c0e69"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-11 12:54:13"
  condition:
    hash.sha256(0, filesize) == "ef37e0d69ace09ebea59896725ee0ca9d5700860cf826b0b338cde754d5c0e69"
}
```

### Sample 75: `95b5b8f901e496c1`

| Field | Value |
|---|---|
| SHA-256 | `95b5b8f901e496c165d0660edcef0aa6b9c823358bfbd9efa1388793c7de9b33` |
| Family label | `Mirai` |
| File name | `nklm68k` |
| File type | `elf` |
| First seen | `2026-12-11 12:53:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0865c7921ae8e7b09eaf1875fe13b92d` |
| SHA-1 | `87cd1feb1ffaa5c0d6abb673ae4c5ed6acea0da7` |
| SHA-256 | `95b5b8f901e496c165d0660edcef0aa6b9c823358bfbd9efa1388793c7de9b33` |
| SHA3-384 | `d0bfffff3d61a28af210e7dcc2d17bdbee08fa9a70d5ad3137475fa945942b8319b375ff8636b755989869d93ab24346` |
| TLSH | `T117B36BE6F501DD3DFC0BE73B8453450AF671E2A54A831F36726BB827A9760A40933E85` |
| SSDEEP | `3072:gCYw2KSLdLf8WTEYiwYEQgvWdrNXJYmB5AsKdZtZbcCa7:gCv21dLf8WwYip2WJXymB5AsKdPZ7a7` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_075_95b5b8f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95b5b8f901e496c165d0660edcef0aa6b9c823358bfbd9efa1388793c7de9b33"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:20"
  condition:
    hash.sha256(0, filesize) == "95b5b8f901e496c165d0660edcef0aa6b9c823358bfbd9efa1388793c7de9b33"
}
```

### Sample 76: `e62fd24a69ae4744`

| Field | Value |
|---|---|
| SHA-256 | `e62fd24a69ae474407062f24c9fa630114d5c3a38fa6338a7dcb80b8457abbd7` |
| Family label | `Mirai` |
| File name | `splsh4` |
| File type | `elf` |
| First seen | `2026-12-11 12:53:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `08e5634b68b6c8d1b8d4cbf22bec4a36` |
| SHA-1 | `6471b40472663987c8b9a16f41e49d509d8b2b12` |
| SHA-256 | `e62fd24a69ae474407062f24c9fa630114d5c3a38fa6338a7dcb80b8457abbd7` |
| SHA3-384 | `a97f6f8ff8a3de73ced06f9bdae9b08dffbc938115923e7cfb220bb0447e994210779bc6371c7f56806cd77d18cfd663` |
| TLSH | `T18DA3BE73C66D0E48D1596170B0B5CF399B23F5A0818B1DB96CBACB29A183DCCB6457BC` |
| SSDEEP | `3072:dUPhfKbXGMcOO0Dtm0nPRSHvSONO6xx1QOX:qpCrxOqJPR2zN3x1jX` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_076_e62fd24a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e62fd24a69ae474407062f24c9fa630114d5c3a38fa6338a7dcb80b8457abbd7"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:17"
  condition:
    hash.sha256(0, filesize) == "e62fd24a69ae474407062f24c9fa630114d5c3a38fa6338a7dcb80b8457abbd7"
}
```

### Sample 77: `9bdfc47ab1d80a70`

| Field | Value |
|---|---|
| SHA-256 | `9bdfc47ab1d80a7004c1aa47405d42f5040ca24e2f0e2878430f4d6cd2a4e64f` |
| Family label | `Mirai` |
| File name | `jklsh4` |
| File type | `elf` |
| First seen | `2026-12-11 12:53:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8d6e0a31fa94906394787a1538c88bc0` |
| SHA-1 | `7e8f782fc16675c25f33b655c21cb96debf964c3` |
| SHA-256 | `9bdfc47ab1d80a7004c1aa47405d42f5040ca24e2f0e2878430f4d6cd2a4e64f` |
| SHA3-384 | `de803119526a7e84031c83c10a71adc16514da6927f2684d32c58dd966f6239daec1467f969ed7bfcc83dc4c4a8fa0ff` |
| TLSH | `T157A3BF72D9650E4DD1585674B0B5CF3ACF23E0E0808B1EB968E9C76D5083EC8B546BF9` |
| SSDEEP | `3072:ftm2ylKt1WEhc4q0YXxA43wRtDgX+i7o4v:VFKQXqbDg7Zi7Nv` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_077_9bdfc47a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9bdfc47ab1d80a7004c1aa47405d42f5040ca24e2f0e2878430f4d6cd2a4e64f"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:14"
  condition:
    hash.sha256(0, filesize) == "9bdfc47ab1d80a7004c1aa47405d42f5040ca24e2f0e2878430f4d6cd2a4e64f"
}
```

### Sample 78: `1daf6ce96f25682b`

| Field | Value |
|---|---|
| SHA-256 | `1daf6ce96f25682bc0ba0ca701b5a8c7c139f6ad38d0466cf9cb57c94ac8bf0b` |
| Family label | `Mirai` |
| File name | `nabx86` |
| File type | `elf` |
| First seen | `2026-12-11 12:53:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `38a01835b2eebaf9ce8c1875957c31eb` |
| SHA-1 | `cedab78da0a794e219a9838e33f14ec0dcbb0325` |
| SHA-256 | `1daf6ce96f25682bc0ba0ca701b5a8c7c139f6ad38d0466cf9cb57c94ac8bf0b` |
| SHA3-384 | `e62d4070ea9c6f318bf5bb2b7b1504aa25d6869af9d1879190bf31e3c691cb41f8db13b5761c98ff4d8d00441609450d` |
| TLSH | `T161A37BCAE2C3E8F5E81905712537F7368735E67E1010DD8BE7A4AD37ED61A02921A36C` |
| TELFHASH | `t13a4109f66e7608e8b7d0ac07b20e5721ee2d6b3725243ae309f7153436d6452527bc39` |
| SSDEEP | `3072:7XHlUjwrsLIpGXsApfArwcDQ/IXBjFyy:7iw6XMbvmy` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_078_1daf6ce9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1daf6ce96f25682bc0ba0ca701b5a8c7c139f6ad38d0466cf9cb57c94ac8bf0b"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:12"
  condition:
    hash.sha256(0, filesize) == "1daf6ce96f25682bc0ba0ca701b5a8c7c139f6ad38d0466cf9cb57c94ac8bf0b"
}
```

### Sample 79: `c858e260e125ffb4`

| Field | Value |
|---|---|
| SHA-256 | `c858e260e125ffb4b925f01cd40864313868f588417ae974e9571eec2906d196` |
| Family label | `Mirai` |
| File name | `splmips` |
| File type | `elf` |
| First seen | `2026-12-11 12:52:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `aab376170e40e1d55fada49796f726bf` |
| SHA-1 | `7181bd92f56d112ab3e4db6732acbe875495a396` |
| SHA-256 | `c858e260e125ffb4b925f01cd40864313868f588417ae974e9571eec2906d196` |
| SHA3-384 | `afc6627d0d1f0b05ac8ecd648e0f7e13ff6d746d0d2f9ea5a7f4483e91f9ac25ad93cbaeb108570db9c9c03a798a4903` |
| TLSH | `T145E3E95E7E219F6DF369C73147B38F21A79823E226E1D645E2ACD5001E2034D685FFA8` |
| TELFHASH | `t1bd218c1c497423f097355c9e5aedff76e59031df4a226d3b8e10e8adaa6dd825e00c1c` |
| SSDEEP | `1536:H75iStiSH/S+gFqejudBwT6jUuf9lLEmo4jBQQPsx8fN89olkaxVgeBVa6yoc5CQ:bA0TwTkEH4l58Dohge7KW5AWbc` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_079_c858e260
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c858e260e125ffb4b925f01cd40864313868f588417ae974e9571eec2906d196"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-11 12:52:12"
  condition:
    hash.sha256(0, filesize) == "c858e260e125ffb4b925f01cd40864313868f588417ae974e9571eec2906d196"
}
```

### Sample 80: `1aa5fd9fb550fc78`

| Field | Value |
|---|---|
| SHA-256 | `1aa5fd9fb550fc787b53ffc80137e84ad1703978cd7013c7ffa264bbce3af111` |
| Family label | `Mirai` |
| File name | `splarm` |
| File type | `elf` |
| First seen | `2026-12-11 12:50:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9d7c144e42aa53e48bfc9fe9c2be4caf` |
| SHA-1 | `9aa52d35c29a1397b669be633535713929bedeb0` |
| SHA-256 | `1aa5fd9fb550fc787b53ffc80137e84ad1703978cd7013c7ffa264bbce3af111` |
| SHA3-384 | `5f5f646f0c6bba1dd7fe54b521c7ec3728d3e89972ea94bc7b9e00bd2dc7d203180bd6934181954111a70a97ed613487` |
| TLSH | `T12AB33A86BD515A12CAC565B7FB1F428C372717B8D2EA32079D256F21338B82B0E3B585` |
| TELFHASH | `t114d02228d2008ae80600210604df0b02f66db2984c0200f983f46e0a0120829781ab22` |
| SSDEEP | `3072:Tv1KAK5PPEJpHMGq9pHp41Y/DHX2mpBN9/:Tv11a+sN/v/DHm2BL/` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_080_1aa5fd9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1aa5fd9fb550fc787b53ffc80137e84ad1703978cd7013c7ffa264bbce3af111"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:21"
  condition:
    hash.sha256(0, filesize) == "1aa5fd9fb550fc787b53ffc80137e84ad1703978cd7013c7ffa264bbce3af111"
}
```

### Sample 81: `154cdf34e2e74a80`

| Field | Value |
|---|---|
| SHA-256 | `154cdf34e2e74a80e4890f12f09e8ca2f703e6b8d62badee111577dd050c1a73` |
| Family label | `Mirai` |
| File name | `splspc` |
| File type | `elf` |
| First seen | `2026-12-11 12:50:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ddb0f31d6fa39beb68c53a5cead57098` |
| SHA-1 | `b44e752186fcc2cce12e1ae2103f9aee9fd07cc5` |
| SHA-256 | `154cdf34e2e74a80e4890f12f09e8ca2f703e6b8d62badee111577dd050c1a73` |
| SHA3-384 | `a6b3038487a0a05682c83ede8c7659eba5da83f7b16987d7094f7deb53e50356b5dfab04855daf48a5bd6ecd8eaad211` |
| TLSH | `T195C37C217D7A191BC4C464BA61F74331F1F6539620BC8A1E7DA20E8DEF656403263BBA` |
| SSDEEP | `1536:IK8euvPweKBvnYcHCrA6fRltoeTBek8z5uA4CcdPwQWVT8vzUt3NW555Bc5VeDJ:IKOwvnTScTz5+dbgNwH0VSJ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_081_154cdf34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "154cdf34e2e74a80e4890f12f09e8ca2f703e6b8d62badee111577dd050c1a73"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:18"
  condition:
    hash.sha256(0, filesize) == "154cdf34e2e74a80e4890f12f09e8ca2f703e6b8d62badee111577dd050c1a73"
}
```

### Sample 82: `5adb1c3bc66a4f7f`

| Field | Value |
|---|---|
| SHA-256 | `5adb1c3bc66a4f7f63a2b260f8d3c1f0504ad561bbd443b053e9ccd4a45e6603` |
| Family label | `Mirai` |
| File name | `nklarm7` |
| File type | `elf` |
| First seen | `2026-12-11 12:50:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `ea16c2c0951a9ba6d45146c80f5fa51d` |
| SHA-1 | `253f1e785dfd1ec5dd8ac42b955eb12d890b2332` |
| SHA-256 | `5adb1c3bc66a4f7f63a2b260f8d3c1f0504ad561bbd443b053e9ccd4a45e6603` |
| SHA3-384 | `5de5322ff87b420f68bde97e270626c857b3261b81f64d5a5337f422e2ae7d888a8aac7e1637ff63348d7b305933dac4` |
| TLSH | `T1ABC34B5AFD815B11D5D525BBFE5E528933231BBCE3EA71029D246B2063CB92B0F3B901` |
| TELFHASH | `t14af09e55ba281e9c5fa4453892f90e2b93bdb86d091044edc59e0f0b4432891301c40a` |
| SSDEEP | `3072:Bru6Ize9MGMbuk36pRMf4NfjfLM1YM0jla0g7paze8BoWD3Jgt:Br9/6buk36zM+frRMsla0g7pay8V3et` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_082_5adb1c3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5adb1c3bc66a4f7f63a2b260f8d3c1f0504ad561bbd443b053e9ccd4a45e6603"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:15"
  condition:
    hash.sha256(0, filesize) == "5adb1c3bc66a4f7f63a2b260f8d3c1f0504ad561bbd443b053e9ccd4a45e6603"
}
```

### Sample 83: `d7a5a5883daa866e`

| Field | Value |
|---|---|
| SHA-256 | `d7a5a5883daa866ee7698ce3b1741324b6df5ceea94074c019835e252338414c` |
| Family label | `Mirai` |
| File name | `zerspc` |
| File type | `elf` |
| First seen | `2026-12-11 12:50:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f9407ce7b051278164c1f012d2d570bf` |
| SHA-1 | `b49a442c023c0254778fa3ebe8aebf3a9a36c847` |
| SHA-256 | `d7a5a5883daa866ee7698ce3b1741324b6df5ceea94074c019835e252338414c` |
| SHA3-384 | `dfc30320dd22a431d9bd336a101fbf29d4051374e5c9e6e07eb56e49906dafe5e3fda043d65188dd046a7a5f90397710` |
| TLSH | `T1D8B37D227D7A091BC4C465BA21F34721F5F6539A20BC8E1E7DE20E8DBF6564032537BA` |
| SSDEEP | `1536:z32hAbLrdPfZC2uPmuW6o1yzt/Z7/k8bcrk06t+opUcGFROn/R/nx4f38+Bt3NWZ:rrd0Fo16bXiRcpxK/N+bnzQz+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_083_d7a5a588
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7a5a5883daa866ee7698ce3b1741324b6df5ceea94074c019835e252338414c"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:12"
  condition:
    hash.sha256(0, filesize) == "d7a5a5883daa866ee7698ce3b1741324b6df5ceea94074c019835e252338414c"
}
```

### Sample 84: `33b9e86fd064e61f`

| Field | Value |
|---|---|
| SHA-256 | `33b9e86fd064e61f8abc988316ec8fb770d63a40680ad854c97c7438eda67e16` |
| Family label | `Mirai` |
| File name | `nklppc` |
| File type | `elf` |
| First seen | `2026-12-11 12:49:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `109f264a52f1023994e12de6bb78ba73` |
| SHA-1 | `49301987bb5845d19bc76ef3ef49843f38dc5ba1` |
| SHA-256 | `33b9e86fd064e61f8abc988316ec8fb770d63a40680ad854c97c7438eda67e16` |
| SHA3-384 | `fed6af2e3e6ca0a79e8f050e7e7482e54eaf3965612974b61e03304c9127734bebe9feb6e8414877445ec4b9a29f41bd` |
| TLSH | `T1D0B37D01B71D0947E1A31EB03B3F3BE0D7AAAA9121F0E585391EFB499272E760545ECD` |
| SSDEEP | `3072:oLSmdIszFOESS1RRFynpKjXD7zZtt5MsMbyxU2FFe3NoGxf:oLSmdIszFOESS1RRFynpKfZ3FuyxnFFY` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_084_33b9e86f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33b9e86fd064e61f8abc988316ec8fb770d63a40680ad854c97c7438eda67e16"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:49:14"
  condition:
    hash.sha256(0, filesize) == "33b9e86fd064e61f8abc988316ec8fb770d63a40680ad854c97c7438eda67e16"
}
```

### Sample 85: `182275f0ba09fc0e`

| Field | Value |
|---|---|
| SHA-256 | `182275f0ba09fc0e1c8404915092c497ee2b49f4ee35aafccc05207c7b9bf529` |
| Family label | `unknown` |
| File name | `mini_installer.exe` |
| File type | `exe` |
| First seen | `2026-12-11 12:49:13` |
| Reporter | `anonymous` |
| Tags | `exe` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `8b7784b3a16407794e736f2ae66155a3` |
| SHA-1 | `45be542c4773abc8d2a735bc3a9100564838a654` |
| SHA-256 | `182275f0ba09fc0e1c8404915092c497ee2b49f4ee35aafccc05207c7b9bf529` |
| SHA3-384 | `63065abccb20a011648f81dc63d5ee11f99ec15905b871124c44d173d57ae77d3789a163b09d97ee924d49541146a6d2` |
| IMPHASH | `43a3272608a3f56bc18896b9f53f2439` |
| TLSH | `T1EC5833821B3056F7F8B53B7669E30E13BD2117905424B9FE45703FC3AA156B82CEDAA4` |
| SSDEEP | `3145728:8u5YAizkvrSVjvd38GK/8678CPMMqtCHRCnkzv2rUc1SllysV:8jezSVnMXEizQUlysV` |
| ICON-DHASH | `f8f0f4c8c8c8d8f0` |

#### Technical Assessment

- The sample is tracked as `unknown` by MalwareBazaar metadata.
- The observed artifact type is `exe`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_unknown_085_182275f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "182275f0ba09fc0e1c8404915092c497ee2b49f4ee35aafccc05207c7b9bf529"
    family = "unknown"
    file_name = "mini_installer.exe"
    file_type = "exe"
    first_seen = "2026-12-11 12:49:13"
  condition:
    hash.sha256(0, filesize) == "182275f0ba09fc0e1c8404915092c497ee2b49f4ee35aafccc05207c7b9bf529"
}
```

### Sample 86: `f59739436a6345f8`

| Field | Value |
|---|---|
| SHA-256 | `f59739436a6345f8b9949de9eda59f006a635fcaf56fed032d3d9a1155ed8395` |
| Family label | `Mirai` |
| File name | `arm7` |
| File type | `elf` |
| First seen | `2026-12-11 12:48:20` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `4d04c1fc39cc2fee7302b74b17f51acd` |
| SHA-1 | `1f61af56fba65628f4303ddcb2a771c484101f36` |
| SHA-256 | `f59739436a6345f8b9949de9eda59f006a635fcaf56fed032d3d9a1155ed8395` |
| SHA3-384 | `ec374d7a937f8e74313f550a180d02b9ab9ba9d776d540efeba08af3116c93cd7e3dec5440b646cfe8bd8f75f85c87a2` |
| TLSH | `T19DD3395AFD815F11D5D521BAFE5E528933231BBCE3EA31129E246B2463CB91B0F3B901` |
| TELFHASH | `t11141dd76cf640deca7e88959c2ade4265af831ba07153c939a5da74bce439d2301cc1b` |
| SSDEEP | `3072:CX2FcqJXUmAWR9YKVZBPFpUboJa1W8sVCsvVrUScP37Zb:CXecwXUmAWR9ZV3wUJac8sVCuVrK3Fb` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_086_f5973943
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f59739436a6345f8b9949de9eda59f006a635fcaf56fed032d3d9a1155ed8395"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:20"
  condition:
    hash.sha256(0, filesize) == "f59739436a6345f8b9949de9eda59f006a635fcaf56fed032d3d9a1155ed8395"
}
```

### Sample 87: `1803de04ea901efc`

| Field | Value |
|---|---|
| SHA-256 | `1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264` |
| Family label | `Mirai` |
| File name | `nabarm6` |
| File type | `elf` |
| First seen | `2026-12-11 12:48:18` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `97baf1b3dbe6f69a4822a175d7b4d747` |
| SHA-1 | `1b17f5b678e38beab64bb68735f08a47535e104a` |
| SHA-256 | `1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264` |
| SHA3-384 | `b6febe5d38f752e782398c733cb8b594bfbc50b6a2e41a167999e3693a87eacd60ed668261dedbc2d1be0ef4ec4a8834` |
| TLSH | `T1E8C34C56FD819B11D5C115BAFE1E618E33231BB8E3DE72169D246F20678B86B0F3B901` |
| TELFHASH | `t137f04c66ff651a9e4fe1949902ede0079ab836be0b1348d38a2c5f5f64618c1702e24e` |
| SSDEEP | `3072:Fb0U9QctT/ptijXprY6HK/6sIuFpaUTJjvEh29N3ErF:FbZ9Qw/XUXprY6q/JpaUTJjr3uF` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_087_1803de04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:18"
  condition:
    hash.sha256(0, filesize) == "1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264"
}
```

### Sample 88: `3c8e0256ff0e958b`

| Field | Value |
|---|---|
| SHA-256 | `3c8e0256ff0e958bcd00b781f7361ee78c69b59752e2a0a0e588dd36aa41d53d` |
| Family label | `Mirai` |
| File name | `zersh4` |
| File type | `elf` |
| First seen | `2026-12-11 12:48:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `79e3fa77b58d3c79e05438187da1b9a1` |
| SHA-1 | `804e9cc280524424e75d487022b8d6f7a3dc894d` |
| SHA-256 | `3c8e0256ff0e958bcd00b781f7361ee78c69b59752e2a0a0e588dd36aa41d53d` |
| SHA3-384 | `57d8c4f1e0e46e3afd7b41bcdad02e7a195c25a20d34eb6624c9340bd2afa44d3ad6e3cbee383fc8788b41d1405b8e9d` |
| TLSH | `T140A3AE72D9190E48D1585674B0F9DF3A5B33A0F0814B1EFA6CEAC76D6083E88B545BF8` |
| SSDEEP | `3072:VNnDoUXZOchN0Ig06cHrdHD5Mz+YpcJV:rkCUeNM1cLddxYpgV` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_088_3c8e0256
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c8e0256ff0e958bcd00b781f7361ee78c69b59752e2a0a0e588dd36aa41d53d"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:15"
  condition:
    hash.sha256(0, filesize) == "3c8e0256ff0e958bcd00b781f7361ee78c69b59752e2a0a0e588dd36aa41d53d"
}
```

### Sample 89: `251787c51abca6e9`

| Field | Value |
|---|---|
| SHA-256 | `251787c51abca6e94f758eec42ac19ef4f5009665b8a604803055cac84fff1de` |
| Family label | `Mirai` |
| File name | `nklmips` |
| File type | `elf` |
| First seen | `2026-12-11 12:48:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `dafd7ea2f6c53092bb21c86bf87dc371` |
| SHA-1 | `e58f276c9e0615b627dce87eb5b0f99cfb7d0b2d` |
| SHA-256 | `251787c51abca6e94f758eec42ac19ef4f5009665b8a604803055cac84fff1de` |
| SHA3-384 | `09ad585b2854b1f8b7e1c0e9a48cfb3239f86ed40231cd5c9af48904d5b23f2a5aedd1b7b8db9c7e293dd53fef126dfc` |
| TLSH | `T113D3E70E7E218F6DF36987354BB38B25A75923E226E1D641E6ACD6101F3034D641FFA8` |
| TELFHASH | `t1e921890c897813e097750c9a6bedff72e5a171df4a222d378e10e96eaa6d9818d04c0c` |
| SSDEEP | `1536:322yV2yfXymPewGHGQ4T8IwXPYSGxI8XNGUDFKEF5onBE+xuYuA9VZAeS5i55GT7:3C+4TK/2I0j55onuYuwGiXGTQw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_089_251787c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "251787c51abca6e94f758eec42ac19ef4f5009665b8a604803055cac84fff1de"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:12"
  condition:
    hash.sha256(0, filesize) == "251787c51abca6e94f758eec42ac19ef4f5009665b8a604803055cac84fff1de"
}
```

### Sample 90: `c10411e6115c39fc`

| Field | Value |
|---|---|
| SHA-256 | `c10411e6115c39fc0549453cca5456f8f1127e7c10f93068bacf06fe3ab0d8d1` |
| Family label | `Mirai` |
| File name | `zerarm7` |
| File type | `elf` |
| First seen | `2026-12-11 12:47:17` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `891842bd4bef5453f7c0e1e3949de474` |
| SHA-1 | `38845f95ceba56debad4326a541eefd554ec9bd8` |
| SHA-256 | `c10411e6115c39fc0549453cca5456f8f1127e7c10f93068bacf06fe3ab0d8d1` |
| SHA3-384 | `7ff75bdde9ee966ce399144b5789841af6daf2a3b0335b4ce37761cce941b724140e324d0ba784b3910f4eeac950316e` |
| TLSH | `T185C34A5AFD815B11D5D525BBFE5E518933231BBCE3EA71029D246B2023CB92B0F3B941` |
| TELFHASH | `t1c3f02e27ff141adc6b900e65c0eb521ba5fd74ae5b3418ad81cc4f47c826a84301d90b` |
| SSDEEP | `3072:ovskI722hOAj3f7tdMwGNfjfLMQ3sjSaw7uR2rjPnT3T3sgK:ovC7DgAjP7zM5frf0Saw7uR2/P33VK` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_090_c10411e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c10411e6115c39fc0549453cca5456f8f1127e7c10f93068bacf06fe3ab0d8d1"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-11 12:47:17"
  condition:
    hash.sha256(0, filesize) == "c10411e6115c39fc0549453cca5456f8f1127e7c10f93068bacf06fe3ab0d8d1"
}
```

### Sample 91: `5ebd7c51303f35ca`

| Field | Value |
|---|---|
| SHA-256 | `5ebd7c51303f35caabf0cde598fb8dd9f325ae5442675b2e6744c0d4fc51288b` |
| Family label | `Mirai` |
| File name | `jklarm` |
| File type | `elf` |
| First seen | `2026-12-11 12:47:14` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `f0d9c02175e42d6b35847ab9eb179523` |
| SHA-1 | `ad8f7bfbdce10e8090326679e7441db79d00cd27` |
| SHA-256 | `5ebd7c51303f35caabf0cde598fb8dd9f325ae5442675b2e6744c0d4fc51288b` |
| SHA3-384 | `7fdf043469c7fc2ff9d398c0136c1756f30e61868d1a1ae34cdb30ee882b4f1c99f2e049cd7b582c9c2588f355fe3a46` |
| TLSH | `T134B33B85BD519A13CAC565B7FB1F428C372717B8D2EA32079D256F21338B86B0E3B581` |
| TELFHASH | `t16dd01225dd8587e45794264200ee2b5377acf9fdce1124f984e9ad065122021b46e751` |
| SSDEEP | `3072:W3386eqXgRgvaLgX37C9pHV1YsdPbsHWpNUw:W33G8cz0nQLWsdP5pmw` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_091_5ebd7c51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ebd7c51303f35caabf0cde598fb8dd9f325ae5442675b2e6744c0d4fc51288b"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-11 12:47:14"
  condition:
    hash.sha256(0, filesize) == "5ebd7c51303f35caabf0cde598fb8dd9f325ae5442675b2e6744c0d4fc51288b"
}
```

### Sample 92: `8f21db18f06a4c8c`

| Field | Value |
|---|---|
| SHA-256 | `8f21db18f06a4c8c2fa7600f887f1e0a8de57b38de36f9e4f74b7dd5f767bb2b` |
| Family label | `Mirai` |
| File name | `m68k` |
| File type | `elf` |
| First seen | `2026-12-11 12:46:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `7dd00ae6320cfd131a45050c05ea873c` |
| SHA-1 | `3c9aedf62dd93bf36157ff8475956bdb8bec6222` |
| SHA-256 | `8f21db18f06a4c8c2fa7600f887f1e0a8de57b38de36f9e4f74b7dd5f767bb2b` |
| SHA3-384 | `0a0a516bd52cf163730aa7b3462659aec498ed87680d76e5cf1dcbf0a703a117a8fb8e601c5431967bcbe2bb727073fd` |
| TLSH | `T12EB36CE6F501CD3DF80EE73B80434A09B671E3B556831E7663677867A8761E40873E8A` |
| SSDEEP | `3072:uQNTzBkHuf/WQcYitCC5ldfUyYFF3iJsZNsY8vS:vzAuf/WXYiv7cvFF3iJqNevS` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_092_8f21db18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f21db18f06a4c8c2fa7600f887f1e0a8de57b38de36f9e4f74b7dd5f767bb2b"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:21"
  condition:
    hash.sha256(0, filesize) == "8f21db18f06a4c8c2fa7600f887f1e0a8de57b38de36f9e4f74b7dd5f767bb2b"
}
```

### Sample 93: `f1e33e5c1749a9d3`

| Field | Value |
|---|---|
| SHA-256 | `f1e33e5c1749a9d3b66d2190da474f92f4749f5dfbea9db01db2098a5563b306` |
| Family label | `Mirai` |
| File name | `nabppc` |
| File type | `elf` |
| First seen | `2026-12-11 12:46:19` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `9fa42edb1defec8ef0f41289b33b55e0` |
| SHA-1 | `a1a5db5c028f2c1b9a940fdab26c77c8735a77f8` |
| SHA-256 | `f1e33e5c1749a9d3b66d2190da474f92f4749f5dfbea9db01db2098a5563b306` |
| SHA3-384 | `bd8bee7ca9442ba703b8ac21de3dca6dcd13bc84c8716ccc14a88af3de7e98110dade9821c07a61855695542951c5026` |
| TLSH | `T1DFB37D05B71C0943E1A75EF03A3F7BD1D7A99A9020F0E689395EBB4A9272E320545ECD` |
| SSDEEP | `3072:YeS7DAMuKeUA5Y3LS9+HdeSeGBoxEh/Qj3a:NQD/5A54Le+9eNGBo6d03a` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_093_f1e33e5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1e33e5c1749a9d3b66d2190da474f92f4749f5dfbea9db01db2098a5563b306"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:19"
  condition:
    hash.sha256(0, filesize) == "f1e33e5c1749a9d3b66d2190da474f92f4749f5dfbea9db01db2098a5563b306"
}
```

### Sample 94: `2a14e7f3cb3bc332`

| Field | Value |
|---|---|
| SHA-256 | `2a14e7f3cb3bc3321999b032e5f1b37020a1d040c7cb39d368e40cecfb100a9c` |
| Family label | `Mirai` |
| File name | `nklmpsl` |
| File type | `elf` |
| First seen | `2026-12-11 12:46:16` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `249687051b5be7d3f321d87e65802bba` |
| SHA-1 | `3a33db45c6c737f8e0b7cbcb15ca099f96de3928` |
| SHA-256 | `2a14e7f3cb3bc3321999b032e5f1b37020a1d040c7cb39d368e40cecfb100a9c` |
| SHA3-384 | `451059d710dd4ff05182f7a02c730823668debd774255ed8ee7816357375ae23c25bcec4c865af76dcdff714d74c02fa` |
| TLSH | `T15FD31905FF610FBBD86FCD3346A90B06348D595722E87B7A3674C928F64A64B09E3C64` |
| SSDEEP | `1536:HElVcybSVcxAoL4NaIPtWVcJCKFpNiiIi3SIkIKYbY7M8vJ99px0o5qZ:k7KCSo0EIPtW35FYM7MG30IqZ` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_094_2a14e7f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a14e7f3cb3bc3321999b032e5f1b37020a1d040c7cb39d368e40cecfb100a9c"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:16"
  condition:
    hash.sha256(0, filesize) == "2a14e7f3cb3bc3321999b032e5f1b37020a1d040c7cb39d368e40cecfb100a9c"
}
```

### Sample 95: `89b7d3d0963f6e92`

| Field | Value |
|---|---|
| SHA-256 | `89b7d3d0963f6e9201d24f92ce163916d11d33ead96f724b7efd27e59c7ed167` |
| Family label | `Mirai` |
| File name | `splm68k` |
| File type | `elf` |
| First seen | `2026-12-11 12:46:13` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `b1d6b6cba0a5fc73cfff916d6ad2e147` |
| SHA-1 | `1febd86099fdf9665f0045dbc7c825373375e9b6` |
| SHA-256 | `89b7d3d0963f6e9201d24f92ce163916d11d33ead96f724b7efd27e59c7ed167` |
| SHA3-384 | `9e3416f145eaf559bc5d1787357cbbafedeb97798a4f77b26bb39552400b566c135c333dc64267044fa72ceb1777016d` |
| TLSH | `T1BFB36BE6F500DD3EF80EE77B80434609B671E3B25A831E7563677867A9361A40933F86` |
| SSDEEP | `3072:m+70cwIHm+pfwSgmNYiytYJCdSlWiQWFnKGC0ZNESEcE:+cTHpfwSgsYiHatnWFnKGCyN0cE` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_095_89b7d3d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89b7d3d0963f6e9201d24f92ce163916d11d33ead96f724b7efd27e59c7ed167"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:13"
  condition:
    hash.sha256(0, filesize) == "89b7d3d0963f6e9201d24f92ce163916d11d33ead96f724b7efd27e59c7ed167"
}
```

### Sample 96: `74707606f1e9217b`

| Field | Value |
|---|---|
| SHA-256 | `74707606f1e9217baaa5f954d126a5c8ba8e4c33fb2c80668ea9b4340a7172bb` |
| Family label | `Mirai` |
| File name | `spc` |
| File type | `elf` |
| First seen | `2026-12-11 12:46:10` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `58bc8313b3b3029ddd6178123b5d1445` |
| SHA-1 | `5507c80932e654e5a9a98cdbb01e4e1f827359a3` |
| SHA-256 | `74707606f1e9217baaa5f954d126a5c8ba8e4c33fb2c80668ea9b4340a7172bb` |
| SHA3-384 | `d3888df51ff8e646f6bc35c1ae6325b7e46ce91b14996b10e97c8f91970445e4fe3b949dcf59c61740b836e555980379` |
| TLSH | `T1C0C37D217D7A191BC4C464FA61E74331F1F6539A20BC8A1E7DB20E8DFF646403267BA9` |
| SSDEEP | `1536:vy/EISxPI+ln73dkNrQhG2/vqN/xxRm6z15uA4CMd8VT8HoxAt3NW55rgaaFM5d5:vykn7NkZ6QOS15+dGCNwIEdq+` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_096_74707606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74707606f1e9217baaa5f954d126a5c8ba8e4c33fb2c80668ea9b4340a7172bb"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:10"
  condition:
    hash.sha256(0, filesize) == "74707606f1e9217baaa5f954d126a5c8ba8e4c33fb2c80668ea9b4340a7172bb"
}
```

### Sample 97: `12a1e60719115bcf`

| Field | Value |
|---|---|
| SHA-256 | `12a1e60719115bcfaf2b0c3c1d8feca5125763b6f15992f993e839f129f0b5fd` |
| Family label | `Mirai` |
| File name | `zerppc` |
| File type | `elf` |
| First seen | `2026-12-11 12:45:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `0c1900bf5abe305fb1a6543473169845` |
| SHA-1 | `e714977aecde84521018d3c398e399868f8c1b82` |
| SHA-256 | `12a1e60719115bcfaf2b0c3c1d8feca5125763b6f15992f993e839f129f0b5fd` |
| SHA3-384 | `5afac5684753c3312bfadd39f975bc260592aab10748dccd0c28c8f4b25e095c89a3bd6275c9950f5b4a7e6b2a227559` |
| TLSH | `T1ECB37D01B71D0A43E1A31EB03B3F27E0D7ADAA9121F0E585391EFB4A9272E764545ECD` |
| SSDEEP | `3072:rEOhzlfhytZbf8UWAZUfmN/dcGxwGIMsx3hELF63vIGNj:rEOhzlfhytZbf8UWAZUfmPcIqpxWLF6z` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_097_12a1e607
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12a1e60719115bcfaf2b0c3c1d8feca5125763b6f15992f993e839f129f0b5fd"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:45:15"
  condition:
    hash.sha256(0, filesize) == "12a1e60719115bcfaf2b0c3c1d8feca5125763b6f15992f993e839f129f0b5fd"
}
```

### Sample 98: `1a33a592eb989184`

| Field | Value |
|---|---|
| SHA-256 | `1a33a592eb989184b5cfbbb12aebb0795851a2d9b213604be2e64af3f7b83d24` |
| Family label | `Mirai` |
| File name | `nklspc` |
| File type | `elf` |
| First seen | `2026-12-11 12:44:15` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `c1484072ffa931211e8b5cb2931f94ef` |
| SHA-1 | `8df6364825265c6b071819e3c1fa7dc7c6714334` |
| SHA-256 | `1a33a592eb989184b5cfbbb12aebb0795851a2d9b213604be2e64af3f7b83d24` |
| SHA3-384 | `1d758ce05e6991ea29b1bbce274a2a612040e17bb0b64eee904b6abae4c64b743aeb3ad60404450f902c619f3700e105` |
| TLSH | `T188B36C22BDBA0D1BC4D474BA21E74321F5F6978924BC8D0E7DA20E8DBF6564032537B9` |
| SSDEEP | `1536:aKkKfp5TPG7HgnQMvFzQFx25hbVZNQA/9On/R/RpBzl38ZJIt3NWj5OveN5QPA:xkITnnQ+JxRj9cLp4uN+OveDQPA` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_098_1a33a592
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a33a592eb989184b5cfbbb12aebb0795851a2d9b213604be2e64af3f7b83d24"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:44:15"
  condition:
    hash.sha256(0, filesize) == "1a33a592eb989184b5cfbbb12aebb0795851a2d9b213604be2e64af3f7b83d24"
}
```

### Sample 99: `c93156619c7f20dc`

| Field | Value |
|---|---|
| SHA-256 | `c93156619c7f20dc765c8812ac52b8dda54a60f2f32506855951a0679095d58c` |
| Family label | `Mirai` |
| File name | `jklarm6` |
| File type | `elf` |
| First seen | `2026-12-11 12:44:12` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `e72813abda247f93dcd888419992b687` |
| SHA-1 | `024a32c34067f28ba4f4d34a46213a98ef7c59c2` |
| SHA-256 | `c93156619c7f20dc765c8812ac52b8dda54a60f2f32506855951a0679095d58c` |
| SHA3-384 | `27ba4ecc5fd7f4897e01ea5dbc733d39c9e0ac9188ab4894117bd0e215d5ffc1e2b25dbfd4f1d730b0e7da8ee6b00ed0` |
| TLSH | `T178C33C56BD819B11D5C115BAFE1E628D33231BBCE3DE72169D246F20638B86B0F3B905` |
| TELFHASH | `t179512136ffb91e6c17d842a841ced1171fe930ee0b2524e38a5e2b4f8502ac2743e616` |
| SSDEEP | `3072:3LU/iQuiGELf4f/bKkOjhOV+paUkJjvE129N31rs:3LOi9iGELf4fGk2gEaUkJjv3ds` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_099_c9315661
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c93156619c7f20dc765c8812ac52b8dda54a60f2f32506855951a0679095d58c"
    family = "Mirai"
    file_name = "jklarm6"
    file_type = "elf"
    first_seen = "2026-12-11 12:44:12"
  condition:
    hash.sha256(0, filesize) == "c93156619c7f20dc765c8812ac52b8dda54a60f2f32506855951a0679095d58c"
}
```

### Sample 100: `031c572f2738a481`

| Field | Value |
|---|---|
| SHA-256 | `031c572f2738a4816ab34fe9b0132793db948437425770801fa75929509bbbc8` |
| Family label | `Mirai` |
| File name | `nabspc` |
| File type | `elf` |
| First seen | `2026-12-11 12:43:21` |
| Reporter | `abuse_ch` |
| Tags | `elf, Mirai, Torii` |

#### Per-Sample IOC Table

| Type | Value |
|---|---|
| MD5 | `cd69f66cccba37bd02a978977fac9467` |
| SHA-1 | `a8e88a576bccffc85be5ad19b0551689d6daf0fe` |
| SHA-256 | `031c572f2738a4816ab34fe9b0132793db948437425770801fa75929509bbbc8` |
| SHA3-384 | `58b721f707fa02aff345cc7476fd72c70637fa81a84c6654dd10e062f4290c6f038cbf1692320acb0d369278cff56269` |
| TLSH | `T1D1C36D227D7A191BC4C464BA21E74331F1F6539A20BC8A1E7DA20E8DEF756403257BF9` |
| SSDEEP | `1536:hEKLe8PXU9OTJ/ekdHaDJZVPBBEx+sbt5uA4CcdGVT8Pozt3NW55+Vtacn51zL1v:GK5vGqedUt5+dodNw451z5v` |

#### Technical Assessment

- The sample is tracked as `Mirai` by MalwareBazaar metadata.
- The observed artifact type is `elf`; analysis here is limited to metadata and hash IOCs.
- No behavior, capability, persistence, or C2 claims are made without static source/byte features.
- Use the hash indicators for exact-match triage, enrichment, and known-sample hunting.

#### Sample YARA Rule

```yara
rule MalwareBazaar_Mirai_100_031c572f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "031c572f2738a4816ab34fe9b0132793db948437425770801fa75929509bbbc8"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:43:21"
  condition:
    hash.sha256(0, filesize) == "031c572f2738a4816ab34fe9b0132793db948437425770801fa75929509bbbc8"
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
 * Generated: 2026-12-11T15:22:12.434821+00:00
 */

rule MalwareBazaar_unknown_001_b71e1e4f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b71e1e4fe5a3e5305f7faaf654fc978672094c5677b7ca7489bbb7af36266bcd"
    family = "unknown"
    file_name = "macho_b71e1e4fe5a3.bin"
    file_type = "macho"
    first_seen = "2026-12-11 15:01:30"
  condition:
    hash.sha256(0, filesize) == "b71e1e4fe5a3e5305f7faaf654fc978672094c5677b7ca7489bbb7af36266bcd"
}

rule MalwareBazaar_unknown_002_a667b175
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a667b175c051a3ae1b38e432db18178c183a3ae3227de6d19185c05231bc2f91"
    family = "unknown"
    file_name = "macho_a667b175c051.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:59:28"
  condition:
    hash.sha256(0, filesize) == "a667b175c051a3ae1b38e432db18178c183a3ae3227de6d19185c05231bc2f91"
}

rule MalwareBazaar_unknown_003_b080e9d3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b080e9d3d5672b38e8113ab3ab41406502412e52da904872c0ae46125239472b"
    family = "unknown"
    file_name = "macho_b080e9d3d567.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:54:17"
  condition:
    hash.sha256(0, filesize) == "b080e9d3d5672b38e8113ab3ab41406502412e52da904872c0ae46125239472b"
}

rule MalwareBazaar_unknown_004_65b746c1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "65b746c190b1996d94f07cafe529ac00918409be5dba514c501611caf18195c2"
    family = "unknown"
    file_name = "macho_65b746c190b1.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:51:48"
  condition:
    hash.sha256(0, filesize) == "65b746c190b1996d94f07cafe529ac00918409be5dba514c501611caf18195c2"
}

rule MalwareBazaar_Mirai_005_46e56e1b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d"
    family = "Mirai"
    file_name = "46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d"
    file_type = "elf"
    first_seen = "2026-12-11 14:44:16"
  condition:
    hash.sha256(0, filesize) == "46e56e1b47848c416ef5c748226141b8e347a111eb6275036c65478ffe3eed7d"
}

rule MalwareBazaar_unknown_006_972b583b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "972b583b8c68b5040a3d394a6c8a0e519ca440ed5cdd33f85d437972761f8ba9"
    family = "unknown"
    file_name = "macho_972b583b8c68.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:40:35"
  condition:
    hash.sha256(0, filesize) == "972b583b8c68b5040a3d394a6c8a0e519ca440ed5cdd33f85d437972761f8ba9"
}

rule MalwareBazaar_unknown_007_3bab5b07
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3bab5b072145a652e15aa63210a8219dc20ec9a02d2bd4850030817996295f1c"
    family = "unknown"
    file_name = "macho_3bab5b072145.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:37:16"
  condition:
    hash.sha256(0, filesize) == "3bab5b072145a652e15aa63210a8219dc20ec9a02d2bd4850030817996295f1c"
}

rule MalwareBazaar_unknown_008_ed46fbcb
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ed46fbcb5d9108b3bc6578eef343bda9829e5603e0675c178dc669327e016eb8"
    family = "unknown"
    file_name = "macho_ed46fbcb5d91.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:34:11"
  condition:
    hash.sha256(0, filesize) == "ed46fbcb5d9108b3bc6578eef343bda9829e5603e0675c178dc669327e016eb8"
}

rule MalwareBazaar_unknown_009_ab7e15b3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c"
    family = "unknown"
    file_name = "ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c"
    file_type = "elf"
    first_seen = "2026-12-11 14:32:16"
  condition:
    hash.sha256(0, filesize) == "ab7e15b36ffdad5e790db476eb0ed16c6503ce2e96e99630c2235b6cf452a32c"
}

rule MalwareBazaar_unknown_010_5110d07f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5110d07f61f99daa375b6d9269f4973f79a6534335069191c6766de28b64e728"
    family = "unknown"
    file_name = "macho_5110d07f61f9.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:26:11"
  condition:
    hash.sha256(0, filesize) == "5110d07f61f99daa375b6d9269f4973f79a6534335069191c6766de28b64e728"
}

rule MalwareBazaar_unknown_011_2ff36e92
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2ff36e928be9af4530f7f45881431dc5a1290429a1fd8beb021f577954245164"
    family = "unknown"
    file_name = "macho_2ff36e928be9.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:24:53"
  condition:
    hash.sha256(0, filesize) == "2ff36e928be9af4530f7f45881431dc5a1290429a1fd8beb021f577954245164"
}

rule MalwareBazaar_unknown_012_eca9ce29
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eca9ce298f70f931d71c72cb53d62c4c1f22336081dbf7dec6e45bc3a2e073a0"
    family = "unknown"
    file_name = "9517fd8444"
    file_type = "macho"
    first_seen = "2026-12-11 14:24:06"
  condition:
    hash.sha256(0, filesize) == "eca9ce298f70f931d71c72cb53d62c4c1f22336081dbf7dec6e45bc3a2e073a0"
}

rule MalwareBazaar_unknown_013_849130a2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "849130a27374480a9be17bb778b941fb0089e9e47daf4ad4713f78173192077b"
    family = "unknown"
    file_name = "macho_849130a27374.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:23:35"
  condition:
    hash.sha256(0, filesize) == "849130a27374480a9be17bb778b941fb0089e9e47daf4ad4713f78173192077b"
}

rule MalwareBazaar_unknown_014_b4e858cd
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b4e858cd5d90bfeb7f227cb611a71f0b28c3c1a238e71913a3c081d55ac23853"
    family = "unknown"
    file_name = "ae33fcb4f9"
    file_type = "macho"
    first_seen = "2026-12-11 14:22:20"
  condition:
    hash.sha256(0, filesize) == "b4e858cd5d90bfeb7f227cb611a71f0b28c3c1a238e71913a3c081d55ac23853"
}

rule MalwareBazaar_unknown_015_1cb7bfa1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1cb7bfa1b6bb8fb3aac75870b10511026098805b42b5395b9d1e20407b020547"
    family = "unknown"
    file_name = "macho_1cb7bfa1b6bb.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:22:17"
  condition:
    hash.sha256(0, filesize) == "1cb7bfa1b6bb8fb3aac75870b10511026098805b42b5395b9d1e20407b020547"
}

rule MalwareBazaar_Mirai_016_d32fd182
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706"
    family = "Mirai"
    file_name = "d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706"
    file_type = "elf"
    first_seen = "2026-12-11 14:21:38"
  condition:
    hash.sha256(0, filesize) == "d32fd18252754f57a3954aa4847ec24a23cbd148968fd0d86c0740b08ffb6706"
}

rule MalwareBazaar_unknown_017_699d219f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "699d219fad10b0e70f5a6a52eb8405d3179b4aeaa601a332137f8188e3226924"
    family = "unknown"
    file_name = "macho_699d219fad10.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:20:58"
  condition:
    hash.sha256(0, filesize) == "699d219fad10b0e70f5a6a52eb8405d3179b4aeaa601a332137f8188e3226924"
}

rule MalwareBazaar_unknown_018_af51f52d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "af51f52dfa98ce82468cf5e92402b124557a332a766118110774f6475026bac6"
    family = "unknown"
    file_name = "sample_2df195495c81"
    file_type = "elf"
    first_seen = "2026-12-11 14:18:24"
  condition:
    hash.sha256(0, filesize) == "af51f52dfa98ce82468cf5e92402b124557a332a766118110774f6475026bac6"
}

rule MalwareBazaar_unknown_019_2df19549
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2df195495c8107c0050d1664aba20b5e6f73c018c7ee6674599e511da9f4f3f4"
    family = "unknown"
    file_name = "sample_2df195495c81"
    file_type = "elf"
    first_seen = "2026-12-11 14:18:03"
  condition:
    hash.sha256(0, filesize) == "2df195495c8107c0050d1664aba20b5e6f73c018c7ee6674599e511da9f4f3f4"
}

rule MalwareBazaar_unknown_020_13814c21
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "13814c216732270b8d273301cfff254586c3ae0ee70bda9cef0975d768bee784"
    family = "unknown"
    file_name = "macho_13814c216732.bin"
    file_type = "macho"
    first_seen = "2026-12-11 14:11:18"
  condition:
    hash.sha256(0, filesize) == "13814c216732270b8d273301cfff254586c3ae0ee70bda9cef0975d768bee784"
}

rule MalwareBazaar_unknown_021_3e8b6f75
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e8b6f750dcff9b9018a5b289687a2eb64431ed870d17fc8146dcd3820393177"
    family = "unknown"
    file_name = "client.jar"
    file_type = "jar"
    first_seen = "2026-12-11 13:56:48"
  condition:
    hash.sha256(0, filesize) == "3e8b6f750dcff9b9018a5b289687a2eb64431ed870d17fc8146dcd3820393177"
}

rule MalwareBazaar_unknown_022_253c2a41
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "253c2a4128c68dd39d916838a66c7fb07500af01ccd42e15a030c690311f671a"
    family = "unknown"
    file_name = "ExternalDupeV1.2.9.exe"
    file_type = "exe"
    first_seen = "2026-12-11 13:56:31"
  condition:
    hash.sha256(0, filesize) == "253c2a4128c68dd39d916838a66c7fb07500af01ccd42e15a030c690311f671a"
}

rule MalwareBazaar_unknown_023_3199bfd2
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3199bfd20ab37f48cc6ff4bafd2b4d39bdcbe52ad5d372b104e467c51c2197a0"
    family = "unknown"
    file_name = "PolarFabricLauncher.jar"
    file_type = "jar"
    first_seen = "2026-12-11 13:56:20"
  condition:
    hash.sha256(0, filesize) == "3199bfd20ab37f48cc6ff4bafd2b4d39bdcbe52ad5d372b104e467c51c2197a0"
}

rule MalwareBazaar_SilentNet_024_b9d53938
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b9d53938d3815f9e57f133efb79bdb159028dcce05a1c21d13681a746be575c1"
    family = "SilentNet"
    file_name = "Paradox-1.3.0.jar"
    file_type = "jar"
    first_seen = "2026-12-11 13:55:38"
  condition:
    hash.sha256(0, filesize) == "b9d53938d3815f9e57f133efb79bdb159028dcce05a1c21d13681a746be575c1"
}

rule MalwareBazaar_unknown_025_34362d40
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3"
    family = "unknown"
    file_name = "34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3"
    file_type = "sh"
    first_seen = "2026-12-11 13:55:15"
  condition:
    hash.sha256(0, filesize) == "34362d40e89c2b8bf158275f0194bce2f0e9d148867b1fedd270ad119c11c0e3"
}

rule MalwareBazaar_unknown_026_75252fa7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984"
    family = "unknown"
    file_name = "75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984"
    file_type = "elf"
    first_seen = "2026-12-11 13:54:19"
  condition:
    hash.sha256(0, filesize) == "75252fa76f6fa36531a0a38b4028109a9659cea134d49a00ea4ba78b5cee2984"
}

rule MalwareBazaar_Prometei_027_e65c997b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e65c997b437532439f32fe45ff5933d49fe5c1298f7ce241c778484ad3529890"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:42:13"
  condition:
    hash.sha256(0, filesize) == "e65c997b437532439f32fe45ff5933d49fe5c1298f7ce241c778484ad3529890"
}

rule MalwareBazaar_Mirai_028_63604472
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a"
    family = "Mirai"
    file_name = "nabm68k"
    file_type = "elf"
    first_seen = "2026-12-11 13:42:10"
  condition:
    hash.sha256(0, filesize) == "63604472937a5277cb92fe09bec8ccf9c8267b1b08f76babd49230c1ae7ef09a"
}

rule MalwareBazaar_Prometei_029_f40dab15
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f40dab15ce6b76c66ecd3fcaafd4ebe00b68f389b188060cdc973e9364fc1e63"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:37:12"
  condition:
    hash.sha256(0, filesize) == "f40dab15ce6b76c66ecd3fcaafd4ebe00b68f389b188060cdc973e9364fc1e63"
}

rule MalwareBazaar_unknown_030_1e28f94b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0"
    family = "unknown"
    file_name = "1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0"
    file_type = "sh"
    first_seen = "2026-12-11 13:36:15"
  condition:
    hash.sha256(0, filesize) == "1e28f94bcb399084ed82046827ce66c5cf61c62f8cdd2351f92dd03e901933f0"
}

rule MalwareBazaar_Mirai_031_0786895d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9"
    family = "Mirai"
    file_name = "0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9"
    file_type = "elf"
    first_seen = "2026-12-11 13:33:16"
  condition:
    hash.sha256(0, filesize) == "0786895da202ae8ae41fe3c2021e30a7d0518ee485ea7dd6680c036740e01cf9"
}

rule MalwareBazaar_Prometei_032_285b7e98
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "285b7e987b7e3557b8f8771d2f8d9881a889892626b378868920e9e3fd204265"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:27:12"
  condition:
    hash.sha256(0, filesize) == "285b7e987b7e3557b8f8771d2f8d9881a889892626b378868920e9e3fd204265"
}

rule MalwareBazaar_Prometei_033_450f0494
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "450f0494b3d5d99bdcb1bfdaa7ca8c2ef7df54207fb31b480e370e8209f01f98"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:26:11"
  condition:
    hash.sha256(0, filesize) == "450f0494b3d5d99bdcb1bfdaa7ca8c2ef7df54207fb31b480e370e8209f01f98"
}

rule MalwareBazaar_Mirai_034_d3e86ec4
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7"
    family = "Mirai"
    file_name = "d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7"
    file_type = "elf"
    first_seen = "2026-12-11 13:25:23"
  condition:
    hash.sha256(0, filesize) == "d3e86ec459fe4a25f7cbf258022f364892c4aeeae7de51884a9f7892ee6083a7"
}

rule MalwareBazaar_Prometei_035_cb8a820e
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cb8a820ec21249c5fe1d13e245a2366a7552c1e0030501932697b681b14e6145"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:24:11"
  condition:
    hash.sha256(0, filesize) == "cb8a820ec21249c5fe1d13e245a2366a7552c1e0030501932697b681b14e6145"
}

rule MalwareBazaar_unknown_036_67cdbe9a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c"
    family = "unknown"
    file_name = "67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c.bin"
    file_type = "sh"
    first_seen = "2026-12-11 13:23:42"
  condition:
    hash.sha256(0, filesize) == "67cdbe9aa4b8a74cfd3790db57fefb9f4a06439bdbc5a27411ff5d2a4e20975c"
}

rule MalwareBazaar_unknown_037_198e1578
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7"
    family = "unknown"
    file_name = "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7.bin"
    file_type = "sh"
    first_seen = "2026-12-11 13:23:35"
  condition:
    hash.sha256(0, filesize) == "198e15782e267904e78eacf4bf746079745e99e2a4a760073dddea9a8c22b6c7"
}

rule MalwareBazaar_unknown_038_a6678c9b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8"
    family = "unknown"
    file_name = "a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8.bin"
    file_type = "elf"
    first_seen = "2026-12-11 13:23:20"
  condition:
    hash.sha256(0, filesize) == "a6678c9b8b0cecd48ff53eac3d0bbadfa2468d17131b792cb4b8d8909ff9c9d8"
}

rule MalwareBazaar_unknown_039_947550f1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7"
    family = "unknown"
    file_name = "947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7.bin"
    file_type = "elf"
    first_seen = "2026-12-11 13:23:12"
  condition:
    hash.sha256(0, filesize) == "947550f1e77b42163264e9dc1e4fb8c1276b3c17d331719da1198c9c0892bdc7"
}

rule MalwareBazaar_Mirai_040_285abe6a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c"
    family = "Mirai"
    file_name = "splarm7"
    file_type = "elf"
    first_seen = "2026-12-11 13:19:14"
  condition:
    hash.sha256(0, filesize) == "285abe6af317eff0369829623d1e79a4defe871cc8c9f7a3e1c1f9133c422d6c"
}

rule MalwareBazaar_Mirai_041_b3a3b4e7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058"
    family = "Mirai"
    file_name = "b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058"
    file_type = "elf"
    first_seen = "2026-12-11 13:18:16"
  condition:
    hash.sha256(0, filesize) == "b3a3b4e70d3e94bdd2cb1a9818a27b802d739b2cd775fa81126b83db000d8058"
}

rule MalwareBazaar_Mirai_042_9b19baba
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9b19baba7f611b72525d1b4b504a895495bf67f02c2475dba047413a21aec00c"
    family = "Mirai"
    file_name = "splarm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:16:11"
  condition:
    hash.sha256(0, filesize) == "9b19baba7f611b72525d1b4b504a895495bf67f02c2475dba047413a21aec00c"
}

rule MalwareBazaar_Mirai_043_cdacaac7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cdacaac796373991bd315cc5cb39440429fa5700cf2b3849f5d2d68d8dfb701e"
    family = "Mirai"
    file_name = "arm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:15:12"
  condition:
    hash.sha256(0, filesize) == "cdacaac796373991bd315cc5cb39440429fa5700cf2b3849f5d2d68d8dfb701e"
}

rule MalwareBazaar_Mirai_044_b0763d2b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "b0763d2b27b6109311f726dcdd01dfcd8f79037828fda6769cccfbd5fbb9db28"
    family = "Mirai"
    file_name = "splmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 13:14:10"
  condition:
    hash.sha256(0, filesize) == "b0763d2b27b6109311f726dcdd01dfcd8f79037828fda6769cccfbd5fbb9db28"
}

rule MalwareBazaar_Mirai_045_8c96f03c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8c96f03c5654f42728c62d25e52fb449b661d2a18bee0974f93496864bfd0752"
    family = "Mirai"
    file_name = "zerarm"
    file_type = "elf"
    first_seen = "2026-12-11 13:12:17"
  condition:
    hash.sha256(0, filesize) == "8c96f03c5654f42728c62d25e52fb449b661d2a18bee0974f93496864bfd0752"
}

rule MalwareBazaar_Mirai_046_e06241a1
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab"
    family = "Mirai"
    file_name = "nabmips"
    file_type = "elf"
    first_seen = "2026-12-11 13:12:14"
  condition:
    hash.sha256(0, filesize) == "e06241a16aeac5a218483bc1dc3c2cb0e6332b2eabdaa48282a07c21c85e95ab"
}

rule MalwareBazaar_Prometei_047_920284c0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "920284c06787c3584fdd1826f3a603ee79d9718e70a8eb14d4cee4d8c5062c93"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:11:15"
  condition:
    hash.sha256(0, filesize) == "920284c06787c3584fdd1826f3a603ee79d9718e70a8eb14d4cee4d8c5062c93"
}

rule MalwareBazaar_Mirai_048_aacf96f7
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aacf96f73c16e67f816c045760bf60fb929ceae6307d97daeb7d121834f7d27e"
    family = "Mirai"
    file_name = "nabarm"
    file_type = "elf"
    first_seen = "2026-12-11 13:11:13"
  condition:
    hash.sha256(0, filesize) == "aacf96f73c16e67f816c045760bf60fb929ceae6307d97daeb7d121834f7d27e"
}

rule MalwareBazaar_Mirai_049_dbb9ad34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "dbb9ad349151db537fc08ad5464f35d380f35b8925d27bb64d3cba6cbe64f317"
    family = "Mirai"
    file_name = "jklmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 13:10:15"
  condition:
    hash.sha256(0, filesize) == "dbb9ad349151db537fc08ad5464f35d380f35b8925d27bb64d3cba6cbe64f317"
}

rule MalwareBazaar_Prometei_050_a611f840
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "a611f840d751e456e063053c9c71c16f6ab886fe162bb53d254fb81c968a999e"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:09:17"
  condition:
    hash.sha256(0, filesize) == "a611f840d751e456e063053c9c71c16f6ab886fe162bb53d254fb81c968a999e"
}

rule MalwareBazaar_Mirai_051_cfc8ebd5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "cfc8ebd544e0eea57af506922373cab084e33c9bc9c74c513cd55cdf6afbd1de"
    family = "Mirai"
    file_name = "splx86"
    file_type = "elf"
    first_seen = "2026-12-11 13:09:15"
  condition:
    hash.sha256(0, filesize) == "cfc8ebd544e0eea57af506922373cab084e33c9bc9c74c513cd55cdf6afbd1de"
}

rule MalwareBazaar_Mirai_052_58fdf599
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "58fdf599c7d31a318739a62455ec9d5e47d52004eb3b8254e6902edff116637e"
    family = "Mirai"
    file_name = "jklppc"
    file_type = "elf"
    first_seen = "2026-12-11 13:09:12"
  condition:
    hash.sha256(0, filesize) == "58fdf599c7d31a318739a62455ec9d5e47d52004eb3b8254e6902edff116637e"
}

rule MalwareBazaar_unknown_053_72f4fb43
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "72f4fb436f163773372984b15da8fe3a76cdcce9e948416886c911de8694106d"
    family = "unknown"
    file_name = "DTEK_204.pdf"
    file_type = "pdf"
    first_seen = "2026-12-11 13:08:21"
  condition:
    hash.sha256(0, filesize) == "72f4fb436f163773372984b15da8fe3a76cdcce9e948416886c911de8694106d"
}

rule MalwareBazaar_Mirai_054_3e4c162b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3e4c162bf9a3c15fb2ec210ef64b303b31001fc90c7929fbefdba93adc03bee6"
    family = "Mirai"
    file_name = "nabarm7"
    file_type = "elf"
    first_seen = "2026-12-11 13:08:10"
  condition:
    hash.sha256(0, filesize) == "3e4c162bf9a3c15fb2ec210ef64b303b31001fc90c7929fbefdba93adc03bee6"
}

rule MalwareBazaar_unknown_055_e1d7627c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc"
    family = "unknown"
    file_name = "PDFDocument.pdf"
    file_type = "exe"
    first_seen = "2026-12-11 13:07:19"
  condition:
    hash.sha256(0, filesize) == "e1d7627caec1385ec50e91a8ba4dec25813d11534bf49a80bd4d3dcec9e12ebc"
}

rule MalwareBazaar_Mirai_056_6d03e48f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "6d03e48fcd7e12cf985a5b001240dc74180e29a279d0ea478419ff4ad27ccbd4"
    family = "Mirai"
    file_name = "nklarm"
    file_type = "elf"
    first_seen = "2026-12-11 13:06:13"
  condition:
    hash.sha256(0, filesize) == "6d03e48fcd7e12cf985a5b001240dc74180e29a279d0ea478419ff4ad27ccbd4"
}

rule MalwareBazaar_Mirai_057_7de3e885
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "7de3e885f05c0637d34b3f3b810b62277460891d1c06874064bf94b2be005fd8"
    family = "Mirai"
    file_name = "zerarm6"
    file_type = "elf"
    first_seen = "2026-12-11 13:06:11"
  condition:
    hash.sha256(0, filesize) == "7de3e885f05c0637d34b3f3b810b62277460891d1c06874064bf94b2be005fd8"
}

rule MalwareBazaar_Prometei_058_04f30422
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "04f30422a719791a5c6ce45bf8da4c0a7d77a0ac3bfda54b88108bead5e3e17f"
    family = "Prometei"
    file_name = "na"
    file_type = "elf"
    first_seen = "2026-12-11 13:05:22"
  condition:
    hash.sha256(0, filesize) == "04f30422a719791a5c6ce45bf8da4c0a7d77a0ac3bfda54b88108bead5e3e17f"
}

rule MalwareBazaar_Mirai_059_23480f97
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "23480f973f5fab6e071352c47da55866e174fcee6a77e3788e007dadfa8fc52b"
    family = "Mirai"
    file_name = "jklarm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:05:19"
  condition:
    hash.sha256(0, filesize) == "23480f973f5fab6e071352c47da55866e174fcee6a77e3788e007dadfa8fc52b"
}

rule MalwareBazaar_Mirai_060_f4ad4206
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f4ad42062fb95bfb2801501da6217fe154a7514f2a16bb78a61b14325e3e84dc"
    family = "Mirai"
    file_name = "nabsh4"
    file_type = "elf"
    first_seen = "2026-12-11 13:04:17"
  condition:
    hash.sha256(0, filesize) == "f4ad42062fb95bfb2801501da6217fe154a7514f2a16bb78a61b14325e3e84dc"
}

rule MalwareBazaar_Mirai_061_aa4eb0ac
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "aa4eb0ac286f84fbc5e69730b34a88ddbcbbdec5d09687950501e91ec1c53461"
    family = "Mirai"
    file_name = "b"
    file_type = "elf"
    first_seen = "2026-12-11 13:04:15"
  condition:
    hash.sha256(0, filesize) == "aa4eb0ac286f84fbc5e69730b34a88ddbcbbdec5d09687950501e91ec1c53461"
}

rule MalwareBazaar_Mirai_062_3f6e2278
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3f6e227892c3eea0246529026c410ee7fc4faa00dbd6b705cf7803cdb5baee6a"
    family = "Mirai"
    file_name = "zermips"
    file_type = "elf"
    first_seen = "2026-12-11 13:04:12"
  condition:
    hash.sha256(0, filesize) == "3f6e227892c3eea0246529026c410ee7fc4faa00dbd6b705cf7803cdb5baee6a"
}

rule MalwareBazaar_Mirai_063_eb8db4ae
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "eb8db4ae6a0701ee2dbe489e6f64d14e47f8b050ab6fc3900a9d9fa843609589"
    family = "Mirai"
    file_name = "nabmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 13:03:12"
  condition:
    hash.sha256(0, filesize) == "eb8db4ae6a0701ee2dbe489e6f64d14e47f8b050ab6fc3900a9d9fa843609589"
}

rule MalwareBazaar_Mirai_064_96abb898
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "96abb8984c85d8be5fb865159c60c520fb59ab9deb3e1702d7f1bfe7e23b52c3"
    family = "Mirai"
    file_name = "nklarm6"
    file_type = "elf"
    first_seen = "2026-12-11 13:02:13"
  condition:
    hash.sha256(0, filesize) == "96abb8984c85d8be5fb865159c60c520fb59ab9deb3e1702d7f1bfe7e23b52c3"
}

rule MalwareBazaar_Mirai_065_fd8e4e76
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "fd8e4e764f98b8af3f865d0209388c91b64f74dd4aebf9f631780840d6806c75"
    family = "Mirai"
    file_name = "nklsh4"
    file_type = "elf"
    first_seen = "2026-12-11 13:02:11"
  condition:
    hash.sha256(0, filesize) == "fd8e4e764f98b8af3f865d0209388c91b64f74dd4aebf9f631780840d6806c75"
}

rule MalwareBazaar_Mirai_066_e33f16da
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e33f16da650ed841ea85871add07ed8f1e731b2dfb2ad899a49d91df0aad15e7"
    family = "Mirai"
    file_name = "nabarm5"
    file_type = "elf"
    first_seen = "2026-12-11 13:00:11"
  condition:
    hash.sha256(0, filesize) == "e33f16da650ed841ea85871add07ed8f1e731b2dfb2ad899a49d91df0aad15e7"
}

rule MalwareBazaar_unknown_067_69eeb370
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "69eeb370df863f941c2c17349f655701079e1272f0dc514c8a076341e07a2025"
    family = "unknown"
    file_name = "ksmd"
    file_type = "elf"
    first_seen = "2026-12-11 12:58:13"
  condition:
    hash.sha256(0, filesize) == "69eeb370df863f941c2c17349f655701079e1272f0dc514c8a076341e07a2025"
}

rule MalwareBazaar_SnappyClient_068_62f9b88d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f"
    family = "SnappyClient"
    file_name = "dump-PAYLOAD.bin"
    file_type = "exe"
    first_seen = "2026-12-11 12:55:27"
  condition:
    hash.sha256(0, filesize) == "62f9b88d6f8f0022e67a7f3f6c07ca7421c1837ed6cfa21d81749911fadbe80f"
}

rule MalwareBazaar_Mirai_069_29630d32
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "29630d3275d7f3ab3a96c5504ec37969710260e91ef3aa13d93b1e0da5e4ab82"
    family = "Mirai"
    file_name = "zerx86"
    file_type = "elf"
    first_seen = "2026-12-11 12:55:21"
  condition:
    hash.sha256(0, filesize) == "29630d3275d7f3ab3a96c5504ec37969710260e91ef3aa13d93b1e0da5e4ab82"
}

rule MalwareBazaar_Mirai_070_690c5d6c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "690c5d6cc135dd400ee151267708d3fee08bdd16b0614aef71d61bcbcf541811"
    family = "Mirai"
    file_name = "nklx86"
    file_type = "elf"
    first_seen = "2026-12-11 12:55:18"
  condition:
    hash.sha256(0, filesize) == "690c5d6cc135dd400ee151267708d3fee08bdd16b0614aef71d61bcbcf541811"
}

rule MalwareBazaar_Mirai_071_42923fb6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "42923fb60d1cdf9f55ee53259700eaec38677a0dcb20a29f80d8a6e979ad5e74"
    family = "Mirai"
    file_name = "splppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:55:15"
  condition:
    hash.sha256(0, filesize) == "42923fb60d1cdf9f55ee53259700eaec38677a0dcb20a29f80d8a6e979ad5e74"
}

rule MalwareBazaar_unknown_072_766a090d
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "766a090d91c46c04fdfb58b4c2d9c603ec7614b35047e71ed7504daa93b7e8f1"
    family = "unknown"
    file_name = "dump-PAYLOAD.bin"
    file_type = "exe"
    first_seen = "2026-12-11 12:54:43"
  condition:
    hash.sha256(0, filesize) == "766a090d91c46c04fdfb58b4c2d9c603ec7614b35047e71ed7504daa93b7e8f1"
}

rule MalwareBazaar_Mirai_073_99998b1f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "99998b1f892b6e16baa78bb6ad74a579a4a6b5a69cada718bd1c160b41003be6"
    family = "Mirai"
    file_name = "zerm68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:54:15"
  condition:
    hash.sha256(0, filesize) == "99998b1f892b6e16baa78bb6ad74a579a4a6b5a69cada718bd1c160b41003be6"
}

rule MalwareBazaar_Mirai_074_ef37e0d6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "ef37e0d69ace09ebea59896725ee0ca9d5700860cf826b0b338cde754d5c0e69"
    family = "Mirai"
    file_name = "splarm6"
    file_type = "elf"
    first_seen = "2026-12-11 12:54:13"
  condition:
    hash.sha256(0, filesize) == "ef37e0d69ace09ebea59896725ee0ca9d5700860cf826b0b338cde754d5c0e69"
}

rule MalwareBazaar_Mirai_075_95b5b8f9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "95b5b8f901e496c165d0660edcef0aa6b9c823358bfbd9efa1388793c7de9b33"
    family = "Mirai"
    file_name = "nklm68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:20"
  condition:
    hash.sha256(0, filesize) == "95b5b8f901e496c165d0660edcef0aa6b9c823358bfbd9efa1388793c7de9b33"
}

rule MalwareBazaar_Mirai_076_e62fd24a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "e62fd24a69ae474407062f24c9fa630114d5c3a38fa6338a7dcb80b8457abbd7"
    family = "Mirai"
    file_name = "splsh4"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:17"
  condition:
    hash.sha256(0, filesize) == "e62fd24a69ae474407062f24c9fa630114d5c3a38fa6338a7dcb80b8457abbd7"
}

rule MalwareBazaar_Mirai_077_9bdfc47a
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "9bdfc47ab1d80a7004c1aa47405d42f5040ca24e2f0e2878430f4d6cd2a4e64f"
    family = "Mirai"
    file_name = "jklsh4"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:14"
  condition:
    hash.sha256(0, filesize) == "9bdfc47ab1d80a7004c1aa47405d42f5040ca24e2f0e2878430f4d6cd2a4e64f"
}

rule MalwareBazaar_Mirai_078_1daf6ce9
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1daf6ce96f25682bc0ba0ca701b5a8c7c139f6ad38d0466cf9cb57c94ac8bf0b"
    family = "Mirai"
    file_name = "nabx86"
    file_type = "elf"
    first_seen = "2026-12-11 12:53:12"
  condition:
    hash.sha256(0, filesize) == "1daf6ce96f25682bc0ba0ca701b5a8c7c139f6ad38d0466cf9cb57c94ac8bf0b"
}

rule MalwareBazaar_Mirai_079_c858e260
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c858e260e125ffb4b925f01cd40864313868f588417ae974e9571eec2906d196"
    family = "Mirai"
    file_name = "splmips"
    file_type = "elf"
    first_seen = "2026-12-11 12:52:12"
  condition:
    hash.sha256(0, filesize) == "c858e260e125ffb4b925f01cd40864313868f588417ae974e9571eec2906d196"
}

rule MalwareBazaar_Mirai_080_1aa5fd9f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1aa5fd9fb550fc787b53ffc80137e84ad1703978cd7013c7ffa264bbce3af111"
    family = "Mirai"
    file_name = "splarm"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:21"
  condition:
    hash.sha256(0, filesize) == "1aa5fd9fb550fc787b53ffc80137e84ad1703978cd7013c7ffa264bbce3af111"
}

rule MalwareBazaar_Mirai_081_154cdf34
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "154cdf34e2e74a80e4890f12f09e8ca2f703e6b8d62badee111577dd050c1a73"
    family = "Mirai"
    file_name = "splspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:18"
  condition:
    hash.sha256(0, filesize) == "154cdf34e2e74a80e4890f12f09e8ca2f703e6b8d62badee111577dd050c1a73"
}

rule MalwareBazaar_Mirai_082_5adb1c3b
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5adb1c3bc66a4f7f63a2b260f8d3c1f0504ad561bbd443b053e9ccd4a45e6603"
    family = "Mirai"
    file_name = "nklarm7"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:15"
  condition:
    hash.sha256(0, filesize) == "5adb1c3bc66a4f7f63a2b260f8d3c1f0504ad561bbd443b053e9ccd4a45e6603"
}

rule MalwareBazaar_Mirai_083_d7a5a588
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "d7a5a5883daa866ee7698ce3b1741324b6df5ceea94074c019835e252338414c"
    family = "Mirai"
    file_name = "zerspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:50:12"
  condition:
    hash.sha256(0, filesize) == "d7a5a5883daa866ee7698ce3b1741324b6df5ceea94074c019835e252338414c"
}

rule MalwareBazaar_Mirai_084_33b9e86f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "33b9e86fd064e61f8abc988316ec8fb770d63a40680ad854c97c7438eda67e16"
    family = "Mirai"
    file_name = "nklppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:49:14"
  condition:
    hash.sha256(0, filesize) == "33b9e86fd064e61f8abc988316ec8fb770d63a40680ad854c97c7438eda67e16"
}

rule MalwareBazaar_unknown_085_182275f0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "182275f0ba09fc0e1c8404915092c497ee2b49f4ee35aafccc05207c7b9bf529"
    family = "unknown"
    file_name = "mini_installer.exe"
    file_type = "exe"
    first_seen = "2026-12-11 12:49:13"
  condition:
    hash.sha256(0, filesize) == "182275f0ba09fc0e1c8404915092c497ee2b49f4ee35aafccc05207c7b9bf529"
}

rule MalwareBazaar_Mirai_086_f5973943
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f59739436a6345f8b9949de9eda59f006a635fcaf56fed032d3d9a1155ed8395"
    family = "Mirai"
    file_name = "arm7"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:20"
  condition:
    hash.sha256(0, filesize) == "f59739436a6345f8b9949de9eda59f006a635fcaf56fed032d3d9a1155ed8395"
}

rule MalwareBazaar_Mirai_087_1803de04
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264"
    family = "Mirai"
    file_name = "nabarm6"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:18"
  condition:
    hash.sha256(0, filesize) == "1803de04ea901efc40e981978c0b1cfa5c9a434ca38c6756f031faefcda13264"
}

rule MalwareBazaar_Mirai_088_3c8e0256
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "3c8e0256ff0e958bcd00b781f7361ee78c69b59752e2a0a0e588dd36aa41d53d"
    family = "Mirai"
    file_name = "zersh4"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:15"
  condition:
    hash.sha256(0, filesize) == "3c8e0256ff0e958bcd00b781f7361ee78c69b59752e2a0a0e588dd36aa41d53d"
}

rule MalwareBazaar_Mirai_089_251787c5
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "251787c51abca6e94f758eec42ac19ef4f5009665b8a604803055cac84fff1de"
    family = "Mirai"
    file_name = "nklmips"
    file_type = "elf"
    first_seen = "2026-12-11 12:48:12"
  condition:
    hash.sha256(0, filesize) == "251787c51abca6e94f758eec42ac19ef4f5009665b8a604803055cac84fff1de"
}

rule MalwareBazaar_Mirai_090_c10411e6
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c10411e6115c39fc0549453cca5456f8f1127e7c10f93068bacf06fe3ab0d8d1"
    family = "Mirai"
    file_name = "zerarm7"
    file_type = "elf"
    first_seen = "2026-12-11 12:47:17"
  condition:
    hash.sha256(0, filesize) == "c10411e6115c39fc0549453cca5456f8f1127e7c10f93068bacf06fe3ab0d8d1"
}

rule MalwareBazaar_Mirai_091_5ebd7c51
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "5ebd7c51303f35caabf0cde598fb8dd9f325ae5442675b2e6744c0d4fc51288b"
    family = "Mirai"
    file_name = "jklarm"
    file_type = "elf"
    first_seen = "2026-12-11 12:47:14"
  condition:
    hash.sha256(0, filesize) == "5ebd7c51303f35caabf0cde598fb8dd9f325ae5442675b2e6744c0d4fc51288b"
}

rule MalwareBazaar_Mirai_092_8f21db18
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "8f21db18f06a4c8c2fa7600f887f1e0a8de57b38de36f9e4f74b7dd5f767bb2b"
    family = "Mirai"
    file_name = "m68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:21"
  condition:
    hash.sha256(0, filesize) == "8f21db18f06a4c8c2fa7600f887f1e0a8de57b38de36f9e4f74b7dd5f767bb2b"
}

rule MalwareBazaar_Mirai_093_f1e33e5c
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "f1e33e5c1749a9d3b66d2190da474f92f4749f5dfbea9db01db2098a5563b306"
    family = "Mirai"
    file_name = "nabppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:19"
  condition:
    hash.sha256(0, filesize) == "f1e33e5c1749a9d3b66d2190da474f92f4749f5dfbea9db01db2098a5563b306"
}

rule MalwareBazaar_Mirai_094_2a14e7f3
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "2a14e7f3cb3bc3321999b032e5f1b37020a1d040c7cb39d368e40cecfb100a9c"
    family = "Mirai"
    file_name = "nklmpsl"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:16"
  condition:
    hash.sha256(0, filesize) == "2a14e7f3cb3bc3321999b032e5f1b37020a1d040c7cb39d368e40cecfb100a9c"
}

rule MalwareBazaar_Mirai_095_89b7d3d0
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "89b7d3d0963f6e9201d24f92ce163916d11d33ead96f724b7efd27e59c7ed167"
    family = "Mirai"
    file_name = "splm68k"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:13"
  condition:
    hash.sha256(0, filesize) == "89b7d3d0963f6e9201d24f92ce163916d11d33ead96f724b7efd27e59c7ed167"
}

rule MalwareBazaar_Mirai_096_74707606
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "74707606f1e9217baaa5f954d126a5c8ba8e4c33fb2c80668ea9b4340a7172bb"
    family = "Mirai"
    file_name = "spc"
    file_type = "elf"
    first_seen = "2026-12-11 12:46:10"
  condition:
    hash.sha256(0, filesize) == "74707606f1e9217baaa5f954d126a5c8ba8e4c33fb2c80668ea9b4340a7172bb"
}

rule MalwareBazaar_Mirai_097_12a1e607
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "12a1e60719115bcfaf2b0c3c1d8feca5125763b6f15992f993e839f129f0b5fd"
    family = "Mirai"
    file_name = "zerppc"
    file_type = "elf"
    first_seen = "2026-12-11 12:45:15"
  condition:
    hash.sha256(0, filesize) == "12a1e60719115bcfaf2b0c3c1d8feca5125763b6f15992f993e839f129f0b5fd"
}

rule MalwareBazaar_Mirai_098_1a33a592
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "1a33a592eb989184b5cfbbb12aebb0795851a2d9b213604be2e64af3f7b83d24"
    family = "Mirai"
    file_name = "nklspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:44:15"
  condition:
    hash.sha256(0, filesize) == "1a33a592eb989184b5cfbbb12aebb0795851a2d9b213604be2e64af3f7b83d24"
}

rule MalwareBazaar_Mirai_099_c9315661
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "c93156619c7f20dc765c8812ac52b8dda54a60f2f32506855951a0679095d58c"
    family = "Mirai"
    file_name = "jklarm6"
    file_type = "elf"
    first_seen = "2026-12-11 12:44:12"
  condition:
    hash.sha256(0, filesize) == "c93156619c7f20dc765c8812ac52b8dda54a60f2f32506855951a0679095d58c"
}

rule MalwareBazaar_Mirai_100_031c572f
{
  meta:
    source = "MalwareBazaar"
    analysis = "metadata-only exact hash IOC; sample not executed"
    sha256 = "031c572f2738a4816ab34fe9b0132793db948437425770801fa75929509bbbc8"
    family = "Mirai"
    file_name = "nabspc"
    file_type = "elf"
    first_seen = "2026-12-11 12:43:21"
  condition:
    hash.sha256(0, filesize) == "031c572f2738a4816ab34fe9b0132793db948437425770801fa75929509bbbc8"
}
```

## Limitations

- Metadata cannot prove runtime behavior, capabilities, persistence, or C2 logic.
- `unknown` family labels mean MalwareBazaar did not provide a signature for that sample.
- Hash YARA rules match only exact known samples.
- Source-like samples should be analyzed with `analyze-source` for real static code findings.
